// Command bench scores hellhound against ffuf and katana on local targets
// with a known ground truth.
//
//	go run ./bench                      # all tools, all sites
//	go run ./bench -tools hellhound     # just hellhound
//	go run ./bench -md bench/RESULTS.md # also write a markdown report
//
// Four sites run on 127.0.0.1:8901-8904 (see sites.go). Every tool gets the
// same wordlist and is run with the flags its own documentation recommends
// for this kind of job. Each reported path is scored as a true positive (in
// the site's truth list), neutral (a real but unremarkable page), or a false
// positive (anything else). Requests are counted by the sites themselves.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type result struct {
	Site, Tool     string
	TP, Truth, FP  int
	Requests       int64
	Elapsed        time.Duration
	Missed, FPList []string
	Security       map[string]int
	Note           string
	Err            string
}

func main() {
	home, _ := os.UserHomeDir()
	wordlist := flag.String("wordlist", filepath.Join(home, "SecLists/Discovery/Web-Content/common.txt"), "wordlist given to every fuzzer")
	tools := flag.String("tools", "ffuf,katana,hellhound", "tools to run")
	only := flag.String("sites", "", "comma-separated site names (default all)")
	md := flag.String("md", "", "also write a markdown report here")
	keep := flag.String("keep", "", "directory to keep raw tool output in (default: a temp dir)")
	timeout := flag.Duration("timeout", 10*time.Minute, "per-run time limit")
	flag.Parse()

	work := *keep
	if work == "" {
		work, _ = os.MkdirTemp("", "hh-bench-")
	}
	os.MkdirAll(work, 0o755)

	hh := filepath.Join(work, "hellhound")
	build := exec.Command("go", "build", "-o", hh, "./cmd/hellhound")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "bench: build hellhound:", err)
		os.Exit(1)
	}

	sites := buildSites()
	for _, s := range sites {
		if s.Setup != nil {
			s.Setup(work)
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.Port))
		if err != nil {
			fmt.Fprintln(os.Stderr, "bench:", err)
			os.Exit(1)
		}
		go http.Serve(ln, s)
	}

	var results []result
	for _, s := range sites {
		if *only != "" && !contains(strings.Split(*only, ","), s.Name) {
			continue
		}
		for _, tool := range strings.Split(*tools, ",") {
			tool = strings.TrimSpace(tool)
			if s.reset != nil {
				s.reset()
			}
			time.Sleep(1100 * time.Millisecond) // let rate-limit windows expire between runs
			s.requests.Store(0)
			base := fmt.Sprintf("http://127.0.0.1:%d", s.Port)
			out := filepath.Join(work, s.Name+"-"+tool)
			start := time.Now()
			wordlists := []string{*wordlist}
			fuzz, mode := false, ""
			if s.FuzzPath != "" {
				if tool == "katana" {
					continue // a crawler does not fuzz parameters
				}
				fuzz = true
				tmpl := s.FuzzPath
				if tool == "ffuf" && s.FuzzPathFFUF != "" {
					tmpl = s.FuzzPathFFUF // ffuf uses named keywords, not FUZZ2
				}
				base += tmpl
				wl := out + ".words"
				os.WriteFile(wl, []byte(strings.Join(s.Words, "\n")+"\n"), 0o644)
				wordlists = []string{wl}
				if len(s.Words2) > 0 {
					wl2 := out + ".words2"
					os.WriteFile(wl2, []byte(strings.Join(s.Words2, "\n")+"\n"), 0o644)
					wordlists = append(wordlists, wl2)
					mode = s.Mode
					if mode == "" {
						mode = "clusterbomb"
					}
				}
			}
			var extra []string
			for _, a := range s.Args[tool] {
				extra = append(extra, strings.ReplaceAll(a, "{work}", work))
			}
			found, sec, err := run(tool, hh, base, wordlists, mode, fuzz, out, *timeout, extra)
			r := score(s, tool, found)
			r.Elapsed, r.Requests, r.Security = time.Since(start), s.requests.Load(), sec
			if s.Note != nil {
				r.Note = s.Note()
			}
			if err != nil {
				r.Err = err.Error()
			}
			results = append(results, r)
			fmt.Fprintf(os.Stderr, "bench: %-12s %-10s found %2d/%-2d  false+ %-5d  requests %-6d  %s %s\n",
				s.Name, tool, r.TP, r.Truth, r.FP, r.Requests, r.Elapsed.Round(100*time.Millisecond), r.Err+" "+r.Note)
		}
	}
	report := render(sites, results)
	fmt.Println(report)
	if *md != "" {
		os.WriteFile(*md, []byte(report), 0o644)
	}
	fmt.Fprintln(os.Stderr, "bench: raw output kept in", work)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.TrimSpace(x) == s {
			return true
		}
	}
	return false
}

// run executes one tool and returns the URL paths it reported.
func run(tool, hh, base string, wordlists []string, mode string, fuzz bool, out string, limit time.Duration, extra []string) ([]string, map[string]int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var cmd *exec.Cmd
	switch tool {
	case "ffuf":
		target := base
		if !fuzz {
			target = base + "/FUZZ" // directory discovery
		}
		args := []string{"-u", target, "-ac", "-t", "40", "-of", "json", "-o", out + ".json", "-s", "-noninteractive"}
		if fuzz {
			if len(wordlists) > 1 {
				for i, w := range wordlists {
					args = append(args, "-w", fmt.Sprintf("%s:W%d", w, i+1))
				}
				args = append(args, "-mode", mode)
			} else {
				args = append(args, "-w", wordlists[0])
			}
		} else {
			args = append(args, "-w", wordlists[0], "-recursion", "-recursion-depth", "2")
		}
		cmd = exec.CommandContext(ctx, "ffuf", append(args, extra...)...)
	case "katana":
		args := append([]string{"-u", base, "-d", "3", "-jc", "-kf", "all", "-silent", "-nc", "-duc", "-o", out + ".txt"}, extra...)
		cmd = exec.CommandContext(ctx, "katana", args...)
	case "hellhound":
		args := []string{"-u", base, "-json", out + ".json", "-no-banner", "-no-progress", "-no-color"}
		if fuzz {
			for _, w := range wordlists {
				args = append(args, "-w", w)
			}
			if len(wordlists) > 1 {
				args = append(args, "-mode", mode)
			}
		} else {
			args = append(args, "-w", wordlists[0], "-crawl", "-depth", "2")
		}
		cmd = exec.CommandContext(ctx, hh, append(args, extra...)...)
	default:
		return nil, nil, fmt.Errorf("unknown tool %q", tool)
	}
	// At the time limit every tool gets Ctrl+C first, so one that reports
	// partial results on interrupt can do so; it is killed 30s later.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 30 * time.Second
	stdout, _ := os.Create(out + ".stdout")
	stderr, _ := os.Create(out + ".stderr")
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	stdout.Close()
	stderr.Close()
	if ctx.Err() != nil {
		err = errors.New("timed out")
	} else if err != nil && tool == "hellhound" {
		err = nil // hellhound exits non-zero only on bad input; a scan result is still written
	}

	var urls []string
	sec := map[string]int{}
	switch tool {
	case "ffuf":
		var doc struct {
			Results []struct {
				URL string `json:"url"`
			} `json:"results"`
		}
		if b, e := os.ReadFile(out + ".json"); e == nil {
			json.Unmarshal(b, &doc)
		}
		for _, r := range doc.Results {
			urls = append(urls, r.URL)
		}
	case "katana":
		urls = lines(out + ".txt")
	case "hellhound":
		var doc struct {
			Clusters []struct {
				Representative struct{ URL string }   `json:"representative"`
				Members        []struct{ URL string } `json:"members"`
			} `json:"clusters"`
			Crawl []struct {
				URL string `json:"url"`
			} `json:"crawl"`
			Known []struct {
				URL string `json:"url"`
			} `json:"known"`
			APICalls []struct {
				URL string `json:"url"`
			} `json:"api_calls"`
			SourceMaps []struct {
				URL string `json:"url"`
			} `json:"source_maps"`
			Security []struct {
				Type string `json:"type"`
			} `json:"security_findings"`
		}
		if b, e := os.ReadFile(out + ".json"); e == nil {
			json.Unmarshal(b, &doc)
		}
		for _, c := range doc.Clusters {
			urls = append(urls, c.Representative.URL)
			for _, m := range c.Members {
				urls = append(urls, m.URL)
			}
		}
		for _, c := range doc.Crawl {
			urls = append(urls, c.URL)
		}
		for _, k := range doc.Known {
			urls = append(urls, k.URL)
		}
		for _, a := range doc.APICalls {
			urls = append(urls, a.URL)
		}
		for _, m := range doc.SourceMaps {
			urls = append(urls, m.URL)
		}
		for _, f := range doc.Security {
			sec[f.Type]++
		}
		// Older versions only list crawled pages in the text output.
		crawlLine := regexp.MustCompile(`^\[\d{3}\] \(depth \d+\) (\S+)`)
		for _, l := range lines(out + ".stdout") {
			if m := crawlLine.FindStringSubmatch(l); m != nil {
				urls = append(urls, m[1])
			}
		}
	}
	return urls, sec, err
}

func lines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// norm reduces a reported URL to the path that is scored.
func norm(raw, host string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host != host {
		return "", false
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p, true
}

func score(s *site, tool string, found []string) result {
	host := fmt.Sprintf("127.0.0.1:%d", s.Port)
	r := result{Site: s.Name, Tool: tool, Truth: len(s.Truth)}
	seen := map[string]bool{}
	for _, raw := range found {
		p, ok := norm(raw, host)
		if s.FuzzPath != "" {
			if u, err := url.Parse(raw); err == nil && u.Host == host {
				p = u.RawQuery
			}
		}
		if !ok || seen[p] {
			continue
		}
		seen[p] = true
		switch {
		case s.Truth[p] != "":
			r.TP++
		case neutral(s, p):
		default:
			r.FP++
			if len(r.FPList) < 8 {
				r.FPList = append(r.FPList, p)
			}
		}
	}
	for p := range s.Truth {
		if !seen[p] {
			r.Missed = append(r.Missed, p)
		}
	}
	sort.Strings(r.Missed)
	return r
}

func neutral(s *site, p string) bool {
	for _, n := range s.Neutral {
		if p == n || (strings.HasSuffix(n, "/") && n != "/" && strings.HasPrefix(p, n)) {
			return true
		}
	}
	return false
}

func render(sites []*site, rs []result) string {
	var b strings.Builder
	b.WriteString("## Benchmark: hellhound vs ffuf vs katana\n\n")
	b.WriteString("Local targets with a known ground truth (`go run ./bench`). Same wordlist for every fuzzer (SecLists `common.txt`). ")
	b.WriteString("**Found** = real, interesting paths reported out of all that exist. **False +** = reported paths that do not exist or are not real pages.\n\n")
	for _, s := range sites {
		var rows []result
		for _, r := range rs {
			if r.Site == s.Name {
				rows = append(rows, r)
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s — %s\n\n| Tool | Found | False + | Requests | Time | Missed |\n|---|---|---|---|---|---|\n", s.Name, s.About)
		for _, r := range rows {
			missed := strings.Join(r.Missed, " ")
			if r.Err != "" {
				missed = "(" + r.Err + ") " + missed
			}
			fmt.Fprintf(&b, "| %s | %d / %d | %d | %d | %s | %s |\n", r.Tool, r.TP, r.Truth, r.FP, r.Requests, r.Elapsed.Round(100*time.Millisecond), missed)
		}
		for _, r := range rows {
			if len(r.FPList) > 0 {
				fmt.Fprintf(&b, "\n%s false positives include: `%s`", r.Tool, strings.Join(r.FPList, "` `"))
			}
		}
		var notes []string
		for _, r := range rows {
			if r.Note != "" {
				notes = append(notes, fmt.Sprintf("%s: %s", r.Tool, r.Note))
			}
		}
		if len(notes) > 0 {
			fmt.Fprintf(&b, "\n\nMeasured by the site: %s.", strings.Join(notes, "; "))
		}
		for _, r := range rows {
			if r.Tool == "hellhound" && len(s.Security) > 0 {
				var got []string
				for _, t := range s.Security {
					got = append(got, fmt.Sprintf("%s ×%d", t, r.Security[t]))
				}
				fmt.Fprintf(&b, "\n\nhellhound security findings: %s (ffuf and katana do not classify findings)", strings.Join(got, ", "))
			}
		}
		b.WriteString("\n\n")
	}
	return b.String()
}
