package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// readTargets reads one target per line from path ("-" means stdin).
// Blank lines and #-comments are skipped; a bare host gets https://.
func readTargets(path string) ([]string, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read -l file: %v", err)
		}
		defer f.Close()
		r = f
	}
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		t := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if !strings.Contains(t, "://") {
			t = "https://" + t
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out, sc.Err()
}

// stdinIsPiped reports whether targets are being piped in.
func stdinIsPiped() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice == 0 && (info.Mode()&os.ModeNamedPipe != 0 || info.Mode().IsRegular())
}

// perTargetFlags are output files that must not be shared between targets.
var perTargetFlags = map[string]bool{"json": true, "csv": true, "sarif": true, "resume": true}

var unsafeTag = regexp.MustCompile(`[^A-Za-z0-9.\-]+`)

// targetTag turns a URL into a file-name-safe tag, e.g. "app.example.com_8443".
func targetTag(t string) string {
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	t = strings.Trim(unsafeTag.ReplaceAllString(t, "_"), "_")
	if len(t) > 80 {
		t = t[:80]
	}
	return t
}

// withTag inserts tag before a file's extension: out.json -> out.TAG.json.
func withTag(path, tag string) string {
	ext := filepath.Ext(path)
	return strings.TrimSuffix(path, ext) + "." + tag + ext
}

// childArgs rebuilds the command line for one target: -l and -u are
// dropped, report and resume files get a per-target suffix.
func childArgs(fs *flag.FlagSet, args []string, target string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || !strings.HasPrefix(a, "-") || a == "-" {
			out = append(out, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		value, hasValue := "", false
		if k, v, ok := strings.Cut(name, "="); ok {
			name, value, hasValue = k, v, true
		}
		f := fs.Lookup(name)
		isBool := false
		if f != nil {
			if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
				isBool = true
			}
		}
		if !hasValue && !isBool && f != nil && i+1 < len(args) {
			i++
			value, hasValue = args[i], true
		}
		switch {
		case name == "l" || name == "u":
			continue
		case perTargetFlags[name] && hasValue:
			out = append(out, "-"+name, withTag(value, targetTag(target)))
		case hasValue && !isBool:
			out = append(out, "-"+name, value)
		case hasValue:
			out = append(out, "-"+name+"="+value)
		default:
			out = append(out, "-"+name)
		}
	}
	return append(out, "-u", target, "-no-banner")
}

// runMany scans each target in turn, each in its own hellhound process
// with the same options, so nothing (rate limits, scope state, resume
// files) leaks from one target into the next. Ctrl+C reaches the running
// scan, which reports what it has; no further targets are started.
func runMany(fs *flag.FlagSet, args, targets []string, mode string) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(errw, "hellhound: error: cannot find own executable: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	worst := 0
	for i, t := range targets {
		if ctx.Err() != nil {
			break
		}
		if mode == modeText {
			fmt.Fprintf(errw, "\nhellhound: ==== target %d/%d: %s ====\n", i+1, len(targets), t)
		}
		cmd := exec.Command(exe, childArgs(fs, args, t)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, os.Stdout, os.Stderr
		err := cmd.Run()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			fmt.Fprintf(errw, "hellhound: error: %s: %v\n", t, err)
			code = 1
		}
		if code == 130 || ctx.Err() != nil {
			return 130
		}
		if code == 2 {
			return 2 // invalid arguments: the same for every target
		}
		worst = max(worst, code)
	}
	return worst
}
