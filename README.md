# HELLHOUND

![Hellhound — calibrated recon that classifies what it finds](assets/wallpaper/hellhound-wallpaper-1080p.png)

```
██   ██  ███████  ██       ██       ██   ██  ███████  ██   ██  ██   ██  ██████
██   ██  ██       ██       ██       ██   ██  ██   ██  ██   ██  ███  ██  ██   ██
███████  █████    ██       ██       ███████  ██   ██  ██   ██  ██ █ ██  ██   ██
██   ██  ██       ██       ██       ██   ██  ██   ██  ██   ██  ██  ███  ██   ██
██   ██  ███████  ███████  ███████  ██   ██  ███████  ███████  ██   ██  ██████
```

**Calibrated recon that hunts, finds, and classifies what actually matters.**

[![Go Version](https://img.shields.io/badge/Go-1.21%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/securewithharshitrajput/hellhound/actions/workflows/ci.yml/badge.svg)](https://github.com/securewithharshitrajput/hellhound/actions/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-300%2B%20passing-brightgreen)](#testing)
[![Fuzz Tested](https://img.shields.io/badge/fuzz--tested-yes-blueviolet)](#testing)
[![Status: authorized testing only](https://img.shields.io/badge/use-authorized%20testing%20only-critical)](#legal--ethics)

`ffuf` fuzzes. `katana` crawls. **Hellhound calibrates, hunts, classifies, and tells you what's actually dangerous** — it auto-learns what "not found" looks like on *this specific target* so you read a handful of real hits instead of hand-tuning `-fc`/`-fs` against a wall of noise, and then it labels the dangerous ones: `[HIGH]` on an exposed `.env` or `.git/config`, `[MEDIUM]` on an open-redirect or dir-listing, `[LOW]` on `Server: nginx/1.21.3`.

---

## Why Hellhound exists

Pure brute force (ffuf) and pure crawling (katana) both treat every endpoint the same way. Hellhound doesn't:

| | ffuf / katana | **Hellhound** |
|---|---|---|
| Soft-404 filtering | Manual `-fc`/`-fs` tuning, or none | **Auto-calibrated** per directory — probes random paths first, learns the real "not found" shape |
| Duplicate findings | One line per hit, even for 200 identical templated pages | **Clustered** by response shape — 200 blog posts become 1 line with a count |
| Wordlist | Static, supplied by you | **Mined from the target itself** — robots.txt, linked JS, tech fingerprinting |
| **Multi-wordlist fuzzing** | ffuf's clusterbomb/pitchfork; katana can't | **Both modes, calibration included** — `-w users.txt -w roles.txt` fills `FUZZ` and `FUZZ2`; on a two-parameter API where misses are random JSON, hellhound filters the noise ffuf floods with |
| API surface | Guessed path by path | **Reads the target's own OpenAPI/Swagger spec or GraphQL schema directly** when exposed — one hit yields the entire route map |
| Virtual hosts | Not covered | **Calibrated Host-header fuzzing** finds internal vhosts DNS never advertised |
| Link crawling | katana crawls, ffuf can't | **Both, and they feed each other**: calibrated fuzzing *and* same-origin multi-hop crawling (`-crawl`) — a page reached by following a link also seeds the fuzz wordlist, so each phase strengthens the other |
| Mid-scan blocking | floods findings when a WAF/bot-wall kicks in partway | **Detects the hit-rate spike, re-calibrates against the target's new behavior, and drops the block-page flood** — the Vercel failure, handled automatically |
| **Dangerous classification** | discovers endpoints and stops | **Tier-A security checks**: exposed `.env` / `.git/config` / backup SQL / private keys (HIGH), directory listings, open-redirects, dangerous HTTP methods (OPTIONS → PUT/DELETE/PATCH/TRACE) (MEDIUM), framework-version headers (LOW) — findings land in the same report with severity labels so you triage the dangerous stuff first |
| **Tech-aware wordlists** | one static list for every target | **Identifies the stack** from data-driven, Wappalyzer-format rules — 35 built-in (CMS, frameworks, servers, CDNs, AWS), plus any Wappalyzer rules file you load — with version and confidence, then adds the paths that only matter on that stack (`/actuator/*` for Spring Boot, `/rails/info/routes` for Rails, `_profiler` for Symfony) and runs its stack-specific checks |
| Output | text / JSON | text, JSON, **CSV, and SARIF 2.1.0** (CI / GitHub code scanning) — one SARIF rule per finding type with GitHub's `security-severity`, deduplicated results with stable fingerprints; every finding carries the calibration stage that decided it and a confidence level |
| Engagement fit | ffuf has `-x`/`-rate`; katana limited | **Proxy (`-x`) for Burp/ZAP + true requests/sec rate limit (`-rate`)** to stay under WAF/bot thresholds |
| Resilience | — | Survives WAF deny pages, redirect-everything proxies, dead targets, and malformed input *by design*, not by luck (see [Testing](#testing)) |

---

## Benchmark: hellhound vs ffuf vs katana

Measured, not claimed. `go run ./bench` starts eight local sites with a known ground truth and runs all three tools against them — same wordlist for every fuzzer (SecLists `common.txt`, 4,751 words), each with the flags its own docs recommend (ffuf `-ac -recursion -recursion-depth 2`, katana `-d 3 -jc -kf all`, and `-hl` headless on spa-deep; hellhound `-crawl -depth 2`, plus `-render` on spa-deep and `-auth-profile -session` on auth-app, where ffuf and katana get the same session cookie). Requests, writes and logouts are counted by the sites themselves. The figures below are the run saved in [`bench/RESULTS.md`](bench/RESULTS.md); ffuf's calibration uses random probes, so its numbers shift slightly from run to run (e.g. 2–3/13 on rate-limited, 6–7/7 on soft-404, 2–3/3 on api-multi).

| Site | What makes it hard | ffuf | katana | **hellhound** |
|---|---|---|---|---|
| classic | hard 404s, leaked `.env`/`.git`, directory listings, a test copy | 13/13 · 23,766 req · 0.6s | 1/13 | **13/13 · 15,189 req · 0.2s** |
| soft-404 | every unknown path is a 200 page whose size changes every time | 6/7 · **3,643 false positives** · 0.2s | 1/7 | **7/7 · 0 false positives · 0.2s** |
| spa | catch-all app shell; endpoints only in JS, `robots.txt`, sitemap, headers | 4/11 | 5/11 | **11/11** |
| rate-limited | the classic site behind a 40 req/s limit answering 429 | 3/13 | 1/13 | **13/13** (7 min — the limit allows no faster) |
| api-params | `/api/user?id=FUZZ`; misses are 200 JSON with a random id and timestamp | 4/4 | — | 4/4 (tie) |
| api-multi | `/api/access?u=FUZZ&r=FUZZ2`, only specific pairs valid, random-JSON misses | 2/3 · **183 false positives** | — | **3/3 · 0 false positives** |
| spa-deep | bundled SPA: lazy chunks, an exposed source map, API calls built at run time, GraphQL, a WebSocket, and writes a scanner must not send | 1/15 | 4/15 · **sent 2 writes** | **15/15 · 0 writes** |
| auth-app | everything behind a login with a sliding session cookie; `/logout` linked from the home page | 11/11 · **12,199 false positives** | 0/11 · **logged itself out** | **11/11 · 0 false positives · stayed logged in** |

On the classic site hellhound also classifies what it found — 5 sensitive files, 2 directory listings, the exposed site copy and a password form posting over HTTP; on spa-deep it reports the exposed source map. ffuf and katana report URLs only.

Raw speed, plain 404 server, 30,000 words, no recursion: hellhound ≈ 90,000 req/s, ffuf ≈ 47,000 req/s.

Where they are still ahead: ffuf's console can change any filter mid-scan (hellhound's pauses, re-rates and promotes filtered clusters); katana's browser clicks through pages and submits POST/JS-driven forms, which hellhound's `-render` never does by design (it blocks every write the page attempts); katana can log in by itself from a username and password, where hellhound takes the session you give it; and katana ships thousands of technology signatures where hellhound's built-in pack has 35 (load a Wappalyzer-format rules directory with `-tech-rules` for more). On the soft-404 site hellhound now matches ffuf's 0.2s while filtering all 3,643 of the pages ffuf reports; it took 4.6s before a per-response regex compile was removed, and 0.5s before the not-found token matcher was rewritten without regular expressions.

## How calibration actually works

Before Hellhound ever fuzzes a directory, it sends a handful of requests for paths that are almost certainly fake — then fingerprints the response (status code + a SimHash of the body, with the requested path itself redacted so an echoed-back "not found: /your-guess" page doesn't look unique every time). Every real candidate gets compared against that learned baseline. Only genuine deviations get reported.

- **Pages that change on every request** (random recommendations, request ids, timestamps) switch that directory to a vocabulary model: a response made of the not-found page's own words is a miss. hellhound keeps sampling until two batches of probes in a row teach it no new word (at most 30 more requests), and a subdirectory whose not-found pages are the site's own also takes the site's vocabulary, so a not-found page that happens to show words one directory's sample missed is still recognised. A directory with a different not-found page keeps only its own words.
- **JSON answers are compared by structure.** An API miss such as `{"error":"user 55 not found","request_id":"9f3a…","ts":"…"}` has the same keys every time and some values that never change; a hit has other keys, or the same keys with a different fixed value (`{"found":true}` against `{"found":false}`).
- **Recursion only goes into real directories.** A `/x` → `/x/` redirect or a real index at `/x/` gets a full pass. A plain page gets a ~110-word sample of common child names first (so Flask-style `/admin` + `/admin/users` is still found) and a full pass only if the sample hits.
- **A directory that lists its own files is read, not guessed.** Every entry of the listing is checked (including names no wordlist has) and no wordlist pass runs there.

```mermaid
flowchart LR
    A[Target] --> B["Calibrator<br/>(probe random fake paths)"]
    B --> C["Learned baseline<br/>(status + SimHash shape)"]
    A --> D["Wordlist engine<br/>(seed + mined from JS/robots.txt)"]
    D --> E["Discovery engine<br/>(concurrent, backoff-aware)"]
    C --> F{Classify}
    E --> F
    F -->|matches baseline| G[discarded as noise]
    F -->|genuinely different| H["Clustering<br/>(dedupe by shape)"]
    H --> I[Report]
    A --> J["API probe<br/>(OpenAPI / GraphQL)"]
    A --> K["VHost probe<br/>(Host-header fuzzing)"]
    J --> I
    K --> I
```

---

## Install

```bash
go install github.com/securewithharshitrajput/hellhound/cmd/hellhound@v0.14.0
```

(Pin to a tagged version like `@v0.14.0` rather than `@latest` — Go's module proxy caches version lookups, and `@latest` against an untagged commit can serve a stale result until the proxy's cache naturally refreshes. A tagged release doesn't have that problem.)

This drops a `hellhound` binary into `$(go env GOBIN)` (usually `~/go/bin`) — the same place `ffuf`/`katana` live. Make sure that's on your `PATH` and you're done:

```bash
hellhound -u http://target.tld
```

**Prebuilt binaries (no Go needed):** every tagged version has archives for Linux, macOS and Windows (amd64 and arm64) with a `SHA256SUMS` file on the [Releases page](https://github.com/securewithharshitrajput/hellhound/releases). Download, verify the checksum, unpack, and put `hellhound` on your `PATH`.

Release archives are built by [GoReleaser](https://goreleaser.com) from [`.goreleaser.yaml`](.goreleaser.yaml): static binaries (`CGO_ENABLED=0`), so they run on any machine of that OS and architecture with nothing else installed. To build them all locally: `goreleaser release --snapshot --clean` (output in `dist/`).

**From source:**

```bash
git clone https://github.com/securewithharshitrajput/hellhound.git
cd hellhound
go install ./cmd/hellhound
```

---

## Quick start

```bash
# Basic scan — calibration, mining, clustering, API + nothing else needed
hellhound -u http://target.tld

# Bring your own wordlist, try backup extensions, raise concurrency
hellhound -u https://target.tld -w wordlist.txt -ext .bak,.old,.zip -c 60

# Two wordlists: FUZZ from users.txt, FUZZ2 from roles.txt (clusterbomb = every pair)
hellhound -u 'https://target.tld/api?user=FUZZ&role=FUZZ2' -w users.txt -w roles.txt -mode clusterbomb

# Hunt internal virtual hosts on a box you already have an IP for
hellhound -u http://10.0.0.5 -vhosts vhosts.txt

# Fuzz AND crawl — find guessable paths and link-only pages in one run
hellhound -u https://target.tld -crawl

# Route through Burp for inspection, throttled to stay under WAF thresholds
hellhound -u https://target.tld -x http://127.0.0.1:8080 -k -rate 20

# Authenticated scan behind an auth header, self-signed dev cert
hellhound -u https://staging.internal -H "Authorization: Bearer <token>" -k

# Authenticated scan from a credentials file, with session-expiry detection
hellhound -u https://staging.internal -auth-profile auth.conf -auth-name admin -session -crawl -resume scan.state

# Save structured output — JSON, CSV, and SARIF (for CI code scanning) at once
hellhound -u http://target.tld -json out.json -csv out.csv -sarif out.sarif

# FUZZ anywhere: a query parameter, a POST body, a header — calibrated like paths
hellhound -u "https://api.target.tld/user?id=FUZZ" -w ids.txt
hellhound -u https://target.tld/login -d "user=admin&pass=FUZZ" -w passwords.txt
hellhound -u https://target.tld/api/v1/me -H "X-Api-Version: FUZZ" -w versions.txt
```

Sample run:

```
hellhound: mining robots.txt + homepage + linked JS for target-derived words...
hellhound: mined 3 additional word(s) from the target itself
hellhound: detected technologies: Nginx 1.24.0, WordPress 6.4.2, PHP
hellhound: injected 18 tech-specific word(s)
hellhound: calibrating + scanning http://target.tld with 115 words x 2 extensions (depth=2, concurrency=40)
hellhound: done in 591ms, sent 13208 requests (0 backoff pauses)

hellhound: running Tier-A security checks (sensitive files, dir listings, dangerous methods, open-redirect, info-disclosure)...
hellhound: security checks done in 94ms — 6 finding(s)

hellhound: 21 findings in 9 cluster(s) for http://target.tld

  [200] http://target.tld/admin/users                    len=88     status 200 does not match any calibrated baseline shape
  [200] http://target.tld/api/internal/billing-export    len=104    status 200 does not match any calibrated baseline shape (+2 similar)
  [200] http://target.tld/swagger.json                   len=117    status 200 does not match any calibrated baseline shape

[security] 6 finding(s):
  [HIGH  ] sensitive-file  http://target.tld/.env
        environment file commonly contains database and API credentials
        evidence: variables: APP_ENV, DB_PASSWORD, SECRET_KEY (values redacted)
  [HIGH  ] sensitive-file  http://target.tld/.git/config
        .git directory exposed — attacker can reconstruct full source tree
        evidence: [core]
  [MEDIUM] dangerous-methods  http://target.tld/api/users
        server advertises PUT, DELETE, PATCH via OPTIONS Allow header
        evidence: GET, POST, PUT, DELETE, PATCH, OPTIONS
  [MEDIUM] dir-listing  http://target.tld/uploads/
        directory listing enabled — every filename in this directory is enumerable
  [MEDIUM] open-redirect  http://target.tld/go?url=https://legit.example.com/
        parameter url is reflected into the Location header without validation
  [LOW   ] info-disclosure  http://target.tld
        Server header exposes server software and version: nginx/1.21.3

[openapi] spec found at /swagger.json — 5 routes declared:
    GET     /orders
    GET     /users
    POST    /users
    DELETE  /users/{id}
    GET     /users/{id}

[graphql] introspection enabled at /graphql — 3 root fields exposed:
    Mutation.deleteUser
    Query.listOrders
    Query.user
```

The banner at the top is randomized per run (Metasploit-style rotating tips) and auto-switches to a plain single line when stdout isn't a real terminal, so piping output never pollutes your logs.

---

## Flags

| Flag | Default | What it does |
|---|---|---|
| `-u` | *(required unless `-l` or piped)* | Target base URL |
| `-l` | — | File with one target per line (`-` = stdin). Targets can also simply be piped in. Each is scanned in turn with the same options; `-json`/`-csv`/`-sarif`/`-resume` files get a per-target suffix (`out.json` → `out.app.example.com.json`) |
| `-jsonl` | `false` | Print results as JSON lines on stdout — one object per finding, known page, crawled URL, form, security finding, OpenAPI spec and GraphQL endpoint, each with `type` and `target` |
| `-silent` | `false` | Print only result URLs on stdout, one per line, deduplicated; no banner, log or summary (errors still go to stderr). With `-jsonl`, only the JSON lines |
| `-w` | — | Wordlist file, one word per line, **repeatable**. In discovery mode the files are merged with the built-in seed and mined words. In FUZZ mode each `-w` feeds one placeholder: the first fills `FUZZ`, the second `FUZZ2`, … |
| `-mode` | `clusterbomb` | FUZZ mode with several `-w`: `clusterbomb` tries every combination, `pitchfork` walks the lists in lockstep and stops at the shortest |
| `-c` | `40` | Concurrent requests (1–1000) |
| `-depth` | `2` | Max recursion depth (`0` = scan only the given directory) |
| `-calibrate` | `6` | Calibration probes per directory (minimum 2; more are sent automatically when the not-found pages disagree) |
| `-ext` | — | Comma-separated extensions to try, e.g. `.php,.bak,.old` |
| `-H` | — | Custom header, repeatable: `-H "Name: value"` |
| `-k` | `false` | Skip TLS verification (self-signed dev/staging certs **only** — never on production scope) |
| `-x` | — | Route all requests through an HTTP proxy, e.g. `http://127.0.0.1:8080` for Burp/ZAP (HTTPS through Burp usually also needs `-k`) |
| `-rate` | `0` | Max requests/sec across all workers (0 = unlimited) — stay under a target's rate-based WAF/bot thresholds |
| `-timeout` | `10s` | Per-request timeout |
| `-maxbody` | `512` (KB) | Max response body to read — raise it if a large OpenAPI/GraphQL spec looks truncated |
| `-vhosts` | — | Candidate-hostnames file for virtual-host discovery against `-u` |
| `-crawl` | `false` | Crawl real `<a href>`/`src`/`action` links (same-origin, multi-hop) to find linked pages no wordlist could guess |
| `-crawl-depth` | `3` | Max link-following depth when `-crawl` is set |
| `-crawl-max` | `500` | Max total pages to fetch when `-crawl` is set |
| `-no-mine` | `false` | Skip mining robots.txt/homepage/JS for target-derived words |
| `-no-tech` | `false` | Skip technology detection, its words and its checks |
| `-tech-rules` | — | Extra technology rules in Wappalyzer format: a `.json` file, or a directory of them with `categories.json` (see [Technology detection](#technology-detection)) |
| `-no-security` | `false` | Skip Tier-A security checks (sensitive files, dir listing, dangerous HTTP methods, open-redirect, info-disclosure headers) |
| `-no-banner` | `false` | Suppress the startup banner |
| `-no-color` | `false` | Plain output without colours. Colour is only used on a terminal anyway (never in files, pipes or JSON/CSV/SARIF); `NO_COLOR=1` does the same, `FORCE_COLOR=1` forces it on (e.g. for `| less -R`) |
| `-json` | — | Write the full clustered JSON report (incl. security findings) to this path |
| `-csv` | — | Write findings as CSV (one row per finding, security findings tagged `security`) to this path |
| `-sarif` | — | Write findings as SARIF 2.1.0 to this path (for CI / GitHub code scanning) |
| `-mc` | — | Always report these status codes, even when calibration judged them to be the not-found page: `-mc 401,403`, `-mc 500-599` |
| `-fc` | — | Never report these status codes: `-fc 404,418`, `-fc 300-399`. Wins over `-mc` |
| `-fs` | — | Never report responses whose body is exactly this many bytes: `-fs 0,1234` |
| `-scope` | — | Scope file: the hosts and paths the scan may touch, with `!` exclusions. Enforced on every request (see [Scope](#scope)) |
| `-resume` | — | State file, saved after every completed directory and every 10 seconds inside one. If it exists, the scan continues from it (see [Resume](#resume)) |
| `-render` | `false` | With `-crawl`: drive each page in a local headless Chrome/Chromium — follow links that exist only after its JavaScript ran, capture its XHR/fetch/WebSocket/GraphQL calls, visit its client-side routes; strictly read-only (see [Rendering](#rendering)) |
| `-render-browser` | auto | Path or name of the browser binary for `-render` |
| `-config` | — | Config file, one `name = value` per line for any flag; the command line overrides it |
| `-profile` | — | Preset defaults: `quick`, `deep` or `gentle`; a config file and the command line override it |
| `-no-progress` | `false` | Do not draw the live progress line (it is only drawn on a terminal) |
| `-max-time` | `0` | Stop discovery (mining, crawl, fuzzing) after this long, e.g. `10m`, then still run the security checks and report; `0` = no limit |
| `-crawl-similar` | `5` | Follow at most this many links per URL pattern (`/products/{id}`, `/blog/{id}`…); `0` = unlimited |
| `-fw` | — | Never report responses with exactly this many words: `-fw 12,3000` |
| `-fl` | — | Never report responses with exactly this many lines: `-fl 1,57` |
| `-fr` | — | Never report responses whose body matches this regex: `-fr "Access denied"`. Wins over `-mr` |
| `-mr` | — | Always report responses whose body matches this regex, even when calibration judged them to be the not-found page |
| `-mt` | — | Always report responses whose time matches, in milliseconds: `-mt ">2000"`. A slow answer to one guessed value is how blind time-based bugs show |
| `-ft` | — | Never report responses whose time matches: `-ft ">5000"`, `-ft "<10"`. Wins over `-mt` |
| `-p` | — | Pause before every request, in seconds: `-p 0.5`, or a random range `-p 0.5-2` for targets that ban steady machine-like traffic |
| `-replay-proxy` | — | Send every hit once more through this proxy (`http://127.0.0.1:8080` for Burp/ZAP), exactly as it was found — method, headers and body — so the proxy history holds only what matters. Crawled pages and live archived URLs are replayed as GETs |
| `-passive` | `false` | Also collect the URLs public archives recorded for the host — Wayback Machine, Common Crawl, AlienVault OTX — check which still answer, and feed them to the crawl and the wordlist. **Sends the hostname to those services.** OTX needs a free key in `OTX_API_KEY` |
| `-passive-sources` | `wayback,commoncrawl,otx` | Archives to query with `-passive` |
| `-passive-max` | `2000` | Most archived URLs checked on the live site (similar URLs are first capped per pattern by `-crawl-similar`) |
| `-auth-profile` | | File of named credential profiles (cookies, bearer token, basic auth, headers) used by every phase, with session-expiry detection (see [Authenticated scans](#authenticated-scans)) |
| `-auth-name` | | Profile to use from `-auth-profile` (default: the only one, or `[default]`) |
| `-session` | `false` | Keep the cookies the site sets and send them back, like a browser — for sites that hand out a session or anti-bot cookie on the first visit |
| `-subdomains` | `false` | Let the crawl and `-passive` cover the target's root domain and all its subdomains (`www.example.com` → `api.example.com`); fuzzing stays on `-u`. Use with a tight `-scope` on shared domains |
| `-X` | `GET` (`POST` with `-d`) | HTTP method in FUZZ mode |
| `-d` | — | Request body in FUZZ mode, e.g. `-d 'user=admin&pass=FUZZ'` |
| `-show-assets` | `false` | List every static asset found by `-crawl` instead of one summary line |
| `-show-known` | `false` | Also list hits that are pages the site already publishes (sitemap, crawled links, homepage assets, `robots.txt`); by default only discoveries are listed |
| `-no-auto-throttle` | `false` | Do not slow down automatically when the target starts timing out |
| `-explain-cal` | `false` | Explain calibration: why each finding was reported (deciding stage, the not-found baseline it was compared with, page-shape distance against the limit, new-word ratio, or JSON keys added/missing against the not-found answer), plus every group of responses that was filtered out, with a sample URL. Adds a `calibration` object to JSON findings and a `suppressed` list to the JSON report (see [Checking the filtering](#checking-the-filtering)) |
| `-no-interactive` | `false` | Turn off the keyboard console (see [Interactive console](#interactive-console)) |
| `-version` | | Print the version and exit |

### Reading the output

On a terminal, hellhound colours what matters so a long scan can be read at a glance:

| Colour | Means |
|---|---|
| green `[200]` | the path exists and answered normally |
| cyan `[301]` | a redirect — often a directory (`/x` → `/x/`) or a login wall |
| yellow `[401]` `[403]` | exists but protected |
| magenta `[4xx]` | other client errors |
| red `[500]` | the path exists and the server failed handling it |
| white on red `[HIGH]` · orange `[MEDIUM]` · yellow `[LOW]` · grey `[INFO]` | security finding severity |
| `▶` bold | a phase is starting · `✓` green: a phase finished · `!` yellow: a warning · `x` red: an error |

### Tier-A security findings

Hellhound classifies each endpoint it discovers against a dedicated set of security probes and content checks. Everything that triggers lands in the `[security]` block of stdout and (with their severity preserved) in the JSON/CSV/SARIF outputs. The checks are:

| Check | What it looks for | Typical severity |
|---|---|---|
| **sensitive-file** | `.env`, `.git/config`, `.htpasswd`, `backup.sql`, `/id_rsa`, `wp-config.php.bak`, Terraform state, `/credentials.json`, 40+ well-known dangerous paths — each confirmed by content markers (no soft-404 false positives) | HIGH |
| **dir-listing** | Response body matches the directory-index fingerprint of Apache, nginx, Python and Express (`serve-index`); folders found behind a `/x` → `/x/` redirect are opened to check. Raised to HIGH, naming the files, when the listing shows backups, dumps, keys, logs or password vaults (`.sql`, `.bak`, `.tar.gz`, `.pem`, `.kdbx`, rotated `.log.*`…) — every filename enumerable, non-linked backups exposed | MEDIUM |
| **dangerous-methods** | `OPTIONS` on each discovered endpoint; flags any `Allow:` header advertising `PUT` / `DELETE` / `PATCH` (MEDIUM) or `TRACE` alone (LOW, XST primitive) | MEDIUM / LOW |
| **open-redirect** | Any discovered URL whose query carries a redirect-shaped parameter (`url`, `next`, `redirect`, `redirect_uri`, `goto`, `return`, `callback`, …) is re-sent with a canary external URL; a 3xx `Location:` reflecting it is flagged | MEDIUM |
| **exposed-copy** | A discovered `/test/`, `/staging/`, `/old/`, `/backup/`, `/dev/`… that serves a public HTML site. MEDIUM when its `<title>` matches the live homepage (a full copy of the site, usually running older code), LOW otherwise | MEDIUM / LOW |
| **monitoring / debug endpoints** | `/metrics` (Prometheus), `/actuator/env` and `/actuator/heapdump` (Spring Boot), `/server-status`, `/server-info`, `/phpinfo.php` — each confirmed by content, not just a `200` | MEDIUM / HIGH |
| **headers / CORS** | On the start page: CORS that reflects any Origin with credentials, or trusts `null` (HIGH); no clickjacking protection or the obsolete `X-Frame-Options: ALLOW-FROM`; HTTPS without HSTS; `Permissions-Policy` granting camera/microphone/geolocation to `*`; session cookies without `Secure`/`HttpOnly` (LOW); no CSP, no `nosniff` (INFO) | HIGH / LOW / INFO |
| **info-disclosure** | `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Rails-Version`, `X-Generator`, `X-Application-Context`, etc. — deduplicated per host so a 10,000-request scan doesn't flood with the same banner | LOW / INFO |
| **source-map** | A public JavaScript source map (see [Bundles, chunks and source maps](#bundles-chunks-and-source-maps)) | MEDIUM with embedded source, else LOW |
| **tech-exposure** | A debug, admin or status endpoint of the detected stack — Spring actuator, Laravel Ignition/Telescope, Symfony profiler, Django `DEBUG`, Werkzeug console, Rails info, ASP.NET trace (see [Technology detection](#technology-detection)) | HIGH / MEDIUM / LOW |

These checks are built to stay quiet on targets that answer `200` for everything (single-page apps, WAF block pages, catch-all routers):

- **sensitive-file** needs a file-specific structural match (an env assignment line, a key header, a file magic, a JSON key), rejects HTML documents, and rejects any response shaped like what the target returns for random nonexistent files.
- **dangerous-methods** probes a random nonexistent path per origin; a blanket `Allow` header is reported once for the origin instead of once per URL.
- **open-redirect** requires the `Location` host to be the canary itself — a same-site bounce that carries the parameter along (`/login?next=...`) is not flagged.
- **info-disclosure** reports per-response values (`X-Runtime`, `X-Varnish`, `Via`, ...) once per host.
- Evidence never repeats secret values: env files list variable names only, and excerpts stop at the matched marker.

### Technology detection

hellhound identifies the stack from answers it already has: the start page and one request for a page that does not exist (error pages name their server and framework more readily than anything else — nginx's footer, Spring's Whitelabel page, Django's debug page, FastAPI's `{"detail":"Not Found"}`). Rules match response headers, cookie *names* (a cookie's value is never read into a report), `<meta>` tags, the HTML, script URLs and the URL, in the Wappalyzer format: versions come from capture groups (`nginx/1.25.3` → `Nginx 1.25.3`), each match adds to a 0–100 confidence, and a technology implies others (`Laravel` → `PHP`, `Next.js` → `React`, `Node.js`).

The built-in pack — written for hellhound, MIT-licensed like the rest of the code — covers WordPress, Drupal, Joomla, Django, Flask/Werkzeug, FastAPI/Uvicorn, Rails, Laravel, Symfony, Spring Boot, ASP.NET, Express, Next.js, Nuxt, Vite, React, Vue, Nginx, Apache httpd, Tomcat, IIS, Caddy, Cloudflare, CloudFront, S3, ALB and the languages beneath them. For more, point `-tech-rules` at Wappalyzer-format rules (a file, or a directory of `a.json`…`z.json` with `categories.json`); patterns Go's regular expressions cannot compile (look-arounds) are skipped and counted.

A detection at 50% confidence or more brings that stack's words into the fuzzing and runs its checks — read-only GET requests that report a **tech-exposure** finding only when the answer carries the exposure's own marker (and is not the site's catch-all page):

| Stack | Checks |
|---|---|
| Spring Boot | `/actuator` index, `/actuator/mappings`, `/actuator/configprops`, `/actuator/threaddump` (`/actuator/env` and `/heapdump` are sensitive-file checks) |
| Laravel | Ignition `/_ignition/health-check`, Telescope, Horizon, `storage/logs/laravel.log` |
| Symfony | the `/_profiler` |
| Django | `DEBUG = True` on the error page, the admin login |
| Werkzeug / Flask | the interactive debugger `/console` |
| Rails | `/rails/info/properties`, `/rails/info/routes` (development mode) |
| ASP.NET | `trace.axd`, `elmah.axd` |
| WordPress | REST API user listing, public `debug.log`, XML-RPC |
| Drupal / Joomla | version-revealing `CHANGELOG.txt` / manifest |
| Vite | a development server answering in production |
| nginx / Tomcat | `stub_status`, the manager application |
| Amazon S3 | a publicly listable bucket |

Detected technologies appear in the text output (one line; `-explain-cal` adds each one's confidence and evidence), in JSON (`technologies`), as `technology` rows in CSV, and in the SARIF run properties.

### Report formats

- **JSON**: every finding has `stage` (the calibration check that decided it, e.g. `no-baseline-match`, `new-redirect`) and `confidence` — `high` when the answer matches no not-found shape at all, `medium` for a new redirect or a cluster you promoted, `low` when the directory could not be calibrated. A `summary` object counts findings, clusters, findings by confidence and by severity, technologies, and (with `-explain-cal`) the responses filtered out. `-explain-cal` also adds each finding's full `calibration` evidence.
- **CSV**: one row per finding with `confidence`, `stage`, `cluster` and `cluster_size` columns; security findings and technologies as their own rows.
- **SARIF 2.1.0**: one rule per finding type, with a default level and GitHub's `security-severity` (from the most severe finding of that type); each result names its rule by id and index, carries `partialFingerprints` so the same exposure is recognised across runs, and properties (status, confidence, stage, cluster size, severity). Identical findings are written once.

Hellhound also refuses to "scan" a target it cannot reach: an unreachable host or a URL without `http://`/`https://` ends the run with an error and a non-zero exit code instead of a clean-looking `0 findings`.

---

## Testing

This isn't "it compiled, ship it." The analyzer and engine were deliberately put through conditions that find real bugs, not just happy paths:

- **Fuzz testing** (`go test -fuzz`): 22 targets over everything that parses what a target or a file controls. They cover the normalizer and calibrator, the OpenAPI and GraphQL parsers, link extraction, source maps and chunk tables, the DevTools WebSocket framing and JSON-RPC dispatch, Wappalyzer-format rule files and auth profiles. That is millions of runs against malformed input, including invalid UTF-8. Every bug the fuzzer has found stays as a regression case: a crash on invalid UTF-8, and an auth profile that accepted a control character no request can carry.
- **Differential fuzzing**: the fast paths are checked against the simple code they replace. The hand-written token matcher and byte-search redaction must produce exactly what one combined regular expression produces, on any input.
- **Race detector** (`-race`) on every test, including the concurrent worker pool, the backoff/pause logic and the session-expiry guard.
- **A real browser**: `-render` is tested end to end against a local single-page app with real Chrome. Every endpoint is found and not one write reaches the server. Chrome must not outlive a timeout, a cancelled scan, a failed report or the death of hellhound itself.
- **Real blackhole/timeout targets**: the tool must not silently hang for minutes against an unresponsive host. Testing found and fixed a sequential-probing bug that did exactly that.
- **WAF/deny-page and redirect-everything targets**: calibration must suppress the noise instead of flooding the report.
- **50,000-word stress test** against a live server, which found and fixed a ~0.1% false-positive edge case in redaction ordering.
- **Goroutine leak checks** across repeated scans, cancelled scans, a session that expired, and a crawl stopped mid-render.
- **Golden outputs**: every output format of a fixed set of scans is compared byte for byte before each change lands.

Over 300 tests and 22 fuzz targets pass. Every Tier-A detector carries fingerprint, false-positive-rejection and catch-all-target regression tests. `go vet` and `gofmt` are clean on Linux, macOS and Windows. CI ([`ci.yml`](.github/workflows/ci.yml)) runs all of it on the oldest supported Go (1.21) and the current release, cross-compiles all six release targets, and checks the release configuration.

```bash
go test ./...
go test ./... -race
go test ./internal/analyze/ -fuzz FuzzNormalizeMatchesRegex -fuzztime 30s
```

---

## FUZZ mode and multiple wordlists

Put `FUZZ` anywhere in `-u` (path, query, subdomain), a header or the body and hellhound switches from directory discovery to a single calibrated request template. Misses are learned first, so a target that answers every guess with a 200 JSON error is still readable.

```bash
# one list, one parameter (ffuf's classic mode, with calibration)
hellhound -u 'https://api.tld/user?id=FUZZ' -w ids.txt

# replay a Burp request verbatim, fuzzing the marked spot
hellhound -request login.req -request-proto https -w passwords.txt

# two lists fill FUZZ and FUZZ2
hellhound -u 'https://api.tld/access?user=FUZZ&role=FUZZ2' -w users.txt -w roles.txt -mode clusterbomb
```

- **`clusterbomb`** (default) tries the cartesian product — every user with every role. The progress line and the startup log show the product before it starts, so a large run is not a surprise.
- **`pitchfork`** walks the lists in lockstep and stops at the shortest — pair line 1 of each list, then line 2, and so on.
- The template must use as many placeholders as there are `-w` flags (`FUZZ`, `FUZZ2`, `FUZZ3`, …); a mismatch is rejected before any request is sent.
- Calibration covers every placeholder, and a random-JSON "not found" is filtered by shape, not size — which is why the `api-multi` benchmark row finishes at 0 false positives where ffuf's `-ac` produces 182.

---

## Pipelines

hellhound reads targets from a file or a pipe and writes machine-readable results, so it slots into the usual recon chain:

```bash
subfinder -d example.com -silent | httpx -silent | hellhound -silent -crawl          # every discovered URL, one per line
cat targets.txt | hellhound -jsonl -crawl | jq 'select(.type=="security")'         # just the security findings
hellhound -l targets.txt -crawl -json reports/scan.json                             # one JSON report per target
hellhound -u https://app.example.com -silent -crawl | nuclei -silent                # feed discovered URLs to nuclei
```

Each target runs in its own hellhound process, so rate limits, scope state and resume files never leak between targets. Ctrl+C stops the running scan (which still reports what it found) and starts no further targets.

## Scope

`-scope file` confines the scan. The file has one rule per line; blank lines and `#` comments are ignored, and a leading `!` makes a rule an exclusion:

```
# what this engagement covers
app.example.com
*.dev.example.com
api.example.com:8443
https://shop.example.com/store/

# never touch these
!/logout
!/admin/billing
!*/delete*
```

| Rule form | Matches |
|---|---|
| `example.com` | that host, any port, any path |
| `*.example.com` | any subdomain |
| `example.com:8443` | that host on one port |
| `https://example.com/app/` | scheme, host and a path prefix |
| `/admin` | a path prefix (segment-bounded: not `/administrator`) on any allowed host |
| `*/delete*`, `/api/*/export` | a path glob; `*` matches any run of characters |

A URL is in scope when no exclusion matches and, if the file has any non-exclusion rule, one of them does. Exclusions always win. Paths are matched after percent-decoding. The check sits inside the HTTP engine, so fuzzing, crawling, security probes and API probing are all covered; requests that fall outside are not sent and are counted at the end. Hellhound refuses to start if the target itself is out of scope.

Independently of any scope file, hellhound only sends requests to the target's own host and port: a link, redirect or sitemap entry cannot pull the scan elsewhere.

## Resume

```bash
hellhound -u https://target.tld -w big.txt -resume scan.state
```

The state file is written (atomically) each time a directory finishes, every 10 seconds inside a directory, and when the scan is interrupted. If the scan is interrupted, run the same command again: completed directories and their findings are loaded, and the scan continues inside the directory that was in progress, without sending again the requests that were already answered (at most the few that were in flight when it stopped are repeated). On a large wordlist against a slow or rate-limited target, that is the difference between losing seconds and losing hours. The saved scan's wordlist, extensions, depth and calibration size are reused so the continuation tests the same candidates. The file is removed when the scan completes, and a state file from a different target is rejected.

## Authenticated scans

Most of an application sits behind its login. `-auth-profile` reads credentials from a file, so they stay out of your shell history and can be renewed while a scan runs:

```ini
# auth.conf — chmod 600 (hellhound warns if other users can read it)
[admin]
cookie = session=8f2c...; csrftoken=Zk1...   # repeatable
header = X-Tenant: acme                      # repeatable
check  = /account                            # a page only a logged-in user sees

[api]
bearer = $API_TOKEN                          # $VAR and ${VAR} come from the environment
check  = /api/v1/me

[reader]
basic  = reader:${READER_PASSWORD}
login  = /corp/portal                        # an extra login path for this site
```

The profile is used by every phase: the crawl, fuzzing, the security checks and the `-render` browser. hellhound prints only what a profile carries (`profile admin: cookies session, csrftoken; header(s) X-Tenant`), never a value. With `-session`, the profile's cookies seed the cookie jar, so a session cookie the site rotates as you use it stays current. Without it they are sent as a fixed `Cookie` header. Command-line `-H` headers win over the profile's.

At the start, hellhound requests the `check` page once to make sure the credentials work. Words and links that would end the session (`logout`, `signout`, `/session/destroy`...) are left out of the scan.

**Session-expiry detection.** Sessions expire mid-scan. When they do, every guess starts answering `401`/`403` or redirecting to the login page. Those answers differ from the logged-in "not found" page, so a fuzzer reports thousands of them while every page behind the login goes untested. hellhound watches for the shift. Answers that look logged out (401/403, a redirect to a login or SSO page, a page with a password field) are held back, not reported. After a run of them, one request to the `check` page settles it:

- **The session is still valid**: the site really answers that way. The held answers are asked once more (a session that only blipped now answers normally) and then reported as usual, and hellhound becomes slower to suspect that site again.
- **The session expired, in a terminal**: the scan pauses and says so. Put fresh credentials in the profile file and press `p`. hellhound re-reads the file, checks the new session, sends the held requests again and carries on. Requests that were sent with the old credentials are sent again too, so nothing answered by the expired session is reported.
- **The session expired, unattended** (`-silent`, CI, a pipe): directory discovery stops and exits with code 3. Nothing answered after the expiry is reported, and the security checks and API probing are skipped because they would run logged out. With `-resume`, renew the credentials and run the same command again: the scan continues exactly where the session ended.

## Interactive console

When hellhound runs in a terminal (both the keyboard and the screen; not with `-silent`, piped input, or `-no-interactive`), single keys steer the scan without restarting it:

| Key | Action |
|---|---|
| `p` | Pause / resume sending requests (pausing is immediate, including requests waiting for a rate slot) |
| `+` / `-` | Raise / lower the request rate limit (1 → 2 → 3 → 5 → 10 → … → 1000 → no limit). With no limit set, `-` starts just below the rate being sent |
| `s` | Status: phase, current directory, requests sent and the rate over the last few seconds, findings, suppressed responses |
| `c` | Cluster inspector: every group of filtered-out responses with its count and the reason. Type a number and Enter to see that group's sample response, `p<number>` and Enter to promote the group back into the findings (its responses so far, and every later one like them), Enter to close. The scan keeps running; its log is held until you close the inspector |
| `q` | Stop now and write the partial report (like Ctrl+C; exit code 130) |
| `h` | Key help |

The terminal is put back exactly as it was when the scan ends, on Ctrl+C, and on `q`.

## Checking the filtering

Calibration throws away most responses, so it should be checkable rather than trusted. With `-explain-cal` every finding says why it was reported, and every group of discarded responses says why it was discarded:

```
[calibration] why each finding was reported:
  [200] https://shop.example/admin
        differs from the closest status-200 not-found page (distance 30, same-page limit 8)
  [200] https://shop.example/api/user/7
        differs from the closest status-200 not-found page (distance 19, same-page limit 8); JSON keys against the not-found answer: +id +name -error

[suppressed] 1250 response(s) filtered out, in 6 group(s):
     210 × [200] in /admin
         same page shape as the status-200 not-found page (distance 0, same-page limit 8)
         e.g. https://shop.example/admin/.env
```

If a group looks wrong, re-run with `-mc` or `-fc`, or promote it from the interactive console's cluster inspector during the scan.

## Config files and profiles

```
# hh.conf
u = https://staging.example.com
w = /opt/lists/common.txt
depth = 3
crawl
scope = scope.txt
H = Authorization: Bearer <token>
H = X-Engagement: ACME-2026
```

```bash
hellhound -config hh.conf            # everything from the file
hellhound -config hh.conf -depth 0   # the command line overrides the file
hellhound -profile gentle -u https://prod.example.com
```

Precedence: profile < config file < command line.

| Profile | Sets |
|---|---|
| `quick` | root directory only, 60 workers |
| `deep` | depth 4, crawling to depth 5 (2000 pages), 8 calibration probes |
| `gentle` | 4 workers, 8 requests/sec, depth 1, 20s timeout — for fragile or production targets |

## Passive: URLs the archives remember

`-passive` asks the Wayback Machine, Common Crawl and AlienVault OTX for every URL they recorded for the host (in parallel; a failing archive is reported, not fatal), then requests each one once on the live site — through the normal engine, so scope, rate limits and headers apply — and lists those that still answer under `[passive]`. Old URLs are where retired admin pages, forgotten API versions and backups turn up: nothing on today's site links to them and no wordlist names them.

- Attack probes recorded by archives (other people's `"><script>…`, `' union select…`) are dropped — on a popular domain they are a large share of what the archives hold.
- Static assets other than scripts are dropped; similar URLs (`/product/1`, `/product/2`…) are capped per pattern before anything is sent.
- Every live archived URL becomes a crawl seed and its path segments become fuzz words.
- Querying the archives **sends the hostname to them** — that is why it is off unless asked for. Nothing is ever sent to the archives about the target beyond its name.

## Crawling

`-crawl` follows the target's own links to find pages no wordlist could ever guess — a random slug, a numeric id, an internal report path. It reads far more than `<a href>`:

- `<a>`, `<link>`, `<script src>`, `<img src>`/`srcset`, `<form action>`, `formaction`, `<base href>`, `hx-get`/`hx-post`/`hx-put`/`hx-patch`
- `<meta http-equiv="refresh">` and the response's own `Link`, `Refresh` and `Content-Location` headers
- A redirect's `Location` target is followed as a discovery in its own right (a `/old` → `/login` redirect surfaces `/login`)
- Every fetched `.js`/`.css` file and every inline `<script>` block is scraped for same-origin endpoints (`fetch("/api/users")`, `"/rest/admin"`) — this is how hellhound found Juice Shop's `/api/Users`, `/rest/admin` and `/rest/user/login` with no wordlist involved at all, entries no wordlist would guess
- Forms are described (method, action, fields, password/file/CSRF-token presence). An idempotent GET form (no password, file or CSRF field) is submitted once with its default values, so the crawl reaches the result page a user would see — e.g. `/search?q=` and the pages it links to. POST forms are **never submitted**; a login form, an upload form, or a password form posting over plain HTTP each become a finding

Duplicate content is collapsed, not just duplicate URLs: some dev servers (confirmed live against Juice Shop) serve the identical JS/CSS bundle under any nested path that happens to end in that filename (`/main.js`, `/section/main.js`, `/section/edit/main.js` — all byte-identical). hellhound fingerprints each static asset's body and reports/scrapes an exact repeat only once, so one relative `<script src="main.js">` on a deep page can't manufacture a cascade of fake "new pages".

The crawl also starts from the pages the site names itself: every sitemap URL and every `robots.txt` path (like katana's `-kf`).

**Client-side routes.** Routes defined in the site's JavaScript router (`path:"administration"`, Angular, React Router, Vue Router) are listed in a `[routes]` section, with admin/debug-looking ones highlighted. In a hash-routed app (`/#/administration`) no request can find them; on Juice Shop this lists 39 routes, including the hidden admin panel. JavaScript files are read up to 8 MB (a router table often sits at the very end of a large bundle).

`-crawl-similar N` (default 5) caps how many links sharing one URL *pattern* are followed — `/products/{id}`, `/blog/post-{slug}-{id}`, `/archive/{date}` — so a 10,000-product catalogue contributes a handful of fuzz words instead of fetching every product page.

## Rendering

A single-page app's HTML is an empty shell: its links, and most of its API calls, exist only once its scripts run. `-crawl -render` loads each crawled page in a Chrome or Chromium **already installed on your machine** (headless) and drives it over the DevTools protocol, with a small client written for hellhound (no Go dependency, nothing downloaded or bundled):

- **Background requests.** Every XHR, `fetch`, WebSocket and EventSource the page makes while it loads is recorded, including API URLs that never appear as a string in any file because the bundle assembles them at run time. They are listed in a `[browser]` section (and as `api_calls` in JSON, `api_call` records in JSONL), crawled when they are GET requests, and their path segments and query names become fuzz words.
- **Client-side routes.** After the page settles, up to 12 of its router links are visited inside the app (`history.pushState`, or a hash change), so requests a view only makes when you navigate to it are caught too. Links that look like they log out or delete something are never followed.
- **Read-only.** Every request the page tries is intercepted. GET, HEAD and OPTIONS go through; so does a GraphQL request that is a *query*. A POST, PUT, PATCH or DELETE, a GraphQL mutation, and any request to another host are blocked before they leave the browser, and listed as `a write: recorded, not sent`. Dialogs are dismissed, popups are not opened.
- **Confined.** The browser can only resolve the target's hostname (with `-subdomains`, the root domain and its subdomains): third-party scripts, trackers and fonts are never fetched.
- **Credentials.** Your `-H` headers and `-auth-profile` credentials are sent with the browser's requests, so authenticated pages render as the logged-in user.
- **Clean up.** One browser serves the whole crawl (pages render in parallel tabs, up to three at a time), in a throw-away profile deleted afterwards. It runs in its own process group and is killed with it on exit, timeout or Ctrl+C. On Linux it also dies if hellhound itself is killed, so no orphaned Chrome is left behind; the profile such a killed run leaves (about 2 MB) is removed by the next `-render` run, which deletes only profiles whose lock names a browser that no longer exists, never one in use by another scan. A report file that cannot be written fails the run (exit 1) only after the browser is shut down and the other report formats are written. It keeps its own sandbox; hellhound refuses to render as root rather than disable it.

### Bundles, chunks and source maps

The crawl reads what modern bundlers ship, with or without `-render`:

- **Lazy chunks.** The chunk table in a webpack runtime (`{12:"4f2a1b",37:"c0de99"}`), Vite's dynamic `import()` and `__vite__mapDeps` lists, and Next.js's `_buildManifest.js` all name JavaScript files that only load when a user opens a particular screen. hellhound fetches them and mines them like any other script; the endpoints inside them are often found nowhere else.
- **Source maps.** A `SourceMap`/`X-SourceMap` header, a `//# sourceMappingURL=` comment (including inline `data:` maps), or simply `<script>.map` next to the script is fetched (up to 16 MB) and parsed. The original file names are listed. If the map embeds the original source code (`sourcesContent`), that code is mined for API paths and router definitions, ignoring `node_modules` and import statements. An exposed map is reported as a `source-map` security finding, MEDIUM when it carries the source code.

## Behaviour on difficult targets

Hellhound is tested against a set of deliberately hostile targets, each with a known ground truth, and must report exactly the real endpoints on every one:

| Target behaviour | What hellhound does |
|---|---|
| "Not found" pages whose content changes on every request (random recommendations, rotating tokens on a short page) | Detects that the calibration probes disagree, doubles the sample, and switches that directory to vocabulary-based filtering — with one warning, because a real page reusing the same wording can be missed |
| Hit rate still implausible after calibration | Learns the baseline again from a larger sample and re-requests every remaining hit, keeping only those that still stand out |
| A firewall that starts blocking the scanner partway through (Hostinger, Cloudflare, Vercel: one identical `403`/`429`/`503` page for every path) | Re-asks the homepage: if it has turned into the same page since the scan started, the scan is being blocked. The block pages are removed instead of reported, the scan slows down and pauses 30s, and the run ends with a clear "results are INCOMPLETE" warning. A site that answers `403` everywhere, homepage included, has always looked that way and is scanned normally |
| `403` on dotfiles (`/.env`, `/.git/config`) | Requests one made-up dotfile in the same directory. If that is refused too, the server blocks every dotfile and those hits prove nothing, so they are removed; if it gets a not-found answer, the `403` is specific and reported as "very likely exists" |
| Pages the site already publishes | Hits that are in the sitemap, were reached by the crawler, or are assets named on the homepage are confirmed but not listed as findings (`-show-known` lists them) |
| Mining blocked (homepage, `robots.txt` or scripts refused) | Says which sources could not be read, so a thin wordlist or a missed tech stack is explained |
| Rate limiting (`429`) | Settles at about 90% of the successful requests per second it just measured (the server's real limit), honours `Retry-After`, re-checks rate-limited paths (up to six tries), and probes back up 10% every 5 quiet seconds. Never reports a `429` as a finding; says how many paths were left unchecked |
| Dropped connections | Retries a reset/closed connection once; timeouts are not retried |
| Target under a path prefix (`-u http://host/app`) | Recurses relative to the prefix |
| Case-insensitive servers (IIS and similar) | Detects it once and merges `/Admin`, `/ADMIN`, `/admin` into one finding and one directory |
| Hostile wordlist entries (spaces, `#`, stray `%`, control and non-ASCII bytes) | Percent-encodes what a URL cannot carry; valid `%XX` escapes and query strings are kept |
| Crawl traps (endless calendars, session ids in links, 70 KB links, logout links) | Dedupes on path + parameter names, skips over-long links and logout/sign-out links, never reports dead links |
| Escape sequences in titles, headers, redirect targets or API schema names | Rendered as visible text (`\x1b[31m`) in the terminal and in JSON/CSV/SARIF; CSV cells that would be read as spreadsheet formulas are neutralised |
| Unreachable target, bad URL, unreadable `-w`/`-vhosts` file, unwritable report path, out-of-range flag | Refused before anything is sent, with a message naming the problem and a non-zero exit code |

When piping the output (`hellhound ... | tee scan.txt`), use `tee -i` so Ctrl+C stops only hellhound and its partial results still reach the file; the `-json`/`-csv`/`-sarif` files are written either way.

Exit codes: `0` scan completed, `1` target unreachable or a report could not be written, `2` invalid arguments, `130` interrupted (partial results are still printed and written).

## Legal & ethics

Hellhound sends real HTTP requests to real servers. **Only point it at targets you are explicitly authorized to test** — your own infrastructure, a scope you have written permission for, or a CTF/lab environment built for this purpose. Unauthorized scanning of systems you don't own or have permission to test is illegal in most jurisdictions.

`-k` (skip TLS verification) exists for self-signed dev/staging certificates you control. Never use it to bypass certificate checks against a production target.

---

## Contributing

Issues and PRs welcome. If you're adding a feature, add the test that would have caught the bug it's meant to prevent — that's the standard the rest of this codebase holds itself to.

## License

[MIT](LICENSE)
