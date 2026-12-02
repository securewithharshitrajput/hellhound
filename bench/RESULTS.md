## Benchmark: hellhound vs ffuf vs katana

Local targets with a known ground truth (`go run ./bench`). Same wordlist for every fuzzer (SecLists `common.txt`). **Found** = real, interesting paths reported out of all that exist. **False +** = reported paths that do not exist or are not real pages.

### classic — hard 404s, real directories, leaked files, test copy

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 13 / 13 | 0 | 23766 | 600ms |  |
| katana | 1 / 13 | 0 | 4 | 11.7s | /.env /.git/HEAD /.git/config /admin /admin/logs /api /backup /console /old /phpinfo.php /server-status /uploads |
| hellhound | 13 / 13 | 0 | 15189 | 300ms |  |


hellhound security findings: sensitive-file ×5, dir-listing ×2, exposed-copy ×1, insecure-form ×1 (ffuf and katana do not classify findings)

### soft-404 — every unknown path is a 200 page that changes size every time

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 7 / 7 | 3630 | 4758 | 300ms |  |
| katana | 1 / 7 | 0 | 4 | 11.9s | /admin /api /dashboard /debug /export /internal |
| hellhound | 7 / 7 | 0 | 5669 | 4.5s |  |

ffuf false positives include: `/.bashrc` `/.git_release` `/.git` `/.cache` `/.cvs` `/.cvsignore` `/.forward` `/.git/index`

### spa — single-page app: catch-all shell, endpoints only in JS/robots/sitemap/headers

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 4 / 11 | 0 | 4758 | 100ms | /about/team /api/v2/invoices/export /api/v2/orders /blog/first-post /blog/second-post /internal/healthz /secret-panel |
| katana | 5 / 11 | 0 | 10 | 12.7s | /about/team /api /blog/first-post /blog/second-post /secret-panel /subscribe |
| hellhound | 11 / 11 | 0 | 5869 | 700ms |  |


### rate-limited — classic site behind a 40 req/s limit answering 429

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 3 / 13 | 0 | 4758 | 100ms | /admin /admin/logs /api /backup /console /login /old /phpinfo.php /server-status /uploads |
| katana | 1 / 13 | 0 | 4 | 11.7s | /.env /.git/HEAD /.git/config /admin /admin/logs /api /backup /console /old /phpinfo.php /server-status /uploads |
| hellhound | 13 / 13 | 0 | 15265 | 7m2.8s |  |


### api-params — parameter fuzzing: /api/user?id=FUZZ, misses are 200 JSON errors with a random id and timestamp

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 4 / 4 | 0 | 5006 | 300ms |  |
| hellhound | 4 / 4 | 0 | 5006 | 400ms |  |


