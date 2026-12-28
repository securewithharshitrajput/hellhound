## Benchmark: hellhound vs ffuf vs katana

Local targets with a known ground truth (`go run ./bench`). Same wordlist for every fuzzer (SecLists `common.txt`). **Found** = real, interesting paths reported out of all that exist. **False +** = reported paths that do not exist or are not real pages.

### classic — hard 404s, real directories, leaked files, test copy

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 13 / 13 | 0 | 23766 | 600ms |  |
| katana | 1 / 13 | 0 | 4 | 11.7s | /.env /.git/HEAD /.git/config /admin /admin/logs /api /backup /console /old /phpinfo.php /server-status /uploads |
| hellhound | 13 / 13 | 0 | 15189 | 200ms |  |


hellhound security findings: sensitive-file ×5, dir-listing ×2, exposed-copy ×1, insecure-form ×1 (ffuf and katana do not classify findings)

### soft-404 — every unknown path is a 200 page that changes size every time

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 7 / 7 | 3605 | 4758 | 200ms |  |
| katana | 1 / 7 | 0 | 4 | 11.8s | /admin /api /dashboard /debug /export /internal |
| hellhound | 7 / 7 | 0 | 5669 | 500ms |  |

ffuf false positives include: `/.ssh` `/.sh_history` `/.cvsignore` `/.bash_history` `/.config` `/.subversion` `/.forward` `/.swf`

### spa — single-page app: catch-all shell, endpoints only in JS/robots/sitemap/headers

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 4 / 11 | 0 | 4758 | 100ms | /about/team /api/v2/invoices/export /api/v2/orders /blog/first-post /blog/second-post /internal/healthz /secret-panel |
| katana | 5 / 11 | 0 | 10 | 13s | /about/team /api /blog/first-post /blog/second-post /secret-panel /subscribe |
| hellhound | 11 / 11 | 0 | 5869 | 300ms |  |


### rate-limited — classic site behind a 40 req/s limit answering 429

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 3 / 13 | 0 | 4758 | 100ms | /admin /admin/logs /api /backup /console /login /old /phpinfo.php /server-status /uploads |
| katana | 1 / 13 | 0 | 4 | 11.1s | /.env /.git/HEAD /.git/config /admin /admin/logs /api /backup /console /old /phpinfo.php /server-status /uploads |
| hellhound | 13 / 13 | 0 | 15256 | 7m9.7s |  |


### api-params — parameter fuzzing: /api/user?id=FUZZ, misses are 200 JSON errors with a random id and timestamp

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 4 / 4 | 0 | 5006 | 100ms |  |
| hellhound | 4 / 4 | 0 | 5006 | 200ms |  |


### api-multi — two-wordlist fuzzing: /api/access?u=FUZZ&r=FUZZ2, only specific pairs are valid (clusterbomb)

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 2 / 3 | 179 | 198 | 100ms | u=admin&r=root |
| hellhound | 3 / 3 | 0 | 198 | 0s |  |

ffuf false positives include: `u=dave&r=root` `u=carol&r=root` `u=trent&r=root` `u=heidi&r=root` `u=frank&r=admin` `u=admin&r=user` `u=grace&r=root` `u=oscar&r=root`

