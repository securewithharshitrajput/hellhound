## Benchmark: hellhound vs ffuf vs katana

Local targets with a known ground truth (`go run ./bench`). Same wordlist for every fuzzer (SecLists `common.txt`). **Found** = real, interesting paths reported out of all that exist. **False +** = reported paths that do not exist or are not real pages.

### classic — hard 404s, real directories, leaked files, test copy

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 13 / 13 | 0 | 23766 | 600ms |  |
| katana | 1 / 13 | 0 | 4 | 11.9s | /.env /.git/HEAD /.git/config /admin /admin/logs /api /backup /console /old /phpinfo.php /server-status /uploads |
| hellhound | 13 / 13 | 0 | 15189 | 200ms |  |


hellhound security findings: sensitive-file ×5, dir-listing ×2, exposed-copy ×1, insecure-form ×1 (ffuf and katana do not classify findings)

### soft-404 — every unknown path is a 200 page that changes size every time

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 7 / 7 | 3679 | 4758 | 200ms |  |
| katana | 1 / 7 | 0 | 4 | 11.9s | /admin /api /dashboard /debug /export /internal |
| hellhound | 7 / 7 | 0 | 5669 | 4.6s |  |

ffuf false positives include: `/.git` `/.forward` `/.cache` `/.bashrc` `/.env` `/.config` `/.bash_history` `/.htaccess`

### spa — single-page app: catch-all shell, endpoints only in JS/robots/sitemap/headers

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 4 / 11 | 0 | 4758 | 100ms | /about/team /api/v2/invoices/export /api/v2/orders /blog/first-post /blog/second-post /internal/healthz /secret-panel |
| katana | 5 / 11 | 0 | 10 | 12.8s | /about/team /api /blog/first-post /blog/second-post /secret-panel /subscribe |
| hellhound | 11 / 11 | 0 | 5869 | 700ms |  |


### rate-limited — classic site behind a 40 req/s limit answering 429

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 2 / 13 | 0 | 4758 | 100ms | /.git/config /admin /admin/logs /api /backup /console /login /old /phpinfo.php /server-status /uploads |
| katana | 1 / 13 | 0 | 4 | 11.9s | /.env /.git/HEAD /.git/config /admin /admin/logs /api /backup /console /old /phpinfo.php /server-status /uploads |
| hellhound | 13 / 13 | 0 | 15262 | 7m17.6s |  |


### api-params — parameter fuzzing: /api/user?id=FUZZ, misses are 200 JSON errors with a random id and timestamp

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 4 / 4 | 0 | 5006 | 300ms |  |
| hellhound | 4 / 4 | 0 | 5006 | 400ms |  |


### api-multi — two-wordlist fuzzing: /api/access?u=FUZZ&r=FUZZ2, only specific pairs are valid (clusterbomb)

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 1 / 3 | 159 | 198 | 100ms | u=admin&r=root u=bob&r=user |
| hellhound | 3 / 3 | 0 | 198 | 0s |  |

ffuf false positives include: `u=bob&r=root` `u=dave&r=root` `u=peggy&r=root` `u=heidi&r=root` `u=erin&r=root` `u=grace&r=admin` `u=grace&r=root` `u=mallory&r=user`

