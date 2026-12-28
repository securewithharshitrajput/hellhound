## Benchmark: hellhound vs ffuf vs katana

Local targets with a known ground truth (`go run ./bench`). Same wordlist for every fuzzer (SecLists `common.txt`). **Found** = real, interesting paths reported out of all that exist. **False +** = reported paths that do not exist or are not real pages.

### classic — hard 404s, real directories, leaked files, test copy

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 13 / 13 | 0 | 23766 | 600ms |  |
| katana | 1 / 13 | 0 | 4 | 11.1s | /.env /.git/HEAD /.git/config /admin /admin/logs /api /backup /console /old /phpinfo.php /server-status /uploads |
| hellhound | 13 / 13 | 0 | 15189 | 200ms |  |


hellhound security findings: sensitive-file ×5, dir-listing ×2, exposed-copy ×1, insecure-form ×1 (ffuf and katana do not classify findings)

### soft-404 — every unknown path is a 200 page that changes size every time

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 6 / 7 | 3643 | 4758 | 200ms | /login |
| katana | 1 / 7 | 0 | 4 | 11.1s | /admin /api /dashboard /debug /export /internal |
| hellhound | 7 / 7 | 0 | 5735 | 200ms |  |

ffuf false positives include: `/.passwd` `/.swf` `/.listing` `/.git_release` `/.git` `/.listings` `/.gitattributes` `/.config`

### spa — single-page app: catch-all shell, endpoints only in JS/robots/sitemap/headers

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 4 / 11 | 0 | 4758 | 100ms | /about/team /api/v2/invoices/export /api/v2/orders /blog/first-post /blog/second-post /internal/healthz /secret-panel |
| katana | 5 / 11 | 0 | 10 | 12.1s | /about/team /api /blog/first-post /blog/second-post /secret-panel /subscribe |
| hellhound | 11 / 11 | 0 | 5870 | 100ms |  |


### rate-limited — classic site behind a 40 req/s limit answering 429

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 3 / 13 | 0 | 4758 | 100ms | /admin /admin/logs /api /backup /console /login /old /phpinfo.php /server-status /uploads |
| katana | 1 / 13 | 0 | 4 | 11.1s | /.env /.git/HEAD /.git/config /admin /admin/logs /api /backup /console /old /phpinfo.php /server-status /uploads |
| hellhound | 13 / 13 | 0 | 15280 | 6m57.3s |  |


### api-params — parameter fuzzing: /api/user?id=FUZZ, misses are 200 JSON errors with a random id and timestamp

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 4 / 4 | 0 | 5006 | 100ms |  |
| hellhound | 4 / 4 | 0 | 5006 | 100ms |  |


### api-multi — two-wordlist fuzzing: /api/access?u=FUZZ&r=FUZZ2, only specific pairs are valid (clusterbomb)

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 2 / 3 | 183 | 198 | 100ms | u=admin&r=root |
| hellhound | 3 / 3 | 0 | 198 | 0s |  |

ffuf false positives include: `u=heidi&r=admin` `u=victor&r=user` `u=frank&r=root` `u=trent&r=user` `u=ivan&r=admin` `u=walter&r=user` `u=grace&r=root` `u=peggy&r=user`

### spa-deep — bundled SPA: lazy chunks, an exposed source map, API calls built at run time or fired on route change, GraphQL, a WebSocket, writes a scanner must not send

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 1 / 15 | 0 | 4758 | 100ms | /admin/feature-flags /api/admin/impersonate /api/internal/feature-flags /api/session/whoami /api/telemetry /api/v2/billing/invoices /api/v2/reports/export /api/v2/reports/summary /assets/AdminPanel-9f8e7d.js /assets/index-4f2a9c.js.map /graphql /static/js/12.4f2a1b.chunk.js /static/js/37.c0de99.chunk.js /ws/live |
| katana | 4 / 15 | 0 | 9 | 15.6s | /admin/feature-flags /api /api/admin/impersonate /api/internal/feature-flags /api/v2/billing/invoices /api/v2/reports/export /assets/AdminPanel-9f8e7d.js /assets/index-4f2a9c.js.map /static/js/12.4f2a1b.chunk.js /static/js/37.c0de99.chunk.js /ws/live |
| hellhound | 15 / 15 | 0 | 4991 | 4.9s |  |


Measured by the site: ffuf: 0 write request(s) (POST, GraphQL mutation) reached the server; katana: 2 write request(s) (POST, GraphQL mutation) reached the server; hellhound: 0 write request(s) (POST, GraphQL mutation) reached the server.

hellhound security findings: source-map ×1 (ffuf and katana do not classify findings)

### auth-app — app behind a login: every path redirects to /login without a session; sliding session cookie renewed as it is used; /logout linked from the home page

| Tool | Found | False + | Requests | Time | Missed |
|---|---|---|---|---|---|
| ffuf | 11 / 11 | 12199 | 14262 | 500ms |  |
| katana | 0 / 11 | 0 | 14 | 12.1s | /account /admin /admin/users /api /api/keys /billing /dashboard /export /members /reports /settings |
| hellhound | 11 / 11 | 0 | 16248 | 200ms |  |

ffuf false positives include: `/discussion` `/dir` `/disclosure` `/display` `/disabled` `/dk` `/digest` `/dm`

Measured by the site: ffuf: 0 session(s) ended by requesting /logout; katana: 1 session(s) ended by requesting /logout; hellhound: 0 session(s) ended by requesting /logout.

