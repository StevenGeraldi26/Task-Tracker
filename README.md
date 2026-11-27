# Task Tracker

A multi-user task management and tracking web app for an internal team. It ships as a single Linux binary. HTML templates, CSS/JS and SQL migrations are embedded with `//go:embed`. It runs on RHEL 10 next to a `.env` file and talks to PostgreSQL. No Docker is needed.

**Stack:** Go 1.24 · chi · pgx/pgxpool · goose · scs + pgxstore · gorilla/csrf · argon2id · validator/v10 · httprate · slog · `html/template` + HTMX 2.0.4 + Tailwind CSS 4.1.11 + daisyUI 5.0.43.

```
cmd/server            main: config → migrate → seed → serve
internal/config       .env + env loading (godotenv + caarlos0/env)
internal/db           pgx pool, embedded goose migrations
internal/auth         argon2id hashing, password policy, login + lockout
internal/rbac         permissions, roles, Principal, admin operations, last-admin guard, seed
internal/tasks        tasks, comments, projects, record-level access rules
internal/audit        audit_logs writer/reader (also the task activity history)
internal/middleware   security headers, session auth, RequirePerm, logging
internal/server       routes, handlers, template rendering
migrations            goose SQL (embedded)
web/templates         html/template layout, pages, HTMX partials (embedded)
web/static            app.css, htmx.min.js, app.js (embedded)
web/styles            CSS sources (not embedded)
deploy                systemd unit
scripts               module fetch with proxy fallback
```

## 1. Fetch dependencies (direct first, proxy fallback)

```powershell
.\scripts\fetch.ps1
```
```sh
./scripts/fetch.sh
```

Both scripts run `go mod download` directly. If that fails and `FETCH_PROXY` is set, they retry once through that proxy (as `HTTP_PROXY`/`HTTPS_PROXY`). The scripts set `GOTOOLCHAIN=local` so Go never auto-downloads a newer toolchain. The pinned module versions build on Go 1.24.

Behind a corporate proxy, set it before running the script:
```powershell
$env:FETCH_PROXY="http://proxy.example.com:8080"
```
```sh
export FETCH_PROXY=http://proxy.example.com:8080
```

**Proxy CA certificate.** If downloads fail with `x509: certificate signed by unknown authority`, your proxy is inspecting TLS and its root CA needs to be trusted:
- **Windows:** Go uses the Windows certificate store. Ask IT to install the proxy's root CA there.
- **RHEL 10:** export the root CA as PEM, then run:
  ```sh
  sudo cp proxy-root-ca.pem /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust
  ```
- **Git** (only for `GOPRIVATE` repos): `git config --global http.sslCAInfo /path/proxy-root-ca.pem`

## 2. Build the RHEL 10 binary

From Windows PowerShell:
```powershell
$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"; go build -trimpath -ldflags="-s -w" -o task-tracker ./cmd/server
```
From Linux or macOS:
```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o task-tracker ./cmd/server
```
The result is one static binary with no runtime dependencies. Templates, static assets and migrations are inside it.

## 3. Deploy on RHEL 10

```sh
# PostgreSQL (13+). Example with the RHEL package:
sudo dnf install -y postgresql-server && sudo postgresql-setup --initdb && sudo systemctl enable --now postgresql
sudo -u postgres psql -c "CREATE ROLE tasktracker LOGIN PASSWORD 'CHANGE_ME';"
sudo -u postgres psql -c "CREATE DATABASE tasktracker OWNER tasktracker;"
# Make sure pg_hba.conf allows scram-sha-256 for this user on 127.0.0.1.

# App user and files
sudo useradd --system --home /opt/task-tracker --shell /sbin/nologin tasktracker
sudo mkdir -p /opt/task-tracker
# Copy dist/task-tracker, .env.example and deploy/task-tracker.service to the server first (e.g. scp to ~/).
sudo cp ~/task-tracker /opt/task-tracker/ && sudo cp ~/.env.example /opt/task-tracker/.env
sudo vi /opt/task-tracker/.env            # set DATABASE_URL, CSRF_AUTH_KEY (openssl rand -hex 32), ADMIN_PASSWORD
                                          # COOKIE_SECURE=false if users reach it over plain http://
sudo chown -R root:root /opt/task-tracker && sudo chmod 755 /opt/task-tracker/task-tracker
sudo chown tasktracker:tasktracker /opt/task-tracker/.env && sudo chmod 600 /opt/task-tracker/.env
```
`.env` is readable only by the service user. It is listed in `.gitignore`.

**Run migrations and seed once, then start:**
```sh
cd /opt/task-tracker && sudo -u tasktracker ./task-tracker -env .env -migrate
sudo cp ~/task-tracker.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now task-tracker
journalctl -u task-tracker -f            # JSON logs
curl -s localhost:8080/health            # "ok"
```
Migrations and seeding also run automatically on every start. Both are idempotent.

**SELinux** (enforcing by default on RHEL 10):
```sh
sudo semanage fcontext -a -t bin_t '/opt/task-tracker/task-tracker'
sudo restorecon -Rv /opt/task-tracker
# Only if nginx/httpd reverse-proxies to the app:
sudo setsebool -P httpd_can_network_connect 1
```

**firewalld:**
```sh
# Direct access on the LAN:
sudo firewall-cmd --permanent --add-port=8080/tcp && sudo firewall-cmd --reload
# Behind a TLS reverse proxy: open https instead and keep 8080 bound to localhost (APP_ADDR=127.0.0.1:8080)
sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload
```

**HTTP vs HTTPS.** Behind HTTPS (recommended), keep `COOKIE_SECURE=true`. If the proxy is on the same host, also set `TRUST_PROXY_HEADERS=true` so rate limits and audit IPs use the real client IP. Set `COOKIE_SECURE=false` only for a plain-HTTP internal LAN. That setting also switches CSRF checks into plain-HTTP mode.

## 4. Default credentials

On first start the app creates `ADMIN_USERNAME` (default `admin`) with `ADMIN_PASSWORD` and the **Administrator** role. The password must meet the policy (≥ `PASSWORD_MIN_LENGTH`, upper, lower, digit). With `FORCE_PASSWORD_CHANGE=true` the admin must change the password at first login. The seed never overwrites an existing user, so you can delete `ADMIN_PASSWORD` from `.env` after the first start.

## 5. RBAC model

| Permission | Allows |
|---|---|
| `tasks:read` | Dashboard, task list, board, task details |
| `tasks:create` | Create tasks |
| `tasks:update` | Edit/change status of tasks you **reported or are assigned to** |
| `tasks:delete` | Archive tasks you **reported** |
| `tasks:assign` | Assign tasks to *other* users (self-assign needs nothing extra) |
| `tasks:comment` | Comment on tasks |
| `projects:manage` | Create projects. Edit and archive **any** task |
| `users:manage` | Create users, activate/deactivate, reset passwords |
| `rbac:manage` | Create/delete roles, edit the permission matrix, assign roles. **Admin-equivalent.** Grant only to trusted roles |

Standard roles are seeded once and are editable afterwards:
- **Administrator:** system-admin flag, which implies every permission. It can't be edited or deleted.
- **Project Lead:** all `tasks:*` plus `projects:manage`.
- **Member:** create, read, update, comment.
- **Viewer:** read only.

New users get **Member**.

Rules enforced server-side:
- Every route passes through `RequirePerm`, and every task mutation also checks the record-level rule in `internal/tasks` (IDOR protection). Archived tasks return 404.
- Permissions are reloaded from the database on every request, so matrix changes and deactivations apply immediately.
- **Last-admin guard:** deactivating a user or revoking a role runs under a PostgreSQL advisory lock. The transaction rolls back if no active Administrator would remain, which also holds for concurrent requests. The Administrator role itself can't be deleted. Users are deactivated, never hard-deleted, so the audit trail stays intact.
- Only Administrators can grant or revoke the Administrator role, or reset, deactivate or re-role another Administrator. Without this, `users:manage` could be used to take over an admin account.

## 6. Security controls

- **Passwords:** argon2id (`alexedwards/argon2id` defaults). Policy is enforced on create, change and seed. Admin resets generate a random temporary password, shown once, and force a change at the next login.
- **Login:** a per-IP rate limit (`httprate`, `LOGIN_RATE_PER_MINUTE`). Lockout after `LOGIN_MAX_ATTEMPTS` failures for `LOCKOUT_DURATION`. Unknown users, wrong passwords, and locked or inactive accounts all get the same generic error and similar timing (a dummy hash runs for unknown users).
- **Sessions:** `scs` with a PostgreSQL store. Cookies are `HttpOnly`, `SameSite=Strict`, and `Secure` is configurable. The token is renewed on login and on password change. Each user has a `session_epoch` that is bumped on password change, admin reset and deactivation, which ends that user's other sessions.
- **CSRF:** `gorilla/csrf` on every non-GET request. Plain forms use a hidden field. HTMX requests send `X-CSRF-Token` through `hx-headers` on `<body>`.
- **Headers:** a strict CSP (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`), `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`. HTMX runs with `allowEval:false` and `historyCacheSize:0`, so task data is never stored in localStorage.
- **Input:** `validator/v10` structs check username format, lengths, enums, UUIDs and dates. All SQL uses bound parameters. Filter sort columns come from a whitelist.
- **Output:** `html/template` handles contextual escaping. Toasts use `textContent`.
- **Logging:** `LOG_FORMAT=text` (default) prints one readable line per event via `lmittmann/tint`, for example `2026-11-27 15:27:36 INF GET /tasks status=200 took=1.2ms`. It's coloured when attached to a terminal and plain under systemd. `LOG_FORMAT=json` gives JSON for log shippers. Static files and `/health` log at debug level, 4xx at warn and 5xx at error. Attributes whose keys look like passwords, tokens, CSRF values, sessions or cookies are redacted. Query strings are not logged. Clients get generic error messages.
- **Audit:** `audit_logs` records login success and failure, lockouts, password changes and resets, user create/activate/deactivate, role and permission changes, and every task create, update (with a field diff), comment and archive.
- **HTTP server:** read, write and header timeouts, a 1 MB body limit, and graceful shutdown.

## 7. Tests

```powershell
go test ./...
```
- **Unit tests** (no database): RBAC middleware (`RequirePerm`, `RequireLogin`, stale and deactivated sessions), record-level task rules, password policy, and hashing. There is also a template test that renders every page and partial, checks that user content is escaped, and checks that every CSS class used exists in `app.css`.
- **Integration tests** cover the seed, login and lockout, last-admin protection (including concurrency) and privilege escalation. They run only when `TEST_DATABASE_URL` points at a **throwaway** database, because they drop all tables:
  ```sh
  TEST_DATABASE_URL=postgres://u:p@localhost:5432/tasktracker_test?sslmode=disable go test ./...
  ```

## 8. Rebuilding CSS

`web/static/app.css` is compiled with the [Tailwind v4 standalone CLI](https://github.com/tailwindlabs/tailwindcss/releases) (v4.1.11). The CLI scans the templates and loads daisyUI through `web/styles/daisyui.mjs`. The compiled file is committed and embedded in the binary, so the build machine and the server never need Node or Tailwind.

Rebuild it after adding or changing classes in templates:
```powershell
.\tailwindcss.exe -i web\styles\input.css -o web\static\app.css --minify
```
`TestTemplateClassesExist` fails if a template uses a class that `app.css` does not define. That usually means you forgot to rebuild.

## 9. Notifications

The bell in the top bar shows in-app notifications. It refreshes every 60 seconds and right after you act.
- **Assigned:** someone else assigns a task to you, when creating or editing it. Assigning yourself sends nothing.
- **Mentioned:** someone writes `@username` in a comment. From the first letter after `@`, the browser asks the server (`GET /mentions?q=`, needs `tasks:comment`) for at most 5 people whose username or name starts with what you typed, with a hint to keep typing when more match. Mentions show in bold blue in posted comments. Only people who would actually be notified are listed, and the full staff list is never sent to the browser. Pick one with the arrow keys and Enter, or by clicking. E-mail addresses such as `ops@corp.com` are ignored.

Only active users who hold `tasks:read` are notified, so a notification never reveals a task title to someone who can't open it. Clicking a notification opens the task and deletes the notification. "Clear all" deletes every notification you have. Users can only open or clear their own notifications.

## 10. Scope notes (deliberate simplifications)

- **Notifications are in-app only.** No e-mail, and no live push. The bell polls every 60 s. A notification is deleted once opened or cleared, so there is no read history.

- **One assignee per task.** This follows the `assignee_id` in the schema spec; multiple assignees would need a join table.
- **Labels** are a `text[]` column with a GIN index. **Projects** are a table, and tasks link to one through `project_id`.
- **Task activity history** lives in `audit_logs` (`target_type='task'`) rather than a separate table.
- **Kanban** status changes use an inline select per card, not drag-and-drop.
- **No email password reset.** An admin resets the password, gets a one-time temporary password, and the user changes it at the next login. Users can change their own password at any time.
- **Task list** shows at most 500 rows, with no pagination yet.

## License

MIT, see [LICENSE](LICENSE). Bundled third-party files keep their own licenses: htmx (0BSD) in `web/static/htmx.min.js`, and daisyUI (MIT) in `web/styles/daisyui*.mjs` and the compiled `web/static/app.css`, which also contains Tailwind CSS (MIT).
