# Hardened production configuration

This directory and the `hardened` Spring profile
(`fineract-provider/src/main/resources/application-hardened.properties`) turn a stock Fineract image
into a production configuration with secure defaults. Nothing here changes Java code. Everything is
additive: without `SPRING_PROFILES_ACTIVE=hardened` Fineract behaves exactly as before.

| File | What it is |
|---|---|
| `../../fineract-provider/src/main/resources/application-hardened.properties` | The profile. |
| `preflight.sh` | Container entrypoint wrapper that refuses to start an unsafe configuration. |
| `fineract-hardened.env.template` | Every variable the profile needs, with comments. |
| `post-install.sh` | Applies the database-held security settings through the REST API. Idempotent; `--check` reports drift. |
| `check-deployment.sh` | Read-only black-box checks of a running server; output can be kept as evidence. |
| `ci/` | The stack and checks used by `.github/workflows/verify-hardened-config.yml`. |

Run the scripts through their interpreter (`sh preflight.sh`, `bash post-install.sh`,
`bash check-deployment.sh`); they do not rely on the executable bit.

## What the profile sets

- **Secrets without fallbacks.** Database, tenant and master passwords come only from the environment.
- **TLS** with your own PKCS12 keystore, TLS 1.3 and 1.2 only, and HSTS (one year, subdomains)
  with HTTP to HTTPS redirect on `/api/**`.
- **CORS** limited to an explicit list of `https://` origins.
- **Actuator** exposes only `/actuator/health` as a bare `UP`/`DOWN`, with no details, discovery, JMX or
  git/build info. Prometheus metrics are not exposed; if you need them, serve them on a separate
  management port that is reachable only from your monitoring network.
- **API documentation** (`/api-docs`, Swagger UI) off.
- **Outbound HTTPS verifies certificates** (`fineract.insecure-http-client=false`), and webhooks cannot
  target private addresses.
- **Logging:** JSON application log, JSON access log on stdout (no query strings), no SQL statement
  logging, correlation IDs, client IP in the audit trail, command audit on.

## Running it

1. Copy `fineract-hardened.env.template`, fill it in, and mount the secrets as files (`*_FILE`).
2. Mount `preflight.sh` into the container and make it the entrypoint, followed by the image's own
   command. With Docker Compose, set `entrypoint: ["/bin/sh", "/opt/hardened/preflight.sh"]` and set
   `command` to the image's original entrypoint followed by its original command, both taken from `docker image inspect -f '{{json .Config.Entrypoint}} {{json .Config.Cmd}}' <image>`
   (`ci/stack.sh` does this automatically).
3. `preflight.sh` exits with status 78 and names each problem (never a value) when, for example, a
   secret is missing, shorter than 16 characters or a published default; the demo keystore would be
   used; CORS allows every origin; the process runs as root; or an environment variable, JVM option or
   argument would override a pinned setting. Spring Boot lets environment variables such as
   `FINERACT_INSECURE_HTTP_CLIENT` or `MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE` override profile
   files, which is why these are rejected. `sh preflight.sh --check-only` runs the checks without
   starting anything.

### TLS at a reverse proxy

If a proxy terminates TLS, set `FINERACT_SERVER_SSL_ENABLED=false` and
`FINERACT_HARDENED_TLS_TERMINATED_AT_PROXY=true`, make port 8443 reachable only from the proxy, and
have the proxy overwrite (not append to) `X-Forwarded-For` and set `X-Forwarded-Proto`. Rate-limit
failed sign-ins (`401` responses and `POST /api/v1/authentication`) at the proxy; `SECURITY.md` makes
rate limiting the proxy's job.

## After the first start: `post-install.sh`

Some settings live in the tenant database, not in properties. `post-install.sh` (bash, curl and jq)
applies them through the REST API and prints each change:

1. Creates a named administrator and continues as that account.
2. Enables `max-login-retry-attempts` (default 5) and the per-user lockout flag on every account
   except `system` and any in `FINERACT_LOCKOUT_EXEMPT_USERS`.
3. Deletes the seeded `mifos` and `interopUser` accounts and replaces the `system` account's demo
   password with a random one that is not kept.
4. Sets audit retention (`purge-processed-commands-older-than-days`, default 400) and leaves the purge
   job off unless `FINERACT_AUDIT_PURGE_ENABLED=true`.
5. Turns on password reset at first sign-in and a password maximum age (default 90 days).

Run it as `bash post-install.sh`; see its header for every variable. Run it again at any time; it
changes only what differs. `bash post-install.sh --check` changes nothing and exits with status 3 when
the server has drifted. The CI workflow checks lockout end to end; until that check passes on the
version you deploy, rely on proxy rate limiting and your identity provider's lockout and MFA.

To unlock a locked user, switch the user's `isLoginRetriesEnabled` off and on again
(`PUT /api/v1/users/{id}`).

## Evidence for an auditor

- `bash check-deployment.sh` with `FINERACT_CHECK_REPORT=report.json`: TLS and certificate, 401
  without credentials, HSTS, CORS refusal, actuator and API docs exposure, and demo passwords.
- `bash post-install.sh --check` with `FINERACT_POST_INSTALL_REPORT=drift.json`.
- The startup log line `The following 1 profile is active: "hardened"` and the preflight line
  `preflight: hardened configuration checks passed`.

## Existing installations

The master password encrypts the tenant database passwords stored in `tenant_server_connections`, and
startup fails when it does not match the stored hash. To change it on an existing installation,
re-encrypt the stored passwords with the new master password (the `DatabasePasswordEncryptor` tool
described in `fineract-doc/src/docs/en/chapters/architecture/persistence.adoc`) and update the hash
before restarting with the new value.

## CI

`.github/workflows/verify-hardened-config.yml` builds the image, tests `preflight.sh` inside it, starts
Fineract with the profile next to PostgreSQL and an HTTPS endpoint with an untrusted certificate, runs
`post-install.sh` (twice, plus `--check` and a drift round trip) and `check-deployment.sh`, and checks
lockout, outbound certificate verification, the audit IP, log format and that no generated secret
reaches the logs. Results are in the job summary and the `hardening-evidence` artifact.
