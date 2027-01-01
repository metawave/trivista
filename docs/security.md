# Security

The hardening review of ADR 0016: the target Trivista's security is measured against, where each requirement is met, and the risks accepted on purpose. Requirement IDs are those of [OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0). The review ran on 2026-12-24 against the code, the Rails defaults and the deployment in `metawave/server` (`apps/trivista`).

## Target

ASVS 5.0 Level 1, plus the Level 2 requirements below. Trivista is a small internal app: few users, all signed in through the identity provider, but it holds where the systems of whole teams are weak, and its upload API is reachable from the internet with long-lived tokens. The Level 2 requirements chosen are those that protect that API and the browser at little cost, and those that matter because Trivista learns about groups only at sign-in:

| ASVS | Why it is in the target |
|---|---|
| V2.4.1 | The upload API is public, and every SBOM costs an evaluation that holds the queue of every owner |
| V3.4.3–V3.4.6 | Content Security Policy, `nosniff`, referrer policy, `frame-ancestors`: Rails ships them or needs a few lines |
| V5.1.1 | Uploaders need to know the limits of the upload API |
| V7.1.1, V7.3.2, V7.4.5 | Removal from the login group reaches Trivista only at the next sign-in, so sessions have to end |
| V6.8.2, V9.2.2, V9.2.3, V10.1.2, V10.2.1, V10.5.1–V10.5.4 | Sign-in is OIDC only; `omniauth_openid_connect` covers them |
| V13.2.4, V15.3.2 | Trivista calls NVD and the identity provider; the deployment allows nothing else |
| V14.3.2 | Back after signing out must not show a signed-in page from the browser's caches; Rails' `no_store` does it in one line |
| V15.1.3, V15.2.2 | The evaluation runs `trivy`, which takes seconds and hundreds of MB |
| V16.5.1 | Errors must not leak internals; Rails' production defaults do it |

The rest of Level 2 and Level 3 is out of the target, among them an inactivity timeout (V7.3.1), security event logging (V16.1–V16.4), `__Host-` cookies (V3.3.3), a key management policy (V11.1) and TLS inside the cluster (V12.3): they cost more than the risk they take away in a single-node, single-operator deployment. A later review can raise the target; then the areas below show where to start.

## Areas

Status: **Rails** (a default or generator output, unchanged), **App** (code of Trivista before this review), **Slice 8** (changed by this review), **Accepted** (see [Accepted risks](#accepted-risks)), **Deployment** (met in `metawave/server`).

| Area | ASVS | Status | How |
|---|---|---|---|
| Sessions | V7.2.1–V7.2.4, V7.4.1, V7.4.4, V7.4.5 | Rails, App, Slice 8 | The session part of `bin/rails generate authentication`: a session row per sign-in, its id in a signed, `HttpOnly`, `SameSite=Lax` cookie; signing out deletes the row, and signing in deletes the row the browser had (V7.2.4, Slice 8). The menu on every signed-in page has *Sign out*; admins end all sessions of a user (ADR 0017) |
| Session lifetime | V7.1.1, V7.3.1, V7.3.2, V7.4.2 | Slice 8, Accepted | A session ends 48 hours after the sign-in, as the identity provider's session does, checked on the server (`Session.active`); the cookie expires with it. No inactivity timeout: accepted. The nightly run deletes ended sessions. See [Sessions](#sessions) |
| Sign-in | V6.1.1, V6.3.1, V6.3.2, V6.8.2, V9.1.1–V9.2.3, V10.1.2, V10.2.1, V10.5.1–V10.5.4 | Rails, App | OIDC code flow with PKCE, `state` and `nonce` (`omniauth_openid_connect`); ID tokens only signed with RS256 by a key from the issuer's JWKS, with issuer, audience, expiry and nonce checked; the user is identified by `iss` and `sub`. No passwords, no default accounts; signing in takes a click on *Sign in*, a `POST` with a CSRF token (`omniauth-rails_csrf_protection`) |
| CSRF | V3.5.1, V3.5.3 | Rails | `protect_from_forgery` with the origin check; every change is a `POST`, `PATCH` or `DELETE`. The upload API takes no cookies |
| Cookies | V3.3.1, V3.3.2, V3.3.4 | Rails, Accepted | `force_ssl` marks every cookie `Secure`; session cookies are `HttpOnly` and `SameSite=Lax`, which the identity provider's redirect back needs. No `__Host-` prefix: accepted |
| Headers | V3.4.1–V3.4.6, V4.1.1 | Rails, Slice 8 | HSTS for two years with subdomains (`force_ssl`), no CORS headers, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, content types with charset. New: a Content Security Policy with `default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'` and a nonce per request for the importmap and Turbo's progress bar |
| Client storage | V14.3.1–V14.3.3 | Slice 8, App | Every page answers `Cache-Control: no-store` (Rails' `no_store` in `ApplicationController`), so that after signing out Back shows no signed-in page from the browser's caches but asks the server, which answers with sign-in. No `Clear-Site-Data`, see [Sessions](#sessions). The browser keeps only the session cookies and the theme |
| Authorization | V8.1.1, V8.2.1, V8.2.2, V8.3.1, V15.3.1, V15.3.3 | App | Owner and visibility (ADR 0019): every read and change goes through `visible_to` or `manageable_by`, outside them `404`; the admin area answers `403` to others. Strong parameters (`params.expect`) on every action; the upload API answers only URLs, names and what to upload |
| Upload tokens | V2.4.1, V6.3.1, V14.2.1 | App | ADR 0020: 24 base58 characters from `SecureRandom` (about 140 bit), stored as a SHA-256 digest, shown once on a `no-store` page, sent only in the `Authorization` header, with a mandatory expiry; revoking deletes it. Guessing one is out of reach, so nothing locks out a token |
| Upload API: size and rate | V2.4.1, V5.1.1, V5.2.1, V15.2.2 | Slice 8, Deployment, Accepted | In front of Puma, Traefik answers `413` to a body over 20 MB on `/api` and over 1 MB elsewhere, and allows a client IP 10 requests a second with bursts of 100, on `/api` 3 at a time, then `429`. Puma answers `413` to a body over 20 MB before reading it (`config/puma.rb`, see [Upload size](#upload-size)); a token sends at most 600 uploads and environment reports an hour, all endpoints together, then `429` (Rails `rate_limit` in Solid Cache). The README names these limits |
| Upload API: content | V1.5.2, V5.2.2, V15.3.5 | App | Uploads are read as Trivy JSON, CycloneDX or YAML whatever their file name: `JSON.parse` with its nesting limit, `YAML.safe_load` with only dates and times; each file becomes a projection onto an allowlist and is never stored (ADR 0021); errors never quote the file |
| Secrets in logs | V14.2.1, V16.2.5 | Rails, App | `filter_parameters` filters tokens, secrets and the uploaded files; Rails does not log the `Authorization` header; the plain text of a token appears only on its creation page |
| `trivy` subprocess | V5.3.2, V15.1.3, V15.2.2 | App | `Open3` with an argument list, no shell; in an empty temporary directory with fixed file names, so no `trivy.yaml` applies; its input is the projection, not the uploaded file. One evaluation at a time (`limits_concurrency`), uploads before the nightly run (ADR 0013) |
| Jobs | V15.2.2 | Rails, App | Solid Queue inside Puma on the app's database (ADR 0018); one evaluation at a time; failed jobs stay until discarded |
| Mail | V1.3.11, V12.3.2 | Rails, App | SMTP with required STARTTLS and a verified certificate; the Mail gem encodes line breaks in headers, so a product name cannot add one. Alarms name identifiers, severities, packages and places only (ADR 0014) |
| Outbound HTTP | V12.3.2, V13.2.4, V15.3.2 | App, Deployment | The KEV download: `Net::HTTP` to `services.nvd.nist.gov` through the proxy, certificate verified, no redirects, only a 2xx answer, only CVE ids kept. `trivy` downloads its database from `mirror.gcr.io`. The proxy's allowlist and NetworkPolicies allow nothing else; OIDC discovery follows redirects (accepted) |
| Dependencies | V15.1.1, V15.1.2, V15.2.1 | App | `bin/ci` runs `bundler-audit --update`, `importmap audit` and Brakeman and fails on any finding; Renovate proposes updates (`renovate.json`). See [Fixing vulnerabilities](#fixing-vulnerabilities) |
| Error pages | V13.4.2, V16.5.1 | Rails, Deployment | Production shows the static pages in `public/`, never a stack trace; the upload API answers validation messages, other errors as Rails' generic JSON. Traefik strips the `Client-IP` header, so no request from outside trips Rails' IP spoofing check into a `500` |
| Cryptography | V11.3.1, V11.3.2, V11.4.1, V11.5.1 | Rails, Accepted | Keys derived from `SECRET_KEY_BASE` with PBKDF2-SHA256; the Rails session cookie encrypted with AES-256-GCM; random values from `SecureRandom`. Signed cookies use HMAC-SHA1, Rails' default: accepted |
| Container | V13.4.1, V13.4.2, V13.4.5 | App, Deployment | `.dockerignore` keeps `.git` and local secrets out of the image; the app runs as uid 1000 on a read-only root filesystem without capabilities, with seccomp `RuntimeDefault` and no service account token. Only `/up` is open without sign-in |
| TLS and network | V4.1.2, V12.1.1, V12.2.1, V12.2.2 | Deployment, Accepted | Traefik terminates TLS with a Let's Encrypt certificate and routes Trivista only on `websecure`; Rails assumes TLS behind it (`assume_ssl`). The cluster's HTTP entrypoint redirects every host to HTTPS, the upload API included: accepted |
| Reporter | V13.3.2, V13.4.5, V15.1.3 | App, Deployment | ADR 0022: Ruby's standard library and a pinned Trivy, no gems. The token goes only in the `Authorization` header; Trivy runs with an argument list, no shell, in an empty temporary directory that holds the pull secrets only while it runs. In Kubernetes it lists namespaces and pods, nothing else, as uid 65534 on a read-only root filesystem; on a Docker host it reads the socket, see [Accepted risks](#accepted-risks) |
| Logging | V16 | Out of target | Rails logs each request with its id, path, client IP and filtered parameters to stdout; the cluster keeps logs 21 days |

## Sessions

A session ends:

- at sign-out, which deletes it on the server;
- when the user signs in again in the same browser, so that a stolen session cookie does not outlive the sign-in;
- 48 hours after the sign-in, also while in use (`Session::LIFETIME`);
- when an admin ends all sessions of the user.

Trivista learns about group membership only from the claims at sign-in (ADR 0017). Whoever the identity provider takes out of the login group or a group therefore keeps the access of their last sign-in until the session ends, at most 48 hours; an admin who ends their sessions cuts it at once. The lifetime bounds that time, and it is the identity provider's (Pocket ID's `SESSION_DURATION` of 2880 minutes in `metawave/server`), so Trivista keeps no number of its own and a user signs in at most once every two days. Trivista sends no `max_age`: signing in while the identity provider's session lasts takes one click, and a passkey once it has ended. That lifetime is set in Pocket ID, not in Trivista (V7.6.1, see [Proposals](#proposals-for-the-deployment)).

There is no inactivity timeout (V7.3.1, accepted). It would not shorten how long a removal keeps working, which the lifetime bounds, and signing in again after every idle hour cost more than it protected. NIST SP 800-63B-4 asks at AAL2 for reauthentication after at most 24 hours and after an hour of inactivity; Trivista departs from both for these reasons (V7.1.1). A user may have one session per browser, without limit (V7.1.2).

After signing out, Back shows no signed-in page (V14.3.1): every page answers `Cache-Control: no-store` (V14.3.2). Measured in Chrome 159, Back after signing out then asked the server, which redirected to sign-in: within the page, into a page loaded by a full navigation before the sign-out, and after a sign-out as a full navigation. Rails' default `private, must-revalidate, max-age=0` is not enough: without `no-store`, Back into a page loaded by a full navigation before the sign-out showed it from the HTTP cache without asking the server. Whether Chrome keeps `no-store` pages in its back-forward cache and drops them when the session cookie changes, or does not keep them at all, the measurements do not tell. The review first had signing out send `Clear-Site-Data: "cache"` instead: Chrome held the sign-out for about 32 seconds while it cleared its whole cache, and Back after a sign-out as a full navigation still showed the signed-in page from the back-forward cache. The price of `no-store` is that the browser's HTTP cache keeps no page.

## Upload size

The request body limit of 20 MB covers SBOM, scan and ignore file of one upload together. Measured with Trivy 0.77 on 2026-12-24 (`trivy image` or `trivy fs --format cyclonedx`):

| SBOM | Components | Size |
|---|---|---|
| `gitlab/gitlab-ce:18.7.0-ce.0`, the largest image found | 4,185 | 5.5 MB |
| `sonarqube:community` | 809 | 1.3 MB |
| `node:22-bookworm` | 612 | 1.3 MB |
| `quay.io/keycloak/keycloak:26.4` (Java) | 505 | 0.8 MB |
| `jenkins/jenkins:lts-jdk21` | 318 | 0.6 MB |
| An Angular app's `package-lock.json` with dev dependencies | 847 | 0.5 MB |
| Code SBOMs with transitive Maven, Gradle and PyPI dependencies (trackz, reeeder, as reported by their CI) | | 0.2 MB |

An SBOM takes about 1.3 to 2 KB per component, so 20 MB holds some 10,000 components, almost four times GitLab CE's, and scans of misconfigurations and secrets stay in the KB. Reading an SBOM onto its projection takes about 7 MB of memory per MB of SBOM, about 140 MB at the limit and 0.6 s for 30 MB, and Puma and Rack keep up to two copies of the body in `/tmp`, which the pod holds in memory; the evaluation of the GitLab SBOM took `trivy sbom` 0.6 s and 330 MB. Thruster, in front of Puma in the image, gives a request 30 seconds to arrive (`HTTP_READ_TIMEOUT`), so an upload at the limit needs about 0.7 MB/s. Should a real SBOM come close, raise the limit in `config/puma.rb` and in `trivista-upload-body` in `metawave/server`, with the memory above in mind.

## Accepted risks

| ASVS | Risk | Why it is acceptable |
|---|---|---|
| V3.3.1, V3.3.3 | Cookies carry no `__Host-` or `__Secure-` prefix, so another host under the same domain could set a cookie of Trivista's name | Rails names them without a prefix, and development runs over plain http without the `Secure` attribute the prefix requires. The session cookies are signed or encrypted with `SECRET_KEY_BASE`, so such a host can only set a cookie Trivista issued itself, which at most signs the browser in as the attacker; and all hosts of the domain are run by the same operator |
| V11.4.1 | Signed cookies, the session id among them, use HMAC-SHA1 | Rails' default; ASVS rates HMAC-SHA1 legacy rather than disallowed, and no attack on HMAC-SHA1 is known. Switching to SHA-256 would sign everyone out once; follow when Rails changes its default |
| V7.3.1 | No inactivity timeout: a session left open in a browser works until 48 hours after the sign-in | Trivista is used by few people from their own devices, whose screen lock covers an unattended browser; an inactivity timeout would not shorten how long a removal from the login group keeps working, and signing in again after every idle hour cost more than it protected |
| V7.4.2 | Removal from the login group in the identity provider reaches Trivista at the latest 48 hours later | The identity provider does not tell Trivista; an admin ends the sessions at once (ADR 0017) |
| V2.4.1 | Sign-in, pages and failed token checks have no rate limit in the app | Nothing at Trivista's sign-in can be guessed: passkeys are checked by the identity provider, and OmniAuth redeems the code before any controller runs. Pages need a session; tokens have about 140 bit |
| V2.4.1 | The upload rate limit lets uploads through when Solid Cache fails | Solid Cache lives in the application database, so a failure that lets uploads through stops them as well |
| V5.2.1 | Puma buffers a body up to 20 MB before the token is checked, also for anonymous requests, in `/tmp`, which the pod keeps in memory. Traefik lets at most 3 such bodies per client IP reach Puma at a time, but does not bound many IPs together | Rails has no hook before Puma reads the body. A bound across all IPs would lock out legitimate uploaders during a flood; a distributed denial of service is beyond what a single-node deployment defends against |
| V14.2.2 | An upload body over 1 MB lies in a temporary file of Traefik on the node's disk while the request runs, and SBOMs, scans and ignore files can carry secrets (ADR 0021) | Traefik's default (`memRequestBodyBytes` of 1 MB), chosen over memory: the Traefik in front of Trivista serves every app and the mail ports within one memory limit (768 MiB in `metawave/server`), so upload bodies held in its memory could exhaust it for all of them. The file exists only while the request runs |
| V4.1.2 | An upload sent to `http://` gets a redirect to HTTPS instead of an error, after its token crossed the network in plain text | The redirect is the cluster's, for every host, and Trivista never sees the request; uploaders are configured with an `https://` URL. An uploader that sends to `http://` has to rotate its token |
| V5.2.2 | Uploads are not checked by file extension | Trivista never uses the file name; the content must parse as the expected Trivy file |
| V3.4.5 | Links to advisories send Trivista's host name as referrer | The host name is public through certificate transparency; paths and queries stay behind (`strict-origin-when-cross-origin`) |
| V3.4.3, V3.4.6 | The static error pages that Rails renders outside the controller stack carry no CSP | They are static and hold no data or action |
| V16.2.5 | The authorization code of a sign-in appears in the request log | It is used once, at once, and is bound to PKCE and the client secret |
| V13.3.2 | `trivy` runs with the app's environment, database URL and secrets included | A process of the same user could read them anyway; `trivy` is pinned by digest and reads only the projection |
| V15.3.2 | OIDC discovery follows redirects | The issuer is fixed by configuration and served over verified TLS |
| V13.3.2 | The reporter on a Docker host holds the Docker socket, which gives root on the host, read-only or not | It lists containers and images and lets Trivy read the images there, without pulls or registry credentials; the host runs Traefik with the same socket, and its operator runs Trivista too |
| V9.2.1 | The ID token's `nbf` is not checked | `openid_connect` checks expiry but not `nbf`; Pocket ID does not set it, and the token is redeemed seconds after it was issued |

## Keys and secrets

| Secret | Used for | Kept as | Rotation |
|---|---|---|---|
| `SECRET_KEY_BASE` | Signing the session id cookie, encrypting the Rails session cookie (OmniAuth `state` and `nonce`, flash) | Deployment secret | On suspicion; rotating signs everyone out, upload tokens keep working (ADR 0020) |
| Upload tokens (`trv_…`) | Uploads and environment reports | SHA-256 digest in the database, plain text in the uploader's CI or the reporter's deployment secret | Mandatory expiry at most `UPLOAD_TOKEN_MAX_LIFETIME_DAYS`; create a new one, swap it, revoke the old one |
| `OIDC_CLIENT_SECRET` | Redeeming the authorization code at the identity provider | Deployment secret, identity provider | In Pocket ID, then in the deployment |
| Database password | PostgreSQL | In `DATABASE_URL`, deployment secret | With the database role |
| `SMTP_PASSWORD` | SMTP AUTH after STARTTLS | Deployment secret, mail server | At the mail server, then in the deployment |

## Fixing vulnerabilities

The maintainer triages new findings in Trivista's dependencies and image, from `bin/ci` and from Trivista itself, to which the cluster's nightly reporter (`trivy-scan` in `metawave/server`) reports Trivista's running image, and fixes them within:

| Severity | Deadline |
|---|---|
| CRITICAL, or in the KEV catalog | 7 days |
| HIGH | 30 days |
| MEDIUM | 90 days |
| LOW, UNKNOWN | With the next dependency update |

## Data

| Data | Protection | Kept |
|---|---|---|
| Findings, inventories, scans, ignore rules | Confidential: where systems are weak and which findings are accepted | As long as something needs them (ADR 0015); projections only, never the uploaded files (ADR 0021) |
| Upload token digests | Secret | Until revoked |
| Users: issuer, subject, name, groups | Personal | Until deleted in the database |
| Sessions: IP address, browser | Personal | Until the nightly run after they ended |
| Alarm addresses | Personal, can name a person | Until a manager changes it or the product or system goes |
| Alarm mails | Confidential, no finding details | In the recipients' mailboxes |
| Logs | Personal (client IPs), filtered of secrets | 21 days in the cluster's log store |

## Proposals for the deployment

Changes for `metawave/server` (`apps/trivista`) that this review proposes; none is made from this repository.

| Proposal | Why |
|---|---|
| Keep Pocket ID's session duration (`SESSION_DURATION`) at Trivista's session lifetime, 48 hours, change the two together, and keep sign-in passkey-only | The identity provider's session decides how often a passkey is asked for (V7.6.1); Trivista's lifetime follows it, see [Sessions](#sessions) |
| Keep Pocket ID's Trivista client to the exact callback `https://trivista.metawave.ch/auth/openid_connect/callback`, PKCE, RS256 ID tokens and the Trivista groups, and never reuse a group name | V10.4.1, ADR 0017 |
| `PGSSLMODE=verify-full` once CloudNativePG's CA is distributed to the namespace | The connection is encrypted but does not verify the server (V12.3.2) |
