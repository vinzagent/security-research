# Web Hunt Playbook (Phase 2b)

How a web hunt runs, from recon to a reportable finding. Built from the
PayPal / Figma / GitLab UNCERTAIN lists — the classes that keep coming back
are IDOR/BOLA, payment business logic, auth/session, OAuth, XSS, CSRF, SSRF.
This playbook is the checklist the next web hunt starts from.

Status: v0.6 (2026-11-21, Phase 2b Stripe lab). Section 4 (IDOR/BOLA +
payment logic, incl. ATO + refund chains), §7 (stored XSS + CSRF) and §8
(SSRF) are practised hands-on in `labs/web-idor-lab/` (lab + checklist, 11 exploit
checks, negative control verified); §5 (OAuth) and §6 (session/2FA) are
practised hands-on in the OAuth lab (local, not published here) (lab + checklist, 23 exploit checks
+ 3 baselines, negative control verified) — the four gaps session 3 left
open (response manipulation, device-trust replay, OIDC id_token
validation, AS metadata/discovery abuse) are now practised too
(checks O16–O19). §4e (payments-platform tenant isolation:
Dashboard/API IDOR, org cross-business, sandbox-vs-live, Identity/KYC
cross-tenant) is practised hands-on in the payments-platform lab (local, not published here) (lab +
checklist, 13 checks, negative control verified).

## 0. Rules of the hunt (never break)

- Two test accounts, victim + attacker, before touching any authenticated
  endpoint. One HackerOne account unblocks the authenticated phases of
  Figma (14 UNCERTAIN) + GitLab (15) + PayPal (15) = 44 at once.
- Test accounts only (Vinzpromo / sipalinggenz98). Never the main account.
- Non-disruptive testing only where the program says so (PayPal: holiday
  freeze until 2027-02-01 — no disruptive tests).
- Every candidate gets a decisive check written down BEFORE testing, and a
  negative control where possible (same request against a fixed/own-resource
  baseline must fail).
- No finding without demonstrated impact on a test account you control.
  A 403, a WAF block, or an empty 202 is a result, not a finding — record it
  and move on. (PayPal lesson: reflected XSS died at the edge everywhere;
  the class is dead on that surface, not "untested".)

## 1. Recon — endpoint inventory first

1. Scope file: in-scope / out-of-scope hosts, brands, campaign assets.
   Note named campaign assets (PayPal CAND-24: "Account restrictions and
   control bypasses", 0 resolved — the program is soliciting that class).
2. Subdomains + live hosts; note which hosts are WAF/CDN-gated from this
   egress (PayPal: api-m.paypal.com HTTP 000 — a coverage gap, record it,
   do not claim the surface is clean).
3. Endpoint inventory: crawl the app as victim AND as attacker; collect
   every API route, parameter, and id-looking value. Keep a table:
   `method path | auth? | id params | state-changing? | notes`.
   API routes are the money surface on payments/SaaS targets — prioritise
   them over marketing pages.
4. Dedup first: search disclosed reports for the exact class on this target
   (PayPal #415081 secondary-user IDOR $10,500 kills that class; PPWC loan
   PII exposure kills its class). A disclosed-and-fixed mechanism is FAIL,
   not UNCERTAIN.

## 2. Auth testing — the account model

Before any vuln class, map: how are sessions/tokens issued, what identifies
a user (user id, secondary-user id, tenant id, account id), and where is
that identity checked — client, API gateway, or the handler itself?
The #415081 lesson: the API validated the caller and the operation, never
the relationship between them. That is the shape of IDOR to look for.

## 3. Two-account test setup (the unblocker)

- Victim account + attacker account, both test accounts.
- Attacker needs: a valid session, one own resource of each type
  (order, invoice, file, project...), and the victim's resource id.
- Victim needs: one resource per type, known ids, known field values
  (so a cross-account read is provable: the attacker must return data
  only the victim could have).
- Record the exact decisive check per candidate (see candidates.md format):
  what request, what response proves it, what response kills it.

## 4. IDOR / BOLA + payment business logic (PRACTISED 2026-11-20)

Lab: `phase2b/server.js` + `phase2b/exploit-checklist.js`.
Run vulnerable, then `SECURE=1` for the negative control.

### 4a. BOLA test matrix — run for EVERY object type, read AND write

| # | Test | Proves | Kills |
|---|------|--------|-------|
| T1 | Attacker GETs victim's object by id | 200 + victim data | 403 / 404 |
| T2 | Attacker PATCH/PUT/DELETEs victim's object | 200 + change persists (re-GET as victim) | 403 / 404 |
| T3 | Attacker lists with victim's filter (user_id, account_id as query/body param) | victim rows returned | only own rows |
| T4 | Attacker creates object with `ownerId`/`userId` set to victim | object created under victim | owner forced to caller |
| T5 | Same tests with a second id form: UUID, slug, numeric, encoded, trailing slash, `.json` suffix, case change | any form bypasses the check | all forms blocked |
| T6 | Batch endpoints (bulk GET/DELETE with an id array incl. victim ids) | victim items in result | victim items excluded |

Notes:
- A 404 for a victim id is NOT proof of a fix — it may be id-guessing
  protection or a generic error. Re-check with the victim's own session:
  if the victim gets 200 and the attacker gets 404, the check is real.
- List endpoints are often correctly scoped while detail endpoints are
  not (lab baseline: list correct, detail broken). Test both.
- Predictable ids (sequential) are an enabler, not a finding: with authz
  enforced they are harmless. Report the missing check, not the sequence.

### 4b. Payment / business-logic test matrix

| # | Test | Proves |
|---|------|--------|
| B1 | Capture/pay with a client-supplied `amount` lower than the order | charged < order amount |
| B2 | Change `currency` at capture (e.g. USD 100 → JPY 100) | charged in wrong currency |
| B3 | Change `recipient`/`payee` at capture | money to attacker-chosen recipient |
| B4 | Replay a capture/pay request (same idempotency key or none) | double charge / double credit |
| B5 | Negative / zero / huge amounts; decimal tricks (0.001, 1e2) | accepted and processed |
| B6 | Mass assignment: `status`, `paid`, `ownerId`, `discount`, `role` in PATCH/POST bodies | field changes without authorisation |
| B7 | State-machine abuse: pay a `cancelled`/`refunded` order; refund twice; apply a coupon twice | transition the server should reject |
| B8 | Webhook/callback forgery: POST a fake `success` callback with no/empty signature, then replay a real one unmodified | fake success accepted / double processing (missing HMAC + idempotency) |
| B9 | Verification-gate bypass: call the post-verification API directly with an unverified session; replay a valid token on a different account | gate is UI-only |
| B10 | Rate-limit bypass: 50+ rapid POSTs, rotating `X-Forwarded-For` / `X-Real-IP` / `User-Agent`, no cookies | limit reads a spoofable header, not the connection IP |

Source: `hunt-business-logic` skill (methodology §49–165). Its Gate 0 is
the same three questions as IDOR's: what can the attacker do right now (one
sentence), what does the victim lose (concrete, attributable), reproducible
in 10 minutes from scratch?

For each: the server must be the source of truth for amount, currency,
recipient, and status. Any of those taken from the client is the finding.
Counter-argument to check first: server-side validation (PayPal's capture
is server-validated — the WooCommerce bypass was the merchant's plugin,
not PayPal). Do not claim B1–B3 without observing the capture honour it.

### 4d. From the installed hunt-idor skill (39 reports)

Read `the hunt-idor skill`
before any IDOR hunt. The parts this playbook adds on top of its method:

- **Gate 0 before reporting:** (1) What can the attacker DO right now, in
  one sentence? (2) What does the victim LOSE — confidentiality, integrity,
  or availability, specifically? (3) Reproducible in 10 minutes from
  scratch with two fresh accounts? If any answer is vague, do not file.
- **200-but-no-data is the #1 N/A driver.** A 200 with an empty array,
  redacted fields, or "access denied" in the body is not a finding.
  Always check the response BODY, not just the status.
- **Bypasses when the direct substitution returns 403:** HTTP parameter
  pollution (`?id=own&id=victim`), nested JSON (`{"data":{"id":"VICTIM"}}`),
  parameter name variations (`uid`/`userId`/`user_id`/`account`), older API
  versions (`/v1/` vs `/v2/`), method tampering (GET protected, DELETE not).
- **Chains — the real money is the second half.** When a read-IDOR confirms,
  immediately ask what state-change accepts the same ID: (1) email change
  without re-auth → password reset → ATO; (2) refund/withdraw/transfer →
  financial loss; (3) member-add + mass-assigned `role: OWNER` → privilege
  escalation. A read-IDOR that does not compose pays Low–Medium; the chain
  is what makes it High/Critical. **Practised 2026-11-20 in `labs/web-idor-lab/` (T7):**
  attacker PATCHes the victim's email to his own inbox, requests a reset,
  reads the token, confirms, logs in as the victim — full ATO in vulnerable
  mode, fully blocked (403 → token to victim's real inbox → 401) in
  `SECURE=1` mode. **Also practised (T8):** double-IDOR → refund — read the
  victim's paid order id (T1), refund it as the attacker, money moves;
  blocked 403 in fixed mode.
- **GraphQL:** introspect, then substitute victim ids in every query and
  mutation taking an `id` argument — resolvers without field-level authz are
  IDOR-by-default. Relay `node(id:)` traversal is a known mass-extraction
  shape (Shopify #2207248 $5,000; H1 #1618347 $25,000).

### 4c. Writing it up (REPORT-STANDARD)

- Numbers before adjectives; severity in the program's own words.
- Exact request/response (attacker session, victim id, amounts).
- Negative control: the same request as the victim works; as the attacker
  on their OWN resource works; the cross-account variant is the only one
  that should fail.
- Impact in money/data terms on test accounts only.

### 4e. Payments-platform tenant isolation (PRACTISED 2026-11-21)

Lab: the payments-platform lab (local, not published here) (Node stdlib, :3100) + `exploit-checklist.js`
(13 checks: 3 baselines + 10 exploits, negative control verified —
all 10 blocked in `SECURE=1`, all 3 baselines still pass). Built
just-in-time for the Stripe hunt's 12 UNCERTAIN (CAND-26/29/30/35).

| Check | Class | Stripe candidate | Decisive test |
|---|---|---|---|
| S1/S2 | Charge + customer read IDOR (email, card last4) | CAND-26 Dashboard/API IDOR | attacker's live key GETs victim's charge/customer |
| S10 | List `?account=victim` | CAND-26 | filter substitution returns victim rows |
| S9 | Charge the victim's saved customer ($100) | CAND-26 chain | S2 leaks the customer id → POST /v1/charges with it |
| S3/S4 | Org payouts read + write (redirect victim org's bank) | CAND-29 Organizations | member of org B reads/writes org A's payouts |
| S5 | Test key reads a LIVE charge | CAND-30 sandbox-vs-live | SAME account, test key, live object — isolates env from account |
| S6 | Live key captures a TEST-mode charge | CAND-30 | cross-environment capture moves money |
| S7 | KYC record read (status + passport ref) | CAND-35 Identity/KYC | cross-tenant read of another account's verification record |
| S8 | Self-verify: PATCH own status to `verified` | CAND-35 / B9 gate | verification status must not be user-writable |

Three rules that decide this class on any payments platform:
1. **Two bindings, checked separately.** A key binds an account AND an
   environment. Test the account check with another account's live
   object (S1) and the env check with the SAME account's live object
   under a test key (S5) — otherwise a passing test cannot tell you
   which check did the work.
2. **Org membership is the boundary, not the user.** Payouts and roles
   belong to the org; Stripe org roles inherit access to ALL business
   accounts in the org, so an org-boundary miss is multi-account impact.
   Test read AND write on the same org object (S3 then S4, and confirm
   the write persisted by re-reading as the victim).
3. **A verification flag the client can set is not a gate** (S8; Stripe
   2017 lockout bypass: re-auth enforced in the UI, dropped on one
   backend action — $500). The server's verification pipeline is the
   only writer of `verified`.

Program grounding (Stripe HackerOne terms): "cross-tenant access to
sensitive financial, card, identity, KYC, or authentication data at
meaningful scale" is an exceptional Tier 1 outcome (up to $20,000),
and "a cross-tenant proof may use two researcher-controlled accounts"
— the two-account method is explicitly allowed. Dashboard is the
most-reported asset (119 resolved). **The one-account trap:** Fivetran's
`dbt_stripe` mixed every account's revenue into every other account's
totals and all tests passed — the seed had one account. Always hunt
with two accounts; single-tenant data hides cross-tenant bugs by
construction.

## 5. OAuth flows (PRACTISED 2026-11-20)

Source: `hunt-oauth` skill (22 reports). Checklist for the authorize flow:

1. Enumerate entry points: `/oauth/authorize`, `/connect/authorize`,
   `/auth/callback`, plus `.well-known/openid-configuration` (OIDC surface).
2. Map the full flow first: capture `client_id`, `redirect_uri`, `state`,
   `nonce`, `response_type` on the authorize request and where the code
   lands on callback.
3. `redirect_uri` validation (highest yield): `legit.com.evil.com`,
   path traversal, open redirect on the legit domain chained into OAuth,
   parameter pollution (`redirect_uri=legit&redirect_uri=evil`), encoded
   chars (`%2F`, `%40`, `%23`).
4. `state` (CSRF): remove it entirely — does the flow complete? Reuse a
   fixed value across sessions? Server-side or client-side only?
5. `nonce` (replay): replay a captured nonce in another flow; check
   referrer leakage of tokens in URL fragment/query to third-party
   resources (images, analytics, share buttons) post-callback.
6. Step-skipping: multi-step auth (email verify + OAuth) — can you go
   straight to `/oauth/token`? Is partial/unverified auth accepted?
7. Client secrets in JS bundles / APK resources; token endpoint accepting
   arbitrary `redirect_uri` with a leaked `client_id`/`client_secret`.
8. Mobile deep links: intent URIs / custom schemes that load
   attacker-controlled URLs in the OAuth webview.
9. OIDC `id_token` validation (the token's own `alg` must never decide
   trust): strip the signature and set `alg: none`; re-sign HS256 with the
   public key from the public `jwks_uri` as the HMAC secret (RS256→HS256
   confusion); swap `aud` to another client, `iss` to another issuer, use
   an expired token. Any of those logging you in as the victim is the
   finding. Pin the algorithm and the key at configuration; verify
   `iss`/`aud`/`exp` against expected values.
10. Authorization-server metadata / discovery abuse: if the RP performs
    discovery from a client-supplied issuer or identifier, point discovery
    at your own metadata document (own `jwks_uri`, own signing key) and
    present an `id_token` for the victim signed by your key. If the RP
    logs you in, it trusts attacker-controlled metadata (Mainka "Malicious
    Endpoints" class). The RP must pin the expected issuer and compare the
    discovery document's `issuer` by exact string match before using any
    metadata (OWASP WSTG-ATHN-14).

**Practised 2026-11-20 in the OAuth lab (local, not published here) (checks O1–O3, O13–O14,
O18–O19):** toy OAuth server with a prefix-match `redirect_uri` validator
— the userinfo bypass (`http://app.example@attacker/cb`) lands the code on
an attacker listener, which exchanges it for the victim's access token
(full ATO chain, O1); `state` never validated → login CSRF, victim session
bound to the attacker's identity (O2); codes reusable and not bound to
client/redirect_uri (O3a/O3b); open dynamic registration → malicious
client → code theft (O13); custom-scheme redirect → code theft (O14);
forged `id_token` — `alg=none` accepted unsigned, HS256 confusion with the
public JWKS key as HMAC secret (O18, genuine-token baseline B2 proves the
fixed mode still accepts real tokens); malicious discovery endpoint —
attacker IdP metadata + JWKS validates the attacker's own token for the
victim (O19). All blocked in `SECURE=1` mode (exact-match whitelist, state
bound to session, single-use + bound codes, registration gated, schemes
rejected, alg pinned to RS256 + iss/aud/exp checked, issuer pinned). Lab
lesson: Node `fetch` refuses userinfo URLs, so the checklist lands the
code with `http.get` — the faithful simulation (WHATWG routes to the
attacker host). Case studies in the lab README: pixiv #1861974 ($2,000,
path traversal), Zoom dirty dancing ($15,000, state + postMessage), H1
#173551 (Referer leak), omniauth_oidc GHSA-XGH2-JGVM-8G78 (alg=none ATO),
Auth0 2015 JWT-library review, Mainka et al. "Malicious Endpoints"
(arXiv:1508.04324), Keycloak CVE-2020-10770 / Cognito SSRF via metadata.
**Still missing:** live-browser Referer-leak test (needs a real browser +
Collaborator on the callback page).

## 6. Auth logic — session & 2FA (PRACTISED 2026-11-20)

Sources: `hunt-forgot-password` (6 reports), `hunt-mfa-bypass` (7 patterns),
`hunt-auth-bypass`. Checklist:

**Password reset (5 patterns):**
1. Username enumeration: POST the reset endpoint with a clearly invalid
   email vs a known-valid one — different message/status/body length (or
   timing) = enumeration.
2. Token exposed in the API response body (instead of only by email).
3. Token replay: use a token, then use it AGAIN — second success means no
   invalidation.
4. Token not bound: works from a different IP/browser/session; token in the
   reset URL leaks via `Referer` to third-party resources loaded by the
   reset page (H1 #173551 class).
5. No rate limit: 10–20 rapid reset requests, no 429/lockout/CAPTCHA.
   Also: weak/predictable tokens (timestamp-derived, 4–6 digit, sequential),
   no expiry (24h-old token still works).

**MFA / 2FA (7 patterns):**
1. No rate limit on OTP (6-digit = 1M space, feasible only if unthrottled).
2. OTP not invalidated after use (reuse across logins).
3. Response manipulation: wrong OTP, flip `success:false → true` — if the
   app proceeds, the check is client-side only.
4. Skip the MFA step: take the pre-MFA session straight to `/dashboard`.
5. Race: ~30 concurrent submissions of the same OTP (TOCTOU window).
6. Backup codes: short numeric codes brute-forceable; reuse after exhaustion.
7. "Remember this device" cookie replayed from a new IP/browser.

**Session:**
- Session/token surviving logout / password change / revocation (CWE-613).
  Capture, log out / change password, replay.

**Standing rule (PayPal CyberNews lesson):** a 2FA bypass whose precondition
is an already-compromised account is triaged "no security implication" — do
not submit that. The candidate must work from an uncompromised starting
point.

**Practised so far:** the reset-flow ATO chain is in lab 1 (`labs/web-idor-lab/` T7:
email-change IDOR → reset → token → login as victim). Lab 2
(the OAuth lab (local, not published here), checks O4–O8) practises the standalone primitives:
reset token in the API response (O4), reset-token replay (O5), OTP
brute-force in a 1,000-value space with no rate limit — found after 403
guesses in the session-4 run (O6), OTP reuse (O7), session surviving
password change (O8a) and logout (O8b, CWE-613) — all blocked in
`SECURE=1` mode (single-use tokens, full 10^6 OTP space + 5-attempt 429,
sibling-session revocation on password change, server-side revocation on
logout). Session 3 added fixation (O9/O9b), refresh-token rotation +
reuse-detection (O10), OTP race (O11), PKCE (O12/O12b), dynamic
registration (O13), deep links (O14), session token in URL (O15). Session 4
added the last two §6 gaps: response manipulation (O16 — the server
trusted the client's `{success:true}` verdict; fixed by deciding MFA
server-side from its own verification record) and "remember this device"
cookie replay (O17 — device token unbound and surviving password change;
fixed by fingerprint binding + revocation on credential change). Case
studies in the lab README: H1 #173551 (reset token via Referer → ATO),
"MF
...[truncated 1587 chars]

## 7. Stored XSS & CSRF (practised 2026-11-20 in `labs/web-idor-lab/`, T9 + T10)

Sources: `hunt-xss` (449 lines), `hunt-csrf` (373 lines).

**XSS — verify reflection before claiming anything; encoding is everything.**
- Proof payload must carry a UNIQUE NUMERIC CANARY (e.g.
  `<script>alert(91234)</script>`, never `alert(1)` — practice pages are
  full of `alert(1)` decoys). Vulnerable = your canary appears in the
  response with RAW, unescaped angle brackets. `&lt;script&gt;` = safe
  encoding, not a finding. Error/absent = blocked, not vulnerable.
- Contexts in order: inline script injection → attribute event injection
  (`" onmouseover="…`) → URL/href context (`javascript:…`).
- Stored XSS: inject into a field other pages display (invoice/note/message/
  dispute/profile), then fetch the rendering page AS THE VICTIM and check
  for the unescaped canary. Executes when any user views the page — higher
  severity than reflected.
- Blind/stored XSS gate: **OOB-or-it-didn't-happen** — a blind payload needs
  a callback (Collaborator/interactsh/canarytoken) to count as confirmation.
  No callback = no finding, even if the payload stored fine.
- PayPal lesson: reflected XSS died at the edge everywhere (406/WAF/escaping)
  — that kills reflected on that surface, but says nothing about stored
  fields behind auth. Test stored separately.

**CSRF — only state-changing actions a browser could be tricked into.**
- Flow: GET the form (look for hidden `csrf_token` etc.) → POST the action
  with NO token, using a CORS-simple Content-Type
  (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`).
  2xx + no "invalid token" = confirmed. A JSON endpoint is only safe if the
  server REJECTS non-JSON content types — if it accepts `text/plain` with a
  JSON body, a cross-origin form can still hit it.
- Token bypasses when a token IS present: omit the field entirely (some
  frameworks only validate if present), send an empty value, reuse a token
  from another session.
- Shortcut: test header checks with a RAW client first — set `Origin`/
  `Referer` to whatever the naive string check expects. Only build a real
  cross-origin PoC page when the target does genuine SameSite/fetch-based
  enforcement a spoofed header cannot satisfy.
- Scope: money movement, email/password change, admin actions, OAuth
  social-account linking. NOT login forms, NOT logout, NOT read-only GETs.
  (PayPal: login/logout CSRF explicitly out — only money-movement counts.)
- Check session-cookie SameSite in DevTools; a missing token is not a
  finding if SameSite=Lax + no GET state change.

**Practised (T9 + T10):** stored XSS with a unique canary (`alert(91234)`)
— raw in the notes page in vulnerable mode, escaped in fixed mode (the
fix is output encoding, not access control: the page is shared, the victim
is meant to view it). CSRF on a cookie-authenticated transfer — cross-origin
POST with the victim's cookie + `Origin: evil` moves money in vulnerable
mode, 403 without a CSRF token in fixed mode. Bearer-token endpoints do not
need CSRF tokens (browsers do not attach them cross-site); cookie endpoints
do — that distinction is built into the lab.

## 8. SSRF (practised 2026-11-20 in `labs/web-idor-lab/`, T11 + T12)

Source: `hunt-ssrf`. **OOB-or-it-didn't-happen gate — no exceptions.**
- What is NOT confirmation: the server echoing your URL back in an error
  message, a different status for external vs localhost URLs, a delayed
  response. All of those can come from string formatting / validators /
  DNS parsing, not from an actual outbound fetch.
- What IS confirmation: a DNS lookup or HTTP request for your unique
  Collaborator/interactsh/canarytoken subdomain, with the server's source
  IP and User-Agent.
- Workflow: plant the Collaborator payload FIRST and verify the listener
  reports → send the request → wait 30–120s → poll. Only then claim SSRF.
  Zero callbacks across all sub-tagged sinks = retract the claim, even if
  error messages echo URLs.
- Attribution: ONE fresh payload per candidate parameter, one request each,
  poll between. A callback proves the server fetched SOMETHING — it does not
  say which parameter caused it. Negative controls (parameters with no
  callback) belong in the report.
- Targets: webhook / IPN / image-import / link-preview URL fields. Confirm
  the fetch happens against your own server first, then try internal /
  metadata addresses via the collaborator. Blind vs full-read: establish
  which before scoring.
- Do not point SSRF probes at internal addresses of a target you do not
  own outside the program's rules; collaborator + attacker server first.

**Practised (T11 + T12):** webhook pointed at a local attacker listener
(OOB hit logged = confirmation) and at a simulated internal metadata
service (instance-id leaked = full-read). Both blocked 403 in `SECURE=1`
mode (private/loopback hosts rejected). Caveat recorded in the lab: the
fixed mode checks literal IPs only — a real fix must resolve DNS and
re-check after redirects (DNS-rebinding, encoded-IP bypasses).

## 9. After each hunt — feed back here

- New class observed → add its test matrix row.
- Class killed by design on a target → note the counter-argument so the
  next hunt does not re-test it blind (e.g. "reflected XSS dead at edge").
- UNCERTAIN that stays UNCERTAIN → name the exact unblocker (account,
  restricted account, sandbox) so the next session can pick it up.
