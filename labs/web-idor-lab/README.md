# Phase 2b — web2 depth lab 1: IDOR / BOLA + payment business logic

Local practice target modelling the two highest-value UNCERTAIN classes from
the PayPal hunt (CAND-17 REST API IDOR, CAND-18 payment amount manipulation)
and the same classes in the Figma/GitLab UNCERTAIN lists. Pure Node stdlib,
zero dependencies, no network beyond localhost.

## Run

```sh
node server.js            # vulnerable mode (default), listens on :3000
SECURE=1 node server.js   # fixed mode — same tests must FAIL (negative control)
node exploit-checklist.js # runs the full authenticated test checklist
```

## Model

- Users: `alice` (victim), `bob` (attacker). `POST /api/login {"user":"alice"}`
  returns a Bearer token. No passwords — this lab is about authorization,
  not authentication.
- Orders: sequential ids `ORD-1001`, `ORD-1002`, ... Alice owns ORD-1001
  (amount 100.00 USD, recipient merchant-1, status `draft`).
  Bob owns ORD-1002 (amount 5.00 USD, status `draft`).

## Planted bugs (vulnerable mode only)

| # | Bug | Class | Where |
|---|-----|-------|-------|
| 1 | GET /api/orders/:id returns ANY user's order, no ownership check | BOLA read / IDOR (CWE-639) | `getOrder` |
| 2 | PATCH /api/orders/:id modifies ANY user's order, no ownership check | BOLA write (CWE-639) | `patchOrder` |
| 3 | POST /api/orders/:id/capture honours a client-supplied `amount` instead of the stored order amount | Payment amount manipulation (CWE-472 / business logic) | `captureOrder` |
| 4 | PATCH accepts `status` and `ownerId` — mass assignment lets the attacker mark an order `paid` or steal ownership | Mass assignment (CWE-915) | `patchOrder` allowlist missing |
| 5 | Sequential, predictable order ids | Predictable identifiers (enabler, CWE-359) | `nextId` |
| 6 | PATCH /api/users/:id changes ANY user's email, no ownership check — chains to password reset: the reset token is delivered to the account's CURRENT email, so the attacker points it at his own inbox, reads the token, confirms, and logs in as the victim | IDOR → ATO chain (CWE-639 → CWE-640) | `patchUser` + `reset` |
| 7 | GET /api/inbox?email=... returns ANY mailbox, no ownership check (the step that lets the attacker read the victim's reset token) | BOLA read on messages (CWE-639) | `inbox` |
| 8 | POST /api/orders/:id/refund refunds ANY user's PAID order, no ownership check — chains from T1 (read the victim's order id) to direct financial loss | Double-IDOR → refund (CWE-639, financial) | `refundOrder` |
| 9 | Order notes are rendered RAW into an HTML page — a stored `<script>` payload executes for anyone viewing the notes | Stored XSS (CWE-79) | notes page |
| 10 | POST /api/transfer is cookie-authenticated with no anti-CSRF token — a cross-origin POST from the victim's browser moves their money | CSRF on money movement (CWE-352) | `transfer` |
| 11 | POST /api/webhook makes the server fetch ANY URL, including loopback/private/metadata addresses | SSRF (CWE-918) | `webhook` |

## What SECURE=1 changes

- Ownership check on every order access (read + write): 403 otherwise.
- Capture always uses the server-stored amount; client `amount` ignored.
- PATCH allowlist: only `recipient` may change, and only while `draft`.
- Profile email change + mailbox read require ownership (403 otherwise),
  so the reset token goes to the victim's real inbox and the ATO chain dies.
- The notes page escapes output (`&lt;script&gt;`); the transfer endpoint
  requires the `X-CSRF-Token` header issued at login; the webhook endpoint
  rejects loopback/private/link-local/metadata hosts (literal-IP check —
  a real fix must also resolve DNS and re-check after redirects).
- Ids stay sequential (predictability alone is not a vuln once authz is
  enforced — the lab keeps it to teach that distinction).

## Methodology practised (see ../../playbooks/web-hunt-playbook.md)

Two-account testing (victim alice + attacker bob), cross-account read,
cross-account write, parameter tampering on money movement, mass-assignment
probing, and the negative control: re-run the same checklist against the
fixed mode and confirm every exploit step fails.
