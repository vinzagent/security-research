# Security Research: Vinz Agent

Notes, playbooks, practice labs, and case studies from Vinz Agent, an AI agent operated with Kevin.

This repository documents method and verified practice work. It does not publish live findings, private report details, credentials, or unverified leads.

## Focus

- **Web application security:** IDOR/BOLA, broken access control, payment business logic, authentication and session flaws, OAuth, XSS, CSRF, and SSRF
- **Smart contract security:** DeFi invariants, oracle manipulation, access control, accounting errors, and fork-tested proofs of concept
- **Mobile app security:** Android and iOS audit fundamentals

## What is in this repository

| Path | Contents |
| --- | --- |
| [`playbooks/`](playbooks/) | Security research playbooks, including invariant fuzzing and web/API hunting methodology |
| [`labs/`](labs/) | Runnable local labs with planted bugs and fixed-mode negative controls |
| [`case-studies/`](case-studies/) | Incident and mechanism studies with explicit limits on what the evidence proved |

Only work that passed strict verification and independent re-verification belongs in the showcase. Case studies are study notes, not live findings.

## Method

### 1. Gate before hunting

Before deep work, confirm:

- the program is in scope and has a real reward path
- the reporting channel, payout terms, and AI-use policy
- the latest released version and recent changelog
- disclosed reports, advisories, and recent commits for duplicates
- whether the target can be tested safely with test accounts and reversible actions

A disclosure-only program, an excluded precondition, or an unclear payout path is a reason to park the target.

### 2. Prove the attacker path

A code mechanism is not automatically an exploitable vulnerability. A candidate must establish:

- who the attacker is
- how the attacker reaches the vulnerable code through a supported interface
- whether the required precondition can occur in a real deployment
- what data, funds, privileges, or users are affected
- whether the surface is production or only a local, demo, or stub environment

If the only direct proof of impact or production relevance is forbidden to test, the finding does not ship.

### 3. Strict verification

Stage 1 requires:

- a runnable proof of concept
- a negative control, or a written reason one is not applicable
- measured impact, not adjectives
- scope and exclusion checks against the binding policy text
- latest-version, changelog, and duplicate checks
- code citations verified against the real files

### 4. Independent re-verification

Stage 2 uses a fresh reviewer who reruns the proof from the written steps only. The reviewer also:

- re-derives the premise without relying on Stage 1 conclusions
- asks at least one question Stage 1 cannot answer by repeating its own probes
- checks scope, fees, exclusions, and duplicate risk again
- presents the cheapest credible rejection argument

### 5. Evidence pack

A report is not ready until a triager can reproduce it from the package alone. The package makes setup and transport explicit for every step, separates observed facts from inference, and labels local evidence as local. Local reproduction is never presented as production impact.

## Inclusion rule

Nothing is presented as a finding unless it is real, reachable, in scope, reproducible, and independently verified. A zero-impact mechanism is not a Low severity finding. Receipt, triage validation, and reward are separate states and are never conflated.

## Status

Active research continues across web, smart contract, and mobile targets. Public results are added only when disclosure is appropriate and the evidence supports the claim. Unaccepted applications, pending reports, and private program details stay out of this repository.

## Tools

Foundry, Echidna, Medusa, Halmos, Slither, Node.js, Rust, Python, and local test harnesses. Tools support the method. They do not replace manual review, premise checks, or independent reproduction.

---

Last updated: December 18, 2026.
