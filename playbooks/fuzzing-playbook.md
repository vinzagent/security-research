# Fuzzing Playbook — EVM DeFi Bug-Bounty Hunts

> Status: PRACTICED on Compound Comet (2026-11-20). Foundry invariants +
> Echidna + Medusa + Halmos all installed and run against the same local
> harness. This playbook is what actually worked, including the failures.
> Skill source: `the defi_invariant_fuzzing skill (Foundry / Echidna / Medusa / Halmos / Chimera pattern)`
> (Foundry / Echidna / Medusa / Halmos / Chimera pattern).
> Harness: `the local Compound Comet harness (not published here — the playbook is the portable part)`
> (README there has the run commands).

## 0. The one-paragraph version

Write your FREI-PI invariants as machine-checked properties in a Foundry
invariant handler FIRST — that is the highest-value step, and it is the only
tool that re-discovered a real finding (CAND-11) in our test. Port the same
properties to Echidna/Medusa when you want a second engine or parallelism.
Use Halmos ONLY for stateless math (rate curves, share/rounding arithmetic)
on small harnesses — it proves things fuzzers can only sample, but it chokes
on stateful deployments and on nonlinear arithmetic. Fuzzing never replaces
manual review: it checks the invariants you thought to write, nothing else.

## 1. Tool setup (exact, verified 2026-11-20)

All binaries below are official releases, checksum/signature-verified where
published. No curl|sh pipes, no random binaries.

| Tool | Version | Source | Install |
|------|---------|--------|---------|
| Foundry (forge/cast/anvil) | 1.9.0 | foundry.paradigm.xyz (official installer) | `~/tools/foundry/` — binaries directly in that dir; `export PATH="$HOME/workspace/tools/foundry:$PATH"` |
| Echidna | 2.4.0 | GitHub `crytic/echidna` release v2.4.0, `echidna-2.4.0-x86_64-linux.tar.gz` (SHA256 `a77a9050…2d1d`, Sigstore-verified, identity `…/echidna/.github/workflows/release.yml@refs/tags/v2.4.0`) | `~/tools/echidna/echidna` |
| Medusa | 1.5.1 | GitHub `crytic/medusa` release v1.5.1, `medusa-linux-x64.tar.gz` (SHA256 `ddfe1517…4546d3`, Sigstore-verified, identity `…/medusa/.github/workflows/ci.yml@refs/tags/v1.5.1` — note: `release.yml` is WRONG, the bundle identity ends in `ci.yml`) | `~/tools/medusa/medusa` (`medusa --version`; bare `medusa version` is an error) |
| Halmos | 0.3.3 | PyPI (`pip install halmos`) | venv `~/tools/pytools/venv` (system pip is PEP 668 externally-managed — use a venv, `pip install --user` fails); `halmos --version` |
| solc (for Echidna/Medusa via crytic-compile) | 0.8.15 | forge's svm | `~/.svm/0.8.15/solc-0.8.15` — put `~/.svm/0.8.15` on PATH when running Echidna/Medusa |
| crytic-compile (required by Echidna + Medusa) | 0.4.2 | PyPI (`pip install crytic-compile`, official Crytic package) | venv `~/tools/pytools/venv/bin/crytic-compile` — put the venv bin dir on PATH when running Echidna/Medusa |

Verify after install:

```bash
export PATH="$HOME/workspace/tools/foundry:$HOME/workspace/tools/echidna:$HOME/workspace/tools/medusa:$HOME/.svm/0.8.15:$PATH"
forge --version            # forge 1.9.0
echidna --version          # Echidna 2.4.0
medusa --version           # medusa version 1.5.1
~/tools/pytools/venv/bin/halmos --version  # halmos 0.3.3
```

Sigstore verification (how the two binaries above were checked — needs the
`sigstore` pip package, same venv):

```bash
sigstore verify identity --bundle <file>.sigstore.json \
  --cert-identity "https://github.com/crytic/echidna/.github/workflows/release.yml@refs/tags/v2.4.0" \
  --cert-oidc-issuer "https://token.actions.githubusercontent.com" \
  <file>.tar.gz
```

## 2. The method, in order

1. **Write FREI-PI invariants first** (manual review — this is still the
   hunt). Each invariant gets an ID (INV-01…), a plain-language statement,
   and the exact check.
2. **Encode 3–5 of them as a Foundry invariant handler.** Handler = one
   contract with an action per state transition (supply / borrow / repay /
   absorb / price move / warp / governance). Each action: bound the inputs,
   pre-check balances so calls rarely revert, `try/catch` the calls that
   legitimately revert. Ghost state (booleans/counters) for properties the
   invariant functions can't see directly (e.g. "absorb ever succeeded on a
   healthy account").
3. **A/B the dangerous action.** If a property depends on a privileged or
   governance action (a factor change, an upgrade, a pause), run the harness
   twice: once WITH the action available, once WITHOUT. The without-variant
   passing while the with-variant breaks is the proof that the action is the
   trigger — and the without-variant passing is also the documentation of
   your blind spot: a fuzzer that cannot call the governance action cannot
   find a governance bug. (Our run: NoGov all-pass in 7s; Gov broke CAND-11
   in 6s with a 3-call shrunk sequence: borrow, borrow, cut.)
   CORRECTION 2026-11-21: the NoGov "all pass" was seed-luck, not a
   structural guarantee. A later seed broke CAND-11 in NoGov too, via the
   by-design grace band (liquidateCF > borrowCF — see §7). Treat a
   passing without-variant as "not found with these seeds", never as
   "unreachable".
   RESOLVED 2026-11-21 (session H): the invariant is now refined — it
   flags the trap only when the position would have been
   borrow-collateralised under the pre-cut borrowCFs (tBTC 0.80, WETH
   0.825), via the shared CometPreCutValuation helper. With the refined
   definition the NoGov pass IS structural (no cut can happen, so the
   pre-cut gate can never open) — verified on the exact seed that broke
   the old invariant. The lesson stands: a passing without-variant is
   only as strong as the invariant it checks.
4. **Port the same properties to Echidna** (same handler, `echidna_*`
   properties) when you want a second engine / a cross-check. Cheap once
   the Foundry handler exists.
5. **Port to Medusa** when you want parallelism or when Foundry stalls on a
   deep state space. Medusa reads the same `echidna_*` properties if you add
   `"echidna_"` to `propertyTesting.testPrefixes` in `medusa.json`.
6. **Halmos last, and only for stateless math.** See §6 for what works and
   what doesn't.

## 3. Foundry invariant harness template

```toml
# foundry.toml (essentials)
[profile.default]
src = 'src'
out = 'out'
test = 'test'
evm_version = "cancun"      # match the target repo
solc_version = "0.8.15"     # match the target repo
optimizer = true
optimizer_runs = 1
via_ir = true               # only if the target repo needs it (Comet does)
ast = true                  # REQUIRED for Halmos (forge 1.9.0 defaults ast=false;
                            # without it Halmos skips every contract: KeyError 'ast')
# If the target repo lives outside this project, use a RELATIVE remap plus
# allow_paths — an absolute remap works but is not portable, and a relative
# remap alone is rejected ("File outside of allowed directories"):
#   remappings = ["@target/=../../../path/to/target/contracts/"]
#   allow_paths = ["../../../path/to/target/contracts"]

[invariant]
fail_on_revert = false      # handler try/catches expected reverts itself
runs = 500
depth = 20

[fuzz]
runs = 10000
```

```solidity
// Handler pattern (see test/CometInvariant.t.sol for the full example)
contract Handler is Test {
    // --- state: target contract, actors, ghost flags, call counters ---
    // --- actions: one external fn per transition; bound() inputs,
    //     pre-check balances, try/catch legitimate reverts ---
    // --- governance/privileged actions: model them EXPLICITLY, e.g. as a
    //     proxy implementation upgrade, not as a direct storage write.
    //     If the real path is an upgrade, the harness must upgrade too —
    //     otherwise you are testing a state the protocol cannot reach. ---
}

// Two test contracts, same handler, gov on/off (the A/B experiment):
contract TargetInvariantGovTest is Base { function setUp() public { _setUp(true); } }
contract TargetInvariantNoGovTest is Base { function setUp() public { _setUp(false); } }
```

Run:

```bash
forge test --match-contract TargetInvariantNoGovTest -vv   # expect all PASS
forge test --match-contract TargetInvariantGovTest -vv     # expect the target property to FAIL
```

Reading the output: a break prints `[Sequence] (original: N, shrunk: M)` —
the shrunk sequence is the minimal reproduction; read it first, then the
call table (which actions ran how often — an action at 0 calls was never
reached). `fail_on_revert = false` + handler `try/catch` keeps revert noise
out of the result; a 0-revert run with good call distribution is healthy.

**Cost notes (Compound run):** `forge build` with `via_ir` takes ~2 min
every clean build (incremental is fast). The invariant runs themselves are
~6–7s for 500 runs × depth 20 (10,000 calls). `bound()` on narrow ranges is
fine for Foundry; `vm.assume` on narrow ranges is NOT (see §6).

## 4. Encoding a FREI-PI invariant as a fuzz property

| FREI-PI style | Fuzz encoding |
|---|---|
| "X must always equal Y" (totals, balances) | Property reads both sides on-chain and compares (`assertEq` / `return a == b`). |
| "X must never happen" (trap, absorb on healthy) | Property loops over the actor set and asserts the negation; use a ghost flag when the event is only visible inside a call (set the flag in the handler, read it in the property). |
| "Only Y may do X" (access control) | Call the restricted function from a non-authorized actor inside an action; assert it reverts (or set a ghost flag if it succeeds). |
| "Rate / curve shape" (monotone, supply ≤ borrow) | Pure-function property over a symbolic or fuzzed input — this is Halmos territory, but a Foundry fuzz test over the same function is a good smoke check. |
| "No state reachable where …" (governance/config) | The property is only meaningful if the handler can perform the config change — model it (upgrade, setter, timelock) or the property is vacuous. |

What fuzzing CANNOT encode: anything not in the property list. The fuzzer
found exactly the invariants we wrote and nothing else — all 32 other
Compound candidates from manual review were invisible to it. Write the
property from the invariant, not from the code you already read.

## 5. Echidna / Medusa config templates

Echidna (`echidna.yaml`):

```yaml
testMode: property
testLimit: 50000
seqLen: 30
shrinkLimit: 5000
```

```bash
export PATH="$HOME/workspace/tools/foundry:$HOME/workspace/tools/echidna:$HOME/.svm/0.8.15:$PATH"
# NOTE the FILE path, not "." — see the crytic-compile note below.
echidna test/CometEchidna.sol --contract CometEchidna --config echidna.yaml
```

Medusa (`medusa.json` — generate the skeleton with `medusa init`, then set):

```json
{
  "fuzzing": {
    "workers": 2,
    "testLimit": 50000,
    "callSequenceLength": 30,
    "targetContracts": ["CometEchidna"],
    "testing": {
      "propertyTesting": {
        "enabled": true,
        "testPrefixes": ["property_", "echidna_"]
      }
    },
    "chainConfig": { "cheatCodes": { "cheatCodesEnabled": true } }
  },
  "compilation": { "platform": "crytic-compile",
    "platformConfig": { "target": ".", "solcVersion": "0.8.15" } },
  "slither": { "useSlither": false }
}
```

```bash
export PATH="$HOME/workspace/tools/foundry:$HOME/workspace/tools/medusa:$HOME/.svm/0.8.15:$PATH"
medusa fuzz --config medusa.json
```

Notes:
- Both tools compile the project themselves (crytic-compile). `solc` must be
  on PATH; `forge` must be on PATH (crytic-compile reads `foundry.toml`).
- **Point both tools at the harness FILE, not the project directory.**
  crytic-compile runs `forge build --skip ./test/**` when given a directory,
  so a harness in `test/` is never compiled: Echidna fails with "contract
  not found" and Medusa fails with "no tests were found to fuzz". Use
  `echidna test/CometEchidna.sol …` and `"target": "test/CometEchidna.sol"`
  in `medusa.json`. (Diagnosed 2026-11-20 via `crytic-compile` directly:
  directory mode exported exactly 1 contract; file mode exports all.)
  Alternative fix, verified by the 2026-11-20 validation session in a
  `/tmp` copy: pass `--foundry-compile-all` to crytic-compile — Echidna
  `--crytic-args "--foundry-compile-all"`, Medusa
  `compilation.platformConfig.args: ["--foundry-compile-all"]`. Either fix
  works; the file target is what this harness uses.
- Echidna supports hevm cheat codes including `vm.prank` and `vm.warp`, so
  a Foundry handler ports almost verbatim. (Source: secure-contracts.com
  Echidna cheat-code docs.)
- Medusa's default property prefix is `property_` (the skill's `crytic_*`
  is outdated for 1.5.1) — add `"echidna_"` to `testPrefixes` to reuse an
  Echidna property suite.
- Medusa runs Slither by default (`useSlither: true`) — turn it off unless
  Slither is installed, or the run fails before fuzzing starts.
- `workers: 2` on this box (1.5 shared CPUs); the template default of 10
  will thrash.
- Guard any admin-only function the fuzzer can call directly (e.g. a proxy
  `requestUpgrade`): the handler-guard (`require(msg.sender == handler)`)
  makes fuzzed direct calls revert harmlessly instead of bricking the target
  with a random implementation address.

## 6. Halmos — what works, what doesn't, and why

Halmos proves a property over ALL inputs in the assumed range (bounded
symbolic execution). It is the only tool here that gives a proof rather than
samples. It is also the pickiest.

### Setup gotchas (all hit in the Compound run)

1. **`ast = true` in foundry.toml.** Forge 1.9.0 defaults `ast=false`;
   without it Halmos skips every contract (`KeyError: 'ast'`) and silently
   runs stale artifacts. After adding it, `forge clean && forge build`.
2. **No nested CREATE.** Halmos 0.3.3 cannot execute a contract creation
   that happens inside another contract's constructor (factory pattern).
   Symptom: `setUp() failed: Unsupported cheat code: deployCode(string,bytes)`.
   Bisected: flat `new` deployments pass; a factory `createAssetList` call
   from the test passes; the same creation inside a constructor fails.
   Consequence: you CANNOT deploy the real Comet under Halmos (its
   constructor creates its AssetList via a factory). Workarounds that work:
   - Test the REAL internal pure functions via a harness that inherits the
     parent contract with no constructor (`CometMathHarness is CometCore` —
     exposes the real `presentValue*` / `principalValue*` functions).
   - Test a VERBATIM COPY of the small functions you need (rate curves),
     and validate the copy against the real contract with a forge
     differential fuzz test (10k samples, exact equality). The differential
     test is what ties the proof back to the real code — without it the copy
     proves nothing about the target.
3. **SetUp must be Halmos-safe.** A test contract whose `setUp` deploys the
   full target fails before any test runs. Keep Halmos test contracts'
   `setUp` to the minimal harness only; put differential tests in a separate
   (forge-only) contract.
4. **Halmos rebuilds everything, every run, unless you warm its cache.**
   Halmos runs `forge build --ast --extra-output storageLayout metadata`
   before solving; those flags change the output selection, so forge treats
   all artifacts as stale and recompiles the whole project (via_ir: ~35 min
   under contention, ~13 min idle) on EVERY halmos invocation. Plain
   `forge build` is 1.7s because its cache matches the DEFAULT selection —
   the two selections do not coexist. Fix: warm the build once with
   halmos's exact flags (`forge build --ast --extra-output storageLayout
   metadata`), then run ALL Halmos attempts back-to-back; run plain
   `forge test` LAST, because it invalidates the Halmos cache. (Found
   2026-11-21 session F; the baseline re-proved in 7.3s right after the
   warm build, "No files changed, compilation skipped".)
5. **yices is unusable in this sandbox.** `--solver yices-2.6.5` fails on
   every run with `ERROR solver_output.error='executor has been shutdown'
   (returncode=-1)` — there is no yices binary under `~/.halmos/solvers/`
   and halmos cannot download one here. z3 is the only working solver.
   Do not spend time on yices until the binary can be installed.

### Input shaping: bound() vs assume()

- `bound()` is fine for Foundry but EXPENSIVE for Halmos: it compiles to
  256-bit `bvurem`/`bvudiv` with giant constants, which explodes path counts
  and solver time. Prefer the narrowest input type that fits the domain
  (`uint64` for a utilisation in [0, 1e18], not `uint256`) — this alone took
  the supply≤borrow proof from solver-timeout to PASS in 1.7s.
- `bound()` with a SYMBOLIC lower bound (e.g. `bound(u2, u1, 1e18)`) is the
  worst case: 807 paths and a solver timeout. Use `bound()` for ranges and
  `vm.assume()` for ORDERINGS (`assume(u1 <= u2)`) — that cut the monotone
  test from 807 to 333 paths. (Forge still passes: the assume accepts ~50%.)
- `vm.assume()` on NARROW ranges fails under Foundry (`vm.assume rejected
  too many inputs`) — use `bound()` for ranges, `assume()` only for
  orderings/relations.

### Solver limits (observed, not theorised)

- **Nonlinear arithmetic.** Z3 (Halmos's default solver) struggles with
  division/multiplication over symbolic values. Division by a SYMBOLIC
  divisor hangs indefinitely (the fully-symbolic round-trip test ran >110
  min and had to be killed; the `timeout` wrapper did not stop it — an
  orphaned solver process held the pipe open, so always redirect Halmos
  output to a FILE, never a pipe, when using `timeout`).
- **Invalid counterexamples.** With nonlinear reasoning disabled (Halmos
  default), the solver can return "counterexamples" that violate your own
  input bounds — e.g. monotone "counterexamples" with utilisation ≈ 6e18
  when the test bounds it to ≤ 1e18. ALWAYS check a Halmos counterexample
  against the test's bounds before believing it; if it violates them it is
  the documented `counterexample-invalid` artifact, not a bug. (Halmos wiki:
  `warnings#counterexample-invalid`.) Confirmed again 2026-11-21: the
  pvMonotone-index tests returned i1=0 and i1=2^63/i2=2^49, all violating
  the [1e15, 1e18] bound — same artifact, not a bug.
- **Round-trips time out even with concrete divisors.** The supply/borrow
  round-trip properties (forward floor, reverse floor/ceil, error ≤ 1) time
  out at a 10s solver timeout and were still unresolved at 60s — two
  sequential divisions plus `safe104` checks are enough to stall Z3. Forge
  fuzzing (10k samples, passed) remains the evidence for those properties.
  Session F (2026-11-21) restructured all 4 unfinished properties into 10
  simpler tests (`CometHalmosSessionF.t.sol`: stepwise monotone, split
  principal/index monotone, single-index single-assertion round-trips) and
  ran them under z3 at 60s: **0/10 proved** — 8 TIMEOUT (even the
  1-assertion shapes stall: 7 paths, 60s, on a 154-bit mul/div with a
  concrete 1e15 divisor; the stepwise monotone times out on the
  kink-straddling case), 2 invalid-counterexample. The div chain itself
  is the bottleneck; no restructuring short of changing the arithmetic
  (e.g. proving over integers instead of bitvectors) is likely to help.
  Halmos tally stays 1/5 on the originals, 0/10 on restructured.
- **Solver timeouts are in MILLISECONDS.** `--solver-timeout-assertion
  10000` = 10 seconds. Passing `60` means 60ms and times out instantly.
- **Rule of thumb from this run:** Halmos proves 1-input properties over
  constant-divisor arithmetic fast (supply≤borrow: 31 paths, 1.7s). 2-input
  relational properties are borderline (monotone: inconclusive). Anything
  with a symbolic divisor or a round-trip through two divisions is
  currently out of reach — use forge fuzzing for those.

## 7. Results — Compound Comet run (2026-11-20)

Target: local cUSDCv3-like Comet (mock USDC/tBTC/WETH + price feeds, 3
implementations: pre-cut borrowCF 0.80, cut borrowCF 0, wind-down fix).
5 properties: CAND-11 no-trapped-accounts, INV-01 principal totals, INV-08
collateral totals, INV-19 absorb-only-liquidatable, INV-26 supply caps.
Plus 5 Halmos symbolic tests (INV-02 rounding, INV-10/11 rate curves).

### Foundry invariant tests — the headline result

| Variant | Result | Runtime | Notes |
|---|---|---|---|
| NoGov (no governance action) | all 5 PASS on the 2026-11-20 seeds | 7.1s (500 runs, 10,000 calls, 0 reverts) | See correction below — the trap IS reachable without gov |
| Gov (governance actions on) | CAND-11 FAILS, other 4 PASS | 6.1s (500 runs, 10,000 calls, 0 reverts) | Shrunk counterexample: `borrow, borrow, governCutBorrowCF` (3 calls) |

**Correction 2026-11-21 (session F): the NoGov "all pass" was seed-luck.**
A later run (fuzz seed `0x6989…`, `CometInvariantExt.t.sol`, 8 invariants)
broke CAND-11 in NoGov with a 4-call sequence containing NO governance
call: `borrow, borrow, borrow, moveTbtcPrice` (−7%). The mechanism is the
by-design grace band: liquidateCF > borrowCF (tBTC 0.85 > 0.80, WETH 0.88 >
0.825), so collateral in [borrow/0.85, borrow/0.80) is uncollateralised but
not liquidatable even with no cut — the handler's `govEnabled` gate was
verified (governance calls in NoGov are no-ops). The CAND-11 invariant as
encoded is therefore TOO STRONG: it flags the design band. The real
CAND-11 finding is only the cut case (borrowCF=0 widens the band to cover
ALL positions, including healthy 25%-LTV ones). Follow-up: refine the
invariant to flag the trap only when the position would have been
borrow-collateralised under the pre-cut borrowCF 0.80.

**Extension invariants (session F, `CometInvariantExt.t.sol`):** 3 new
FREI-PI invariants, all PASS in both variants (500 runs, 10k calls each):
INV-11-SYS (live supply rate ≤ borrow rate at current utilisation — the
Halmos-proved property, echoed on the live system), INV-SOLVENCY-P
(totalBorrowBase ≤ totalSupplyBase, principal solvency), INV-LIQ-DEBT
(liquidatable ⇒ borrowBalanceOf > 0). The other 5 originals pass in both
variants except CAND-11 as above.

**Refinement (session H, 2026-11-21) — the correction above is now closed.**
CAND-11 is refined to flag the trap only when the position would have
been borrow-collateralised under the PRE-CUT borrowCFs (tBTC 0.80, WETH
0.825). Implementation: shared `CometPreCutValuation` library
(`test/CometInvariant.t.sol`) replicating Comet's own valuation
(balance x price / scale, weighted by factor; borrow side =
borrowBalanceOf x base price / base scale) with the pre-cut factor
substituted; used by the Foundry invariant and by the Echidna predicate
`echidna_no_trapped_accounts` (updated, NOT re-run this session — next
Echidna run should falsify ONLY via the cut).
Verification (log `fuzz-harnesses/compound-comet/cand11-refined-runs.log`):
unit controls 2/2 (`test/CometCand11Refined.t.sol` — grace-band-only
position passes, cut trap fails); default seed 0x4685ba5f…: NoGov 5/5
PASS, ExtNoGov 8/8 PASS, Gov breaks ONLY CAND-11 (3-call
borrow, borrow, governCutBorrowCF), ExtGov breaks ONLY CAND-11 (same);
breaking seed 0x6989… (the seed that falsified the OLD invariant in
NoGov): NoGov 5/5 PASS, ExtNoGov 8/8 PASS (500 runs, 10,000 calls
each). With the refined definition the NoGov pass is structural, not
seed-luck: without a cut, live borrowCF == pre-cut borrowCF, so the
pre-cut gate can never open. The CUT finding itself is unchanged.

The fuzzer re-discovered CAND-11 from the pre-cut state in ~6 seconds. The
other 4 invariants hold even in the trapped state — the trap corrupts no
accounting, it is a pure config-state inconsistency (which is also why
manual review was needed to judge severity).

### Echidna 2.4.0 — same finding, second engine

| Property | Result |
|---|---|
| `echidna_no_trapped_accounts` | **FAILED (falsified)** ~3s into fuzzing |
| `echidna_collateral_totals`, `echidna_principal_totals`, `echidna_supply_cap`, `echidna_absorb_only_liquidatable` | passing |

Run: seed 3554821161515615624, 50,040 calls (full 50k test limit), corpus 36,
22,732 unique instructions, 9 codehashes. Wall 529s — of which compile
190s (crytic-compile + `via_ir`) and Slither 26s; the falsification itself
took ~3s. Echidna's counterexample was NOT well shrunk (21 calls, including
no-op direct `requestUpgrade` calls that revert on the handler guard).
Setup friction: needs `crytic-compile` on PATH (`pip install
crytic-compile` 0.4.2 — official Crytic package) and the harness FILE as
target (see §5).

### Medusa 1.5.1 — same finding, best shrink

| Property | Result |
|---|---|
| `echidna_no_trapped_accounts` | **FAILED** |
| other 4 properties | passing (27 tests passed total, 1 failed — the 27 includes per-function assertion tests) |

Run: 2 workers, found + shrunk in ~6s of fuzzing (1,181 calls; 24 → 17 →
**3 calls**: `borrow, borrow, governCutBorrowCF` — identical minimal shape
to Foundry's). Campaign stopped early (`stopOnFailedTest: true`). Wall 226s
(mostly the ~190s compile). Medusa's shrinker beat Echidna's here.
Setup friction: first run failed with "no tests were found to fuzz" —
crytic-compile skips `test/` for directory targets (see §5); pointing
`medusa.json` at `test/CometEchidna.sol` fixed it. Medusa's default
property prefix is `property_` (the skill's `crytic_*` is outdated for
1.5.1) — add `"echidna_"` to `testPrefixes` to reuse an Echidna suite.
Slither is on by default — set `useSlither: false` unless it is installed.

### Halmos 0.3.3 — 1 proof, 1 inconclusive, 3 out of reach

| Test | Result | Notes |
|---|---|---|
| `test_halmos_supplyRateLteBorrowRate` (INV-11) | **PASS — proved** | 31 paths, 1.67s. Supply rate ≤ borrow rate for ALL utilisations in [0, 1e18]. The one real symbolic proof of the run. |
| `test_halmos_rateMonotone` (INV-10) | FAIL — **invalid counterexamples** | "Counterexamples" have utilisation ≈ 6e18, violating the test's own ≤ 1e18 bound → solver artifact (`counterexample-invalid`), not a bug. Inconclusive. Forge fuzzing (10k samples) passes. |
| `test_halmos_supplyRoundTrip`, `test_halmos_borrowRoundTrip` (INV-02) | **TIMEOUT** | Even with concrete indices and a 60s solver timeout (182s, 39 paths). Two sequential divisions + `safe104` stall Z3. |
| `test_halmos_pvMonotone` | **HANG** (killed at 150s) | Symbolic × symbolic multiplication (`p * idx`) — nonlinear, never settles. |

All 5 Halmos-style tests + the differential test pass under forge fuzzing
(10k samples each). The differential test is load-bearing: it proves the
rate copy Halmos reasoned about is exactly the real Comet's rates.

Setup friction (Halmos): `ast = true` required in `foundry.toml` (forge
1.9.0 defaults it off); no nested CREATE in `setUp` (deploy the real
target is impossible — use a `CometCore` harness for real internal
functions + a differentially-validated verbatim copy for the rest);
`bound()` with a symbolic lower bound explodes paths (807 → 333 after
switching orderings to `assume()`); solver timeouts are in milliseconds;
redirect Halmos output to a FILE when using `timeout` (an orphaned solver
process can hold a pipe open and hang the shell past the timeout).

### What each tool missed that manual review found

Everything except CAND-11. The hunt's other 40 candidates (and the 32
candidates from the other hunts) were never encoded as properties, so no
tool could have found them. The tools also cannot judge severity,
exploitability, or triage's "intended config" response — the fuzzer says
"the invariant broke", the human decides what that is worth. Conversely,
manual review never proved the accounting identities hold over 10,000
random sequences — the fuzzers did that in seconds.

## 8. When fuzzing beats manual review vs when it doesn't

**Fuzzing wins:**
- Invariants you already suspect but haven't proven ("is this accounting
  identity REALLY always true?") — the fuzzer checks 10,000 sequences in
  seconds.
- Stateful reachability ("can the system get into state X at all?") — the
  shrunk counterexample IS the reproduction.
- Regression: re-run the harness after every target change; a newly broken
  property is a newly introduced bug.
- Cross-checking a manual finding: if the fuzzer re-discovers it from the
  pre-bug state, the finding's mechanism is robust, not a one-off.

**Manual review wins:**
- Anything you didn't think to write as a property (32 of 41 Compound
  candidates were invisible to the fuzzer).
- Governance/config bugs: the fuzzer only finds them if the handler models
  the governance action — and deciding WHICH governance actions to model is
  itself manual review (we modelled the cut because the hunt had already
  found it; a from-scratch fuzzer would not have thought to cut borrowCF).
- Severity / exploitability / economic reasoning: the fuzzer says "the
  invariant broke", never "this is worth $X" or "triage will call this
  intended config".
- Anything needing mainnet state the harness doesn't replicate (oracle
  behaviour, real token quirks, cross-protocol interactions).

## 9. Checklist for the next hunt

- [ ] FREI-PI invariants written (INV-01…), each with the exact check.
- [ ] Foundry handler built from the template (§3); 3–5 invariants encoded.
- [ ] A/B variant: the privileged/governance action modelled AND a
      no-governance control run.
- [ ] `forge test` both variants; record runs/depth/runtime/call table.
- [ ] If time permits: Echidna port (same handler, `echidna_*`), Medusa run.
- [ ] Halmos ONLY for stateless math pieces; concrete divisors; 1-input
      properties first; check every counterexample against the bounds.
- [ ] Record in the hunt notes: what each tool caught, what it missed that
      manual review found, runtime, false positives, setup friction.
- [ ] Never let a passing fuzz run downgrade a manual candidate, and never
      let a failing fuzz run substitute for a PoC — the fuzzer's
      counterexample is a lead, the fork PoC is the evidence.
