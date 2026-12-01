# Case Studies

Incident and protocol case studies, studied from primary sources (incident reports, vulnerable code, audit reports) and modelled in local labs. Each entry states honestly what the code gap was and what the live evidence did and did not prove. **These are study notes, not live findings.**

## Wormhole core bridge (~$326M, 2 Feb 2022)

- **Root cause:** `verify_signatures` read the transaction instruction list from a caller-supplied account without checking it was the Instructions sysvar. The attacker passed their own account with a fabricated Secp256k1 "verification" of 13 guardian signatures over a forged VAA body; `post_vaa` counted the 13/19 quorum and `complete_wrapped` minted 120,000 unbacked wETH.
- **Correction that matters:** there was no fake guardian set — the set was real. The forged artifact was the sysvar account.
- **Lab:** a Rust model (std-only, zero deps) — 10/10 tests pass. Vulnerable model mints exactly 120,000 (backed 0); fixed model rejects `InvalidSysvarAccount`; legit flow works on both. 5 negative controls (real sysvar without secp, non-guardian addresses, 12-entry quorum, stale set, tampered body — all rejected even on the vulnerable model).
- **Checklist item this added:** account-provenance / sysvar verification — verify an account is what it claims to be before trusting its contents.

## Synthetix V3 perps market (Immunefi ~$100k scope)

- **Verdict:** 0 confirmed, 2 leads, 16 INFOs (from a full read of ~5,700 lines across 58 files in `markets/perps-market/contracts/`).
- **LEAD-1:** settlement uses the Pyth benchmark price with no protocol-side sanity check (no min/max, no decimals check, no deviation vs on-chain price). The only bound is the trader's own `acceptablePrice`.
- **LEAD-2:** the liquidation window is computed from the order fee — a 0 fee makes the window 0 and `maxLiquidatableAmount` fail-open to full liquidation in a single call.
- **Lab:** 9/9 tests pass — benchmark 5% off inside 10% slippage settles in the vulnerable model (trader gains ~$440); 0 fee liquidates 100 ETH in one call in the vulnerable model vs 20 ETH per window in the fixed model.
- **Honest limit:** a mainnet fork PoC is still owed — LEAD-1 needs a genuinely wrong benchmark price, LEAD-2 needs the owner to set fee 0. The oracle-manager, spot-market, core, and rewards-distributor packages were only read at interface level.

## SparkLend (Aave fork)

- **Verdict:** 0 confirmed, 3 leads, 13 INFOs.
- **LEAD-1 (corrected by live evidence):** the AaveOracle has no staleness check, but the live WETH path fail-closes — after a 7-day warp the Chainlink ETH/USD feed is stale, yet `getAssetPrice(WETH)` reverts `CanNotPickMedianOfEmptyArray` and borrowing reverts too. The code gap is real; the live exposure is closed at the source layer by the 3-provider aggregator. Threshold: works (degraded) at 24h, reverts from ~30h.
- **LEAD-2 (confirmed live):** `getAssetPrice(WETH)` equals the aggregator answer exactly at the fork block — pure pass-through, no transformation, bounds, decimals, or deviation check.
- **LEAD-3:** DAI/USDC are priced by fixed $1.00 contracts (`latestAnswer() == 1e8`, no `latestRoundData`) — not Chainlink feeds. A DAI depeg would over-value DAI with no on-chain check. Note: DAI/USDC LTV is 0 on Spark, so the collateral leg could never run live.
- **Lab:** 19/19 fork tests pass (6 model + 6 fork + 7 threshold). Fork block 26484395.

## How to read these

- A **code gap** is not a finding until live evidence shows it is reachable and causes loss. LEAD-1 above is the example: real gap, live fail-closed.
- A **lead** is a hypothesis with a decisive test written down, not a report.
- **Measured impact** is the only severity input that matters. A mechanism with $0.00 measured loss is not a Low.
