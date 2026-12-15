# Superteam Earn Submission Playbook — OOBE Protocol / Steve Capital ($500 USDC)

- **Bounty Listing:** Build an Autonomous Capital Agent on Solana & Compete for $500 in Rewards
- **Verified URL:** https://earn.superteam.fun/listing/build-an-autonomous-capital-agent-on-solana-and-compete-for-dollar500-in-rewards
- **Sponsor / Platform:** OOBE Protocol — Steve Capital (https://steve.oobeprotocol.ai/)
- **Prize Pool:** **$500 USDC** across 8 payout slots (`1st: $125`, `2nd: $75`, `3rd: $50`, `4th: $60`, `5th: $40`, `6th: $25`, `7th: $75`, `8th: $50`)
- **Hard Deadline:** **`2026-12-24T22:59:59.000Z`** (December 24, 2026)
- **Bolivia Eligibility & Payout Rail:** **100% Eligible.** Pays direct **USDC on Solana** (sub-cent gas) -> **Binance P2P Bolivia** (`11.88 BOB/USDT`, `0%` P2P fee, `~0.42%` spread) or **Takenos** (`0%` incoming crypto -> `0%` QR Simple BOB) or **Meru**.

---

## Step 1: Verify Your Local SolSentinel Build & Export Arena Telemetry

Run the test suite, live Devnet probe, and HTML Arena Telemetry export before deploying onchain:

```bash
cd /home/antigravity/alt_execution/mode4_solana_oobe
npm test
node bin/solsentinel.js --devnet-probe
node bin/solsentinel.js --simulate --export-report
node bin/solsentinel.js --status
```

Check your generated agent Ed25519 public key (printed by `--status`) and open `reports/arena-report.html` in a browser to capture screenshots or a short 90-second screen recording of the signed guardrail ledger (`1,010 XP`, `8/8` scenarios verified, `9/9` Ed25519 audit entries).

---

## Step 2: Deploy & Fund Your Solana Agent Wallet

1. **Create or Import Wallet:**
   - Either connect Phantom / Solflare / Backpack directly on **https://steve.oobeprotocol.ai/** to deploy your Steve Capital agent, **or** inspect your generated local keypair array in `data/agent-keypair.json` (standard 64-byte Solana CLI format; keep secret key strictly private and never commit `data/`).
2. **Fund the Agent Wallet:**
   - **Minimum Devnet / Initial Gas Test:** Fund at least **`0.05 SOL`** to cover transaction fees and ATA creation rent (`~0.002039 SOL` per SPL token account).
   - **IMPORTANT Mainnet Qualification Rule (Steve Capital Listing):** Per the official Superteam listing rules, to qualify for verified Steve Arena XP and rewards on mainnet, fund your deployed Steve Capital agent wallet with **at least 20 USDC or equivalent value in SOL** (e.g., `20 USDC + 0.05 SOL` for gas, or `~0.20–0.25 SOL` total depending on live SOL price).

---

## Step 3: Configure Steve Capital Permissions & Execute Real Onchain Actions

Inside **https://steve.oobeprotocol.ai/**, configure your agent's permissions and execution mandates to mirror **SolSentinel's** deterministic guardrails:

- **Max Single-Trade Allocation:** `15%` of Treasury NAV
- **Daily Drawdown Circuit Breaker:** `5%` cumulative daily loss auto-freeze
- **Max Slippage Tolerance:** `50 bps` (`0.50%`)
- **Asset Whitelist:** `SOL`, `USDC`, `USDT`, `mSOL`, `JitoSOL`, `bSOL`
- **Trade Cooldown:** `30 seconds`

Execute at least 2–3 real onchain actions via Steve Capital / OOBE SAP MCP to build verified **Arena XP**:
1. **Spot Swap (Jupiter / Orca):** Swap e.g. `5 USDC -> SOL` or `0.04 SOL -> USDC` within `<= 50 bps` slippage.
2. **Yield / Liquid Staking (Kamino / Meteora):** Deposit into a Kamino USDC vault or swap into `mSOL` / `JitoSOL`.
3. **Optional Side-Track Bonus (MultiHopper):** Route one transfer/swap via MultiHopper if enabled in your Steve Capital agent workspace.

Copy the confirmed transaction hash(es) from Phantom / Steve Capital and verify them on Solscan:
- `https://solscan.io/tx/<PASTE_MAINNET_TX_SIGNATURE_HERE>`
- `https://solscan.io/account/<PASTE_AGENT_WALLET_ADDRESS_HERE>`

---

## Step 4: Publish Required Verification Post on X (Twitter)

The OOBE Protocol listing requires a public social post tagging **`@OOBEonSol`** and **`@SteveCapitalOS`**. Copy, customize your wallet/Solscan links, and post:

```text
Just deployed SolSentinel v1.0.0 — an autonomous Solana capital risk agent powered by @OOBEonSol & @SteveCapitalOS!

Enforcing deterministic guardrails onchain:
- <=15% max trade allocation
- <=50 bps slippage cap
- Verified SPL mint whitelist + 30s cooldown
- 5% daily drawdown auto circuit-breaker + Ed25519 signed audit logs

Agent Wallet: <YOUR_AGENT_WALLET_ADDRESS>
Live Solscan Proof: https://solscan.io/tx/<YOUR_TX_SIGNATURE>

#Solana #OOBEProtocol #SteveCapital #AIAgents
```

---

## Step 5: Copy-Paste Superteam Earn Submission Package

Go to **https://earn.superteam.fun/listing/build-an-autonomous-capital-agent-on-solana-and-compete-for-dollar500-in-rewards**, click **Submit Now**, and paste the fields below (replacing `<...>` placeholders):

### Submission Title
```text
SolSentinel v1.0.0 — Autonomous Solana Capital Risk Guard & Signed Audit Agent for Steve Capital (OOBE Protocol)
```

### Submission Description / Proof of Work
```markdown
## Overview
**SolSentinel (`v1.0.0`)** is a zero-dependency Node.js autonomous capital risk guard and execution agent engineered for **Steve Capital** and **OOBE Protocol** (`https://steve.oobeprotocol.ai/`).

Every capital strategy proposal is validated against non-negotiable programmatic guardrails before execution, logged into a SHA-256 hash-chained audit ledger signed with an Ed25519 Solana keypair, and exported to a self-contained WCAG 2.2 AA Arena Telemetry Report (`reports/arena-report.html`).

## Implemented Risk Guardrails & OOBE Mandate Controls
1. **Single-Trade Allocation Ceiling (`maxTradeAllocationPct: 15%`)**: Blocks oversized capital deployments (`ERR_OVERSIZED_ALLOCATION`).
2. **Daily Drawdown Circuit Breaker (`dailyDrawdownCircuitBreakerPct: 5%`)**: Automatically freezes autonomous trading if daily realized drawdown reaches >= 5% (`ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER`).
3. **Slippage Bounding (`maxSlippageBps: 50 bps`)**: Rejects thin-liquidity / MEV-exposed Jupiter quotes above 0.50% slippage (`ERR_EXCESSIVE_SLIPPAGE`).
4. **Verified SPL Mint Whitelist (`allowedMints`)**: Restricts swaps and yield deposits strictly to verified liquid assets (`SOL`, `USDC`, `USDT`, `mSOL`, `JitoSOL`, `bSOL`) (`ERR_UNAUTHORIZED_MINT`).
5. **Execution Cooldown (`cooldownSeconds: 30s`)**: Prevents rapid runaway loops (`ERR_COOLDOWN_ACTIVE`).
6. **Ed25519 Hash-Chained Audit Trail & Arena XP Tracker**: Signs every approval, rejection, and circuit-breaker event (`9/9` entries cryptographically verified in simulation).

## Verification Evidence
- **Steve Capital Agent Wallet Address:** `<PASTE_YOUR_AGENT_SOLANA_ADDRESS>`
- **Mainnet Solscan Transaction Link:** `https://solscan.io/tx/<PASTE_YOUR_TX_SIGNATURE>`
- **X Verification Post (tagging @OOBEonSol & @SteveCapitalOS):** `<PASTE_YOUR_X_POST_URL>`
- **Public GitHub Repository:** `https://github.com/Jhon-anti/solsentinel`
- **Live Telemetry Demo (WCAG 2.2 AA):** `https://jhon-anti.github.io/solsentinel/`
- **Demo Video / Telemetry Screenshot:** `<PASTE_VIDEO_OR_SCREENSHOT_LINK>`

## Reproducible Local Verification (`npm test`)
- `9/9` automated unit & integration tests passing (Ed25519 keygen/Base58/sign/verify, RiskEngine approvals/rejections/circuit-breaker, strict SSRF protection, live Solana Devnet JSON-RPC `getHealth`/`getVersion`/Memo simulation, WCAG 2.2 AA HTML telemetry report, and Atlassian MCP JSON-RPC bridge).
- Deterministic simulation telemetry: `8/8` scenarios matched, `1,010 Arena XP` simulated across Jupiter, Kamino, and MultiHopper corridors.
```

### Payout Wallet Field
- Enter your **self-custody Solana wallet address** (Phantom / Solflare / Backpack) — verify you control the seed phrase!
- Once USDC arrives on Solana, liquidate cleanly in Bolivia via **Binance P2P BOB/USDT** (`11.88 BOB/USDT`) or **Takenos** (`0%` incoming crypto -> `0%` QR Simple BOB).
