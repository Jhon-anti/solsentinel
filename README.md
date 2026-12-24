# SolSentinel (`v1.0.0`)

Autonomous Solana Capital Risk Guard & Policy Agent built for the **OOBE Protocol / Steve Capital $500 USDC Bounty** and **Atlassian Codegeist 2026 (`rovo:mcp` / Atlassian MCP Track)**.

Zero external npm runtime dependencies and zero native C++ build steps — implemented in pure Node.js (`>=20.0.0`) using built-in `crypto` (Ed25519), `fetch`, and Vanilla HTML/CSS/JS.

---

## Architecture Overview

| Module | Responsibility |
|---|---|
| `src/wallet.js` | Pure Node `crypto` Ed25519 Solana keypair generator, Base58 codec (`toBase58`, `fromBase58`), Solana CLI `id.json` exporter, canonical payload serializer, and detached signature generator/verifier (`signPayload`, `verifyPayload`). |
| `src/rpc.js` | Real Solana JSON-RPC 2.0 client (`devnet`, `mainnet-beta`, `testnet`), strict SSRF URL guard (`validateRpcUrl`), signed legacy SPL Memo transaction builder (`buildMemoProbeTransactionBase64`), `simulateTransaction`, and Jupiter v1 quote fetcher with deterministic offline fallback. |
| `src/riskEngine.js` | OOBE / Steve Capital policy guard (`maxTradeAllocationPct`, `dailyDrawdownCircuitBreakerPct`, `maxSlippageBps`, `allowedMints`, `allowedProtocols`, `cooldownSeconds`), Arena XP tracker, and Ed25519-signed SHA-256 hash-chained audit ledger (`verifyAuditLog`). |
| `src/agent.js` | `SolSentinelAgent` orchestrating deterministic multi-scenario simulation (`runSimulation`), live Solana Devnet probe (`runDevnetProbe`), state persistence, and HTML telemetry export (`exportArenaReport`). |
| `src/reportRenderer.js` | Self-contained, offline-capable WCAG 2.2 AA Vanilla HTML/CSS/JS Arena Telemetry Report renderer (`reports/arena-report.html`) with strict HTML escaping, `>=44px` touch targets, `:focus-visible` outlines, single `<h1>`, and interactive proof inspection. |
| `src/atlassianMcpBridge.js` | Real stdio JSON-RPC 2.0 MCP server (`2025-06-18` / `2024-11-05`) exposing 5 Jira/Confluence/Ops Risk Audit & Solana Treasury Guard tools, 3 resources, and 2 Rovo prompts. |
| `forge/manifest.yml` & `forge/index.js` | Canonical Atlassian Forge manifest (`rovo:mcp`, `rovo:agent`, `jira:projectPage`, and 5 typed `action`s) and handler bridge for Codegeist 2026 deployment. |
| `bin/solsentinel.js` | CLI runner supporting `--simulate`, `--devnet-probe`, `--status`, `--export-report`, `--mcp-stdio`, and `--json`. |

---

## Quick Start

```bash
cd /home/antigravity/alt_execution/mode4_solana_oobe

# 1. Run full test suite (Ed25519, RiskEngine, SSRF, WCAG report, Devnet RPC, stdio MCP)
npm test

# 2. Probe live Solana Devnet JSON-RPC (getHealth, getVersion, getSlot, Memo simulation)
node bin/solsentinel.js --devnet-probe

# 3. Run 8-scenario Steve Capital simulation & generate accessible HTML Arena report
node bin/solsentinel.js --simulate --export-report

# 4. Inspect current agent status & Ed25519 audit verification
node bin/solsentinel.js --status

# 5. Start the Atlassian Codegeist 2026 stdio MCP server
node src/atlassianMcpBridge.js
```

---

## Enforced OOBE / Steve Capital Risk Guardrails

1. **Max Single-Trade Allocation (`maxTradeAllocationPct`: 15%)**: Rejects trades exceeding 15% of active Treasury NAV (`ERR_OVERSIZED_ALLOCATION`).
2. **Daily Drawdown Circuit Breaker (`dailyDrawdownCircuitBreakerPct`: 5%)**: Trips an immutable emergency freeze if cumulative daily realized drawdown reaches `>= 5%` (`ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER`).
3. **Max Slippage Tolerance (`maxSlippageBps`: 50 bps)**: Rejects swap quotes exceeding `0.50%` slippage (`ERR_EXCESSIVE_SLIPPAGE`).
4. **Verified SPL Mint Whitelist (`allowedMints`)**: Restricts execution strictly to verified liquid assets (`SOL`, `USDC`, `USDT`, `mSOL`, `JitoSOL`, `bSOL`) (`ERR_UNAUTHORIZED_MINT`).
5. **Execution Cooldown (`cooldownSeconds`: 30s)**: Prevents rapid runaway order loops (`ERR_COOLDOWN_ACTIVE`).
6. **Signed Hash-Chained Audit Ledger**: Every evaluation and breaker state transition is chained via SHA-256 (`prevHash` -> `entryHash`) and signed with the agent's Ed25519 keypair.

---

## Atlassian Codegeist 2026 MCP Tools (`src/atlassianMcpBridge.js`)

| MCP Tool Name | Forge Action Verb | Purpose |
|---|---|---|
| `audit_solana_treasury_policy` | `GET` | Evaluates a Solana capital action against OOBE guardrails and maps violations to Jira Ops severity (`P0_CRITICAL`, `P1_HIGH`, `NONE`). |
| `verify_treasury_signature_and_audit_log` | `GET` | Verifies Ed25519 Base58 detached signatures and SHA-256 audit log chain integrity. |
| `create_jira_treasury_risk_ticket` | `POST` | Generates a ready-to-dispatch Jira Cloud / JSM Incident payload in Atlassian Document Format (ADF) with Teamwork Graph links. |
| `generate_confluence_ops_audit_brief` | `POST` | Produces a Confluence Treasury Risk Audit & Sign-Off Brief in both Markdown and Atlassian Document Format (ADF). |
| `probe_solana_network_guard` | `GET` | Probes Solana RPC health, core version, slot, and balance to compute a release gate (`SHIP_CONFIDENTLY` / `HOLD_TREASURY_OPS`). |

---

## Security & Accessibility Engineering

- **Strict SSRF Protection**: `validateRpcUrl` enforces `https://` and blocks loopback, RFC1918 private subnets, link-local / cloud metadata (`169.254.169.254`), embedded credentials, and internal hostnames. Redirects are disabled (`redirect: 'error'`).
- **Keypair Isolation**: Agent secret key material (`data/agent-keypair.json`) is stored with `0600` permissions, excluded via `.gitignore`, and never written to `reports/`.
- **WCAG 2.2 AA Telemetry Report**: `reports/arena-report.html` uses strictly Vanilla CSS (no TailwindCSS), `>=4.5:1` contrast, `>=44px` interactive targets, crisp `:focus-visible` outlines, single `<h1>`, semantic landmarks, explicit `<label>` controls, and strict `escapeHtml()` escaping.

---

## Competition Submission Playbooks

- Superteam Earn OOBE Protocol ($500 USDC, deadline `2026-12-24`): [`SUPERTEAM_OOBE_SUBMISSION.md`](SUPERTEAM_OOBE_SUBMISSION.md)
- Atlassian Codegeist 2026 MCP Track ($120,000 / `6 x $1,500`, deadline `2026-12-22`): [`CODEGEIST_2026_MCP_SUBMISSION.md`](CODEGEIST_2026_MCP_SUBMISSION.md)

---

## Commercial Suite & Architecture Review (BEP-20 USDT)

- **Enterprise Full-Stack Bundle (`200 USDT` BEP-20)**: MCPShield Team (10 seats) + A11yForge Agency (10 seats) + SIATGuard Estudio + Priority 1-Site Audit & Async Review.
  - **Instant Web3 Checkout (BNB Smart Chain / BEP-20, 0% checkout fee)**: [Pay 200 USDT on-chain](https://jhon-anti.github.io/pay/?sku=full-bundle-200&amount=200)
  - **Verified BSC Wallet (`BEP20` only)**: `0x61515a25cbb855ff66851c8699fdcaf3b5d5fc5b` (official BSC USDT contract `0x55d398326f99059fF775485246999027B3197955`, 18 decimals).
  - **Contact**: [silvajhonpro1997@gmail.com](mailto:silvajhonpro1997@gmail.com) · [`x402` v2 Manifest](https://jhon-anti.github.io/.well-known/x402.json)
