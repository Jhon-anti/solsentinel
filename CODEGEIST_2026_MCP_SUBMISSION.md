# Codegeist 2026 Submission Playbook — Atlassian MCP Track (`rovo:mcp` + `rovo:agent`)

- **Hackathon:** Codegeist 2026: Build with context. Ship with confidence.
- **Verified URL:** https://codegeist2026.devpost.com/
- **Total Prize Pool:** **$120,000 USD**
  - Target Track: **Best App with Atlassian MCP (`6 x $1,500 USD`)**
  - Compatible Tracks: **Apps for Software Teams**, **Best Rovo Agents (`6 x $1,500 USD`)**
- **Hard Deadline:** **`2026-12-22`** (December 22, 2026)
- **Bolivia Eligibility & Payout Rail:** **Verified Eligible** (`/rules` excludes Brazil, Quebec, Russia, Belarus, Crimea, Cuba, Iran, North Korea, Syria, Sudan, Myanmar — Bolivia IS eligible). Receive Devpost USD cash via **Payoneer -> Airtm (`$1+` min)** or **Takenos US ACH (`0%` incoming)** -> **QR Simple BOB / Binance P2P (`11.88 BOB/USDT`)**. Do NOT select Wise or PayPal in Bolivia.

---

## Step 1: Verify the Local MCP Server & Forge Manifest

Test both the stdio JSON-RPC 2.0 MCP bridge (`src/atlassianMcpBridge.js`) and the Atlassian Forge manifest (`forge/manifest.yml`):

```bash
cd /home/antigravity/alt_execution/mode4_solana_oobe

# 1. Run full automated suite (verifies in-process & real stdio pipe MCP JSON-RPC 2.0)
npm test

# 2. Generate fresh accessible telemetry report (used as Forge Custom UI resource)
node bin/solsentinel.js --simulate --export-report

# 3. Smoke-test stdio MCP initialize + tools/list directly
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n' | node src/atlassianMcpBridge.js
```

---

## Step 2: Live Atlassian Forge Cloud Deployment (`development` & `production` v2.0.0)

**Already Deployed & Installed on Atlassian Forge Cloud:**
- **Forge App ID:** `ari:cloud:ecosystem::app/695b8c6a-9878-4ce8-9044-a044483c7627`
- **Developer Space:** `SolSentinel` (`1200992c-be4e-47c3-82d1-734b7e899fb0`)
- **Environments Deployed (`@forge/cli 16.1.0`, `nodejs22.x`):** `development` & `production` (Version `2.0.0`)
- **Live Atlassian Cloud Demo Site (Active until `2027-03-16`):** https://one-atlas-pspy.atlassian.net
  - **Jira (`production` v2, Up-to-date):** Installation ID `e730624e-e95c-448e-961c-70eaa7f010bc`
  - **Confluence (`production` v2, Up-to-date):** Installation ID `51eb9803-03f3-45b3-9b10-382942a260ae`
- **Developer Console:** https://developer.atlassian.com/console/myapps/695b8c6a-9878-4ce8-9044-a044483c7627/overview
- **Installations Monitor:** https://developer.atlassian.com/console/myapps/695b8c6a-9878-4ce8-9044-a044483c7627/monitoring/installations
- **Judge Sharing / Distribution Link:** https://developer.atlassian.com/console/myapps/695b8c6a-9878-4ce8-9044-a044483c7627/manage/distribution

To re-bundle, lint, deploy, or upgrade onto a Jira / Confluence Cloud site from `mode4_solana_oobe/`:

```bash
npm run build:forge
./scripts/deploy-forge.sh --env=production --site=one-atlas-pspy.atlassian.net
# Or on your Forge demo site:
./scripts/deploy-forge.sh --env=production --demo-site
```

> **Note on Bundling:** `npm run build:forge` (`scripts/bundle-forge.js`) bundles `src/*.js`, `forge/src/index.js`, and `forge/static/*.html` so `forge lint` and `forge deploy` package cleanly standalone from `forge/`.
> **Live Links:** Repo: `https://github.com/Jhon-anti/solsentinel` | Live Telemetry Demo: `https://jhon-anti.github.io/solsentinel/` | Atlassian Cloud Site: `https://one-atlas-pspy.atlassian.net`

---

## Step 3: Record a 2-Minute Demo Video (Required by Devpost)

Record a crisp 1080p screen capture (OBS / Loom / YouTube unlisted) covering:
1. **0:00–0:25:** Show `forge/manifest.yml` (`rovo:mcp`, `rovo:agent`, `jira:projectPage`, 5 typed `action`s) and run `npm test` showing `9/9` passing including live Solana Devnet JSON-RPC and stdio MCP pipes.
2. **0:25–0:55:** Run `node bin/solsentinel.js --simulate --export-report` and open `reports/arena-report.html` — show keyboard navigation, filter buttons (`Approved` / `Rejected` / `Breaker Events`), and click **Inspect Ed25519 Proof** to display SHA-256 hash chaining + Base58 Ed25519 signature.
3. **0:55–1:35:** Demonstrate an MCP client (or terminal JSON-RPC pipe) calling `audit_solana_treasury_policy`, `create_jira_treasury_risk_ticket` (ADF incident payload), `generate_confluence_ops_audit_brief` (Confluence ADF sign-off brief), and `probe_solana_network_guard` (`SHIP_CONFIDENTLY`).
4. **1:35–2:00:** Wrap up with how engineering & Web3 treasury ops teams use Atlassian Rovo + MCP to prevent unverified or high-slippage autonomous transactions before signing.

---

## Step 4: Copy-Paste Devpost Submission Package (https://codegeist2026.devpost.com/)

### Project Name
```text
SolSentinel — Atlassian Rovo MCP & Solana Treasury Guard
```

### Tagline (max ~60-100 chars)
```text
Atlassian Rovo MCP bridge enforcing deterministic Solana treasury risk gates, Jira risk tickets & Confluence ADF audit briefs.
```

### Tracks / Categories to Select
- **Primary Bonus Track:** **Best App with Atlassian MCP** (`6 x $1,500`)
- **Main Track:** **Apps for Software Teams**
- **Secondary Bonus Track (if allowed):** **Best Rovo Agents** (`6 x $1,500`)

### What it does
```markdown
**SolSentinel** connects autonomous onchain treasury & DeFi workflows directly to **Atlassian Rovo (`rovo:agent` + `rovo:mcp`)**, **Jira Ops**, and **Confluence**.

Instead of letting AI agents execute opaque capital movements without engineering oversight, SolSentinel exposes 5 deterministic **Model Context Protocol (MCP)** tools and **Atlassian Forge** actions:

1. **`audit_solana_treasury_policy` (`GET`)**: Evaluates proposed Solana swaps or yield allocations against deterministic policy invariants (`<=15%` max allocation per trade, `<=50 bps` max slippage, verified SPL mint whitelist, `30s` cooldown, and `>=5%` daily drawdown circuit breaker) and maps breaches to Jira Ops severity (`P0_CRITICAL`, `P1_HIGH`, `NONE`).
2. **`verify_treasury_signature_and_audit_log` (`GET`)**: Cryptographically verifies Ed25519 Solana Base58 detached signatures and SHA-256 hash-chained audit logs using pure Node.js `crypto`.
3. **`create_jira_treasury_risk_ticket` (`CREATE`)**: Generates a Jira Cloud / JSM Incident payload formatted in valid **Atlassian Document Format (ADF)** with Teamwork Graph Confluence runbook links whenever a guardrail or circuit breaker trips.
4. **`generate_confluence_ops_audit_brief` (`CREATE`)**: Synthesizes current treasury NAV, Arena XP telemetry, and active policy limits into a Confluence Ops Audit Sign-Off Brief in both Markdown and **ADF**.
5. **`probe_solana_network_guard` (`GET`)**: Probes live Solana JSON-RPC (`getHealth`, `getVersion`, `getSlot`, wallet balance) to emit a deterministic release gate verdict (`SHIP_CONFIDENTLY` vs `HOLD_TREASURY_OPS`).
```

### How we built it
```markdown
- **Zero-Dependency Node.js 22 Architecture**: Pure Node `crypto` Ed25519 keypair & Base58 codec (`src/wallet.js`), native `fetch` Solana JSON-RPC client with strict SSRF defenses (`src/rpc.js`), deterministic OOBE / Steve Capital policy engine (`src/riskEngine.js`), and an offline-capable WCAG 2.2 AA Vanilla HTML/CSS/JS Arena Telemetry console (`src/reportRenderer.js`).
- **Atlassian Forge + Spec-Compliant MCP Server**: `forge/manifest.yml` declares `rovo:mcp`, `rovo:agent`, `jira:projectPage`, and 5 typed `action`s wired to `forge/index.js` and `src/atlassianMcpBridge.js` (JSON-RPC 2.0 `2025-06-18` over stdio NDJSON and `Content-Length` framing).
```

### Challenges we ran into
```markdown
- Designing pure-Node Ed25519 SPKI/PKCS8 DER <-> Solana 64-byte `id.json` key encoding and Base58 leading-zero preservation without native C++ bindings.
- Ensuring zero XSS and strict SSRF isolation when inspecting untrusted SPL mint strings, custom RPC URLs, and Jupiter quote endpoints with deterministic offline fallback.
- Crafting a self-contained Forge Custom UI telemetry report scoring 100/100 on WCAG 2.2 AA (44px touch targets, >=4.5:1 contrast, `:focus-visible`, zero external assets).
```

### Accomplishments that we're proud of
```markdown
- 100% pure Node.js implementation with 9/9 automated unit, security, live Solana Devnet RPC, and real stdio MCP subprocess pipe tests passing out of the box.
- End-to-end cryptographic provenance: every risk decision is SHA-256 hash-chained, Ed25519 signed, verifiable via MCP tool `verify_treasury_signature_and_audit_log`, and exportable to Confluence ADF.
```

### What we learned
```markdown
Combining Atlassian's `rovo:mcp` Forge primitives with deterministic policy guardrails turns Rovo from a passive Q&A assistant into an auditable operational gatekeeper for high-stakes financial & release workflows.
```

### What's next for SolSentinel
```markdown
- Native Atlassian Teamwork Graph enrichment linking Jira release tickets directly to onchain Solana multisig / Squads proposals and Confluence post-incident reviews.
- Streaming Geyser/WebSocket anomaly alerts pushing real-time JSM incidents whenever treasury slippage spikes across Solana DEX liquidity pools.
```

### Built With (Devpost Tags)
```text
atlassian-forge, rovo, model-context-protocol, mcp, jira, confluence, nodejs, solana, ed25519, json-rpc
```

---

## Pre-Submit Checklist (Before Dec 22, 2026)

- [x] Public GitHub repo pushed with clean commit history (`https://github.com/Jhon-anti/solsentinel`, `forge/manifest.yml`, `src/`, `bin/`, `tests/`, `reports/arena-report.html`).
- [x] **No secrets committed** (`data/agent-keypair.json`, `forge/src/`, and `forge/static/` are gitignored).
- [x] Deployed to Atlassian Forge Cloud (`ari:cloud:ecosystem::app/695b8c6a-9878-4ce8-9044-a044483c7627`, `development` & `production` v2.0.0) and installed on Jira + Confluence at `https://one-atlas-pspy.atlassian.net`.
- [ ] Optional for judges: enable Sharing / Installation Link in Developer Console (`https://developer.atlassian.com/console/myapps/695b8c6a-9878-4ce8-9044-a044483c7627/manage/distribution`).
- [ ] Upload `solsentinel_codegeist_oobe_demo_1080p.mp4` as unlisted YouTube / Loom 2-minute demo video and link it in Devpost.
- [ ] Confirm **Best App with Atlassian MCP** track is checked on https://codegeist2026.devpost.com/.
- [ ] Submit well ahead of the **2026-12-22** cutoff (UTC/EST check exact countdown timer on Devpost!).
