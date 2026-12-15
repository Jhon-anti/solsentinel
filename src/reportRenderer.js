'use strict';

/**
 * Strict HTML character escaping to eliminate XSS across all dynamic telemetry fields.
 *
 * @param {*} value
 * @returns {string}
 */
function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForHtmlScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026');
}

function formatUsd(value) {
  const num = Number(value || 0);
  const sign = num < 0 ? '-' : '';
  return `${sign}$${Math.abs(num).toFixed(2)}`;
}

/**
 * Render a self-contained, offline-capable, WCAG 2.2 AA accessible HTML Arena Telemetry Report.
 * Uses strictly Vanilla CSS (zero TailwindCSS, zero external scripts/fonts).
 *
 * @param {{
 *   status: object,
 *   auditLog: Array,
 *   simulationSummary?: object|null,
 *   devnetProbe?: object|null,
 *   jupiterQuotes?: Array,
 *   generatedAt?: string
 * }} reportData
 * @returns {string}
 */
function renderArenaReportHtml(reportData) {
  const status = reportData.status || {};
  const policy = status.policy || {};
  const telemetry = status.telemetry || {};
  const auditVerification = status.auditVerification || {};
  const auditLog = Array.isArray(reportData.auditLog) ? reportData.auditLog : [];
  const devnetProbe = reportData.devnetProbe || null;
  const jupiterQuotes = Array.isArray(reportData.jupiterQuotes) ? reportData.jupiterQuotes : [];
  const generatedAt = reportData.generatedAt || new Date().toISOString();

  const breakerState = telemetry.circuitBreakerTripped ? 'TRIPPED' : 'ARMED';
  const breakerTone = telemetry.circuitBreakerTripped ? 'badge-danger' : 'badge-ok';
  const auditTone = auditVerification.valid ? 'badge-ok' : 'badge-danger';
  const auditLabel = auditVerification.valid
    ? `VERIFIED (${auditVerification.verifiedEntries}/${auditVerification.totalEntries} Ed25519 Signed)`
    : `INTEGRITY FAILURE (${auditVerification.reason || 'unknown'})`;

  const allowedMintSymbols = Array.isArray(policy.allowedMintSymbols)
    ? policy.allowedMintSymbols
    : (Array.isArray(policy.allowedMints) ? policy.allowedMints : []);

  const rowsHtml = auditLog.map((entry, idx) => {
    const p = entry.payload || {};
    const eventType = p.eventType || 'POLICY_EVALUATION';
    const isBreaker = eventType === 'CIRCUIT_BREAKER_TRIPPED' || eventType === 'CIRCUIT_BREAKER_RESET';
    const verdict = isBreaker ? eventType : (p.verdict || 'UNKNOWN');
    const verdictClass = verdict === 'APPROVED'
      ? 'badge-ok'
      : (verdict === 'CIRCUIT_BREAKER_RESET' ? 'badge-warn' : 'badge-danger');
    const filterBucket = verdict === 'APPROVED'
      ? 'approved'
      : (isBreaker ? 'breaker' : 'rejected');

    const reasonsText = Array.isArray(p.violations) && p.violations.length > 0
      ? p.violations.map((v) => `${v.code}: ${v.message}`).join(' | ')
      : (p.reason || p.note || 'All OOBE / Steve Capital policy invariants satisfied');

    const detailId = `proof-row-${idx + 1}`;
    const searchBlob = [
      p.proposalId || '',
      p.action || eventType,
      p.protocol || '',
      p.pair || '',
      verdict,
      reasonsText
    ].join(' ').toLowerCase();

    return `
      <tr class="audit-row" data-bucket="${escapeHtml(filterBucket)}" data-search="${escapeHtml(searchBlob)}">
        <td><span class="mono">#${escapeHtml(entry.seq)}</span></td>
        <td>
          <div class="cell-primary">${escapeHtml(p.proposalId || eventType)}</div>
          <div class="cell-secondary mono">${escapeHtml(p.timestampIso || '')}</div>
        </td>
        <td>
          <div class="cell-primary">${escapeHtml(p.action || eventType)}</div>
          <div class="cell-secondary">${escapeHtml(p.protocol ? `${p.protocol} · ${p.pair || ''}` : 'System Guardrail')}</div>
        </td>
        <td>
          <div class="cell-primary mono">${p.amountUsd !== undefined ? escapeHtml(formatUsd(p.amountUsd)) : 'N/A'}</div>
          <div class="cell-secondary">${p.allocationPct !== undefined ? `${escapeHtml(Number(p.allocationPct).toFixed(2))}% NAV · ${escapeHtml(p.slippageBps ?? 0)} bps` : 'Breaker state transition'}</div>
        </td>
        <td>
          <span class="badge ${verdictClass}">${escapeHtml(verdict)}</span>
          <div class="cell-secondary">${p.xpAwarded ? `+${escapeHtml(p.xpAwarded)} XP` : '0 XP'}</div>
        </td>
        <td>
          <div class="reason-text">${escapeHtml(reasonsText)}</div>
          <div class="proof-toggle-wrap">
            <button
              type="button"
              class="btn-secondary proof-toggle"
              aria-expanded="false"
              aria-controls="${escapeHtml(detailId)}"
              data-target="${escapeHtml(detailId)}">
              Inspect Ed25519 Proof
            </button>
          </div>
          <div id="${escapeHtml(detailId)}" class="proof-panel" hidden>
            <dl class="proof-dl">
              <dt>Entry SHA-256</dt>
              <dd class="mono">${escapeHtml(entry.entryHash)}</dd>
              <dt>Previous Hash</dt>
              <dd class="mono">${escapeHtml(entry.prevHash)}</dd>
              <dt>Agent Signer</dt>
              <dd class="mono">${escapeHtml(entry.signer)}</dd>
              <dt>Ed25519 Signature (Base58)</dt>
              <dd class="mono">${escapeHtml(entry.signature)}</dd>
            </dl>
          </div>
        </td>
      </tr>`;
  }).join('\n');

  const quotesHtml = jupiterQuotes.length > 0
    ? jupiterQuotes.map((q) => `
        <tr>
          <td class="cell-primary">${escapeHtml(q.inputSymbol)} &rarr; ${escapeHtml(q.outputSymbol)}</td>
          <td class="mono">${escapeHtml(q.inAmount)} &rarr; ${escapeHtml(q.outAmount)}</td>
          <td class="mono">${escapeHtml(formatUsd(q.notionalUsd))}</td>
          <td class="mono">${escapeHtml(q.priceImpactPct)}% / ${escapeHtml(q.slippageBps)} bps</td>
          <td><span class="badge ${q.source === 'jupiter-live' ? 'badge-ok' : 'badge-neutral'}">${escapeHtml(q.source)}</span></td>
        </tr>`).join('\n')
    : `<tr><td colspan="5">No Jupiter swap quotes recorded in this session.</td></tr>`;

  const devnetStatusBadge = devnetProbe
    ? (devnetProbe.reachable ? '<span class="badge badge-ok">ONLINE</span>' : '<span class="badge badge-warn">OFFLINE / RATE-LIMITED</span>')
    : '<span class="badge badge-neutral">NOT PROBED</span>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SolSentinel Arena Telemetry &amp; Risk Audit Report</title>
  <meta name="description" content="Autonomous Solana Capital Agent Risk Policy Telemetry, Arena XP Tracker, and Ed25519 Signed Audit Ledger for OOBE Protocol / Steve Capital and Atlassian Codegeist 2026.">
  <style>
    :root {
      --bg-page: #f4f6f8;
      --bg-surface: #ffffff;
      --bg-subtle: #f8fafc;
      --ink-primary: #0f172a;
      --ink-secondary: #334155;
      --ink-muted: #475569;
      --border-hairline: #cbd5e1;
      --border-strong: #94a3b8;
      --accent: #0b4f8a;
      --accent-hover: #083d6b;
      --accent-ink: #ffffff;
      --ok-bg: #d1fae5;
      --ok-ink: #065f46;
      --danger-bg: #fee2e2;
      --danger-ink: #991b1b;
      --warn-bg: #fef3c7;
      --warn-ink: #78350f;
      --neutral-bg: #e2e8f0;
      --neutral-ink: #1e293b;
      --shadow-card: 0 1px 3px rgba(15, 23, 42, 0.08), 0 1px 2px rgba(15, 23, 42, 0.04);
      --radius-md: 10px;
      --radius-sm: 6px;
      --font-sans: 'Inter', 'Segoe UI', system-ui, -apple-system, BlinkMacSystemFont, sans-serif;
      --font-mono: 'JetBrains Mono', 'SFMono-Regular', Consolas, ui-monospace, monospace;
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    html {
      scroll-behavior: smooth;
    }

    @media (prefers-reduced-motion: reduce) {
      html {
        scroll-behavior: auto;
      }
      *, *::before, *::after {
        transition: none !important;
        animation: none !important;
      }
    }

    body {
      margin: 0;
      background-color: var(--bg-page);
      color: var(--ink-primary);
      font-family: var(--font-sans);
      font-size: 1rem;
      line-height: 1.55;
    }

    .skip-link {
      position: absolute;
      left: 1rem;
      top: -120px;
      z-index: 1000;
      display: inline-flex;
      align-items: center;
      min-height: 44px;
      min-width: 44px;
      padding: 0.65rem 1rem;
      background: var(--accent);
      color: var(--accent-ink);
      font-weight: 600;
      text-decoration: none;
      border-radius: var(--radius-sm);
    }

    .skip-link:focus {
      top: 1rem;
    }

    :focus-visible {
      outline: 3px solid var(--accent);
      outline-offset: 2px;
    }

    .container {
      width: min(1200px, calc(100% - 2rem));
      margin-inline: auto;
    }

    .site-header {
      background-color: var(--bg-surface);
      border-bottom: 1px solid var(--border-hairline);
      padding: 1.5rem 0 1.25rem;
    }

    .header-top {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 1rem;
    }

    .brand-kicker {
      margin: 0 0 0.25rem;
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--accent);
      letter-spacing: 0.03em;
      text-transform: uppercase;
    }

    h1 {
      margin: 0;
      font-size: clamp(1.5rem, 2.5vw, 2.125rem);
      line-height: 1.2;
      letter-spacing: -0.02em;
      color: var(--ink-primary);
    }

    .header-subtitle {
      margin: 0.5rem 0 0;
      color: var(--ink-secondary);
      max-width: 68ch;
    }

    .header-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      align-items: center;
    }

    .section-nav {
      margin-top: 1.25rem;
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      border-top: 1px solid var(--border-hairline);
      padding-top: 1rem;
    }

    .nav-link {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 44px;
      min-width: 44px;
      padding: 0.5rem 1rem;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-hairline);
      background-color: var(--bg-subtle);
      color: var(--ink-primary);
      font-weight: 600;
      font-size: 0.9375rem;
      text-decoration: none;
      transition: background-color 140ms ease, border-color 140ms ease;
    }

    .nav-link:hover {
      background-color: #e2e8f0;
      border-color: var(--border-strong);
    }

    main {
      padding: 1.75rem 0 3rem;
    }

    .section-block {
      margin-bottom: 2rem;
    }

    h2 {
      margin: 0 0 1rem;
      font-size: 1.375rem;
      line-height: 1.25;
      letter-spacing: -0.015em;
      color: var(--ink-primary);
    }

    h3 {
      margin: 0 0 0.75rem;
      font-size: 1.0625rem;
      color: var(--ink-primary);
    }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 1rem;
    }

    .card {
      background-color: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      padding: 1.25rem;
      box-shadow: var(--shadow-card);
    }

    .kpi-label {
      margin: 0;
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--ink-muted);
    }

    .kpi-value {
      margin: 0.35rem 0 0.25rem;
      font-size: 1.75rem;
      font-weight: 700;
      line-height: 1.15;
      color: var(--ink-primary);
      font-variant-numeric: tabular-nums;
    }

    .kpi-foot {
      margin: 0;
      font-size: 0.875rem;
      color: var(--ink-secondary);
    }

    .two-col {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 1rem;
    }

    .kv-list {
      margin: 0;
      display: grid;
      gap: 0.75rem;
    }

    .kv-item {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 1rem;
      padding-bottom: 0.5rem;
      border-bottom: 1px solid #e2e8f0;
    }

    .kv-item:last-child {
      border-bottom: none;
      padding-bottom: 0;
    }

    .kv-item dt {
      font-weight: 600;
      color: var(--ink-secondary);
      font-size: 0.9375rem;
    }

    .kv-item dd {
      margin: 0;
      color: var(--ink-primary);
      text-align: right;
      word-break: break-word;
    }

    .token-list {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
      list-style: none;
      padding: 0;
      margin: 0.75rem 0 0;
    }

    .token-chip {
      display: inline-flex;
      align-items: center;
      padding: 0.25rem 0.65rem;
      border-radius: 999px;
      border: 1px solid var(--border-hairline);
      background: var(--bg-subtle);
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--ink-primary);
    }

    .badge {
      display: inline-flex;
      align-items: center;
      padding: 0.25rem 0.6rem;
      border-radius: 999px;
      font-size: 0.8125rem;
      font-weight: 700;
      letter-spacing: 0.02em;
      line-height: 1.2;
    }

    .badge-ok {
      background-color: var(--ok-bg);
      color: var(--ok-ink);
    }

    .badge-danger {
      background-color: var(--danger-bg);
      color: var(--danger-ink);
    }

    .badge-warn {
      background-color: var(--warn-bg);
      color: var(--warn-ink);
    }

    .badge-neutral {
      background-color: var(--neutral-bg);
      color: var(--neutral-ink);
    }

    .mono {
      font-family: var(--font-mono);
      font-size: 0.875rem;
      word-break: break-all;
    }

    .toolbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      gap: 1rem;
      margin-bottom: 1rem;
    }

    .filter-group {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem;
    }

    .btn-filter,
    .btn-secondary,
    .btn-primary {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 44px;
      min-width: 44px;
      padding: 0.5rem 1rem;
      border-radius: var(--radius-sm);
      font-family: inherit;
      font-size: 0.9375rem;
      font-weight: 600;
      cursor: pointer;
      transition: background-color 140ms ease, border-color 140ms ease;
    }

    .btn-filter {
      background-color: var(--bg-surface);
      color: var(--ink-primary);
      border: 1px solid var(--border-strong);
    }

    .btn-filter[aria-pressed="true"] {
      background-color: var(--accent);
      color: var(--accent-ink);
      border-color: var(--accent);
    }

    .btn-secondary {
      background-color: var(--bg-subtle);
      color: var(--ink-primary);
      border: 1px solid var(--border-strong);
      font-size: 0.875rem;
    }

    .btn-secondary:hover {
      background-color: #e2e8f0;
    }

    .search-field {
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
      min-width: min(100%, 280px);
    }

    .search-field label {
      font-size: 0.875rem;
      font-weight: 600;
      color: var(--ink-secondary);
    }

    .search-field input {
      min-height: 44px;
      padding: 0.5rem 0.75rem;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background-color: var(--bg-surface);
      color: var(--ink-primary);
      font-family: inherit;
      font-size: 1rem;
    }

    .live-status {
      margin: 0 0 0.75rem;
      font-size: 0.9375rem;
      color: var(--ink-secondary);
      font-weight: 500;
    }

    .table-wrap {
      overflow-x: auto;
      background: var(--bg-surface);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-md);
      box-shadow: var(--shadow-card);
    }

    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
    }

    caption {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }

    th, td {
      padding: 0.875rem 1rem;
      border-bottom: 1px solid var(--border-hairline);
      vertical-align: top;
    }

    thead th {
      background-color: var(--bg-subtle);
      color: var(--ink-secondary);
      font-size: 0.875rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }

    tbody tr:last-child td {
      border-bottom: none;
    }

    .cell-primary {
      font-weight: 600;
      color: var(--ink-primary);
    }

    .cell-secondary {
      margin-top: 0.2rem;
      font-size: 0.875rem;
      color: var(--ink-muted);
    }

    .reason-text {
      color: var(--ink-primary);
      max-width: 48ch;
    }

    .proof-toggle-wrap {
      margin-top: 0.5rem;
    }

    .proof-panel {
      margin-top: 0.65rem;
      padding: 0.75rem;
      background-color: var(--bg-subtle);
      border: 1px solid var(--border-hairline);
      border-radius: var(--radius-sm);
    }

    .proof-dl {
      margin: 0;
      display: grid;
      gap: 0.35rem;
    }

    .proof-dl dt {
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
      color: var(--ink-muted);
    }

    .proof-dl dd {
      margin: 0 0 0.35rem;
    }

    .site-footer {
      border-top: 1px solid var(--border-hairline);
      background-color: var(--bg-surface);
      padding: 1.5rem 0;
      color: var(--ink-secondary);
      font-size: 0.9375rem;
    }

    .empty-state-row[hidden],
    .audit-row[hidden] {
      display: none;
    }

    @media (max-width: 720px) {
      th, td {
        padding: 0.75rem;
      }
      .kv-item {
        flex-direction: column;
        align-items: flex-start;
        gap: 0.25rem;
      }
      .kv-item dd {
        text-align: left;
      }
    }
  </style>
</head>
<body>
  <a href="#main-content" class="skip-link">Skip to main telemetry</a>

  <header class="site-header">
    <div class="container">
      <div class="header-top">
        <div>
          <p class="brand-kicker">OOBE Protocol / Steve Capital &bull; Atlassian Codegeist 2026 MCP Bridge</p>
          <h1>SolSentinel Arena Telemetry &amp; Risk Audit</h1>
          <p class="header-subtitle">
            Autonomous Solana capital guard enforcing deterministic allocation, slippage, mint whitelist, cooldown, and daily drawdown circuit-breaker invariants with Ed25519 signed audit logs.
          </p>
        </div>
        <div class="header-meta">
          <span class="badge ${breakerTone}">Circuit Breaker: ${escapeHtml(breakerState)}</span>
          <span class="badge ${auditTone}">${escapeHtml(auditLabel)}</span>
        </div>
      </div>

      <nav class="section-nav" aria-label="Telemetry sections">
        <a class="nav-link" href="#overview">KPI Overview</a>
        <a class="nav-link" href="#guardrails">Policy Guardrails</a>
        <a class="nav-link" href="#network-probe">Solana RPC &amp; Quotes</a>
        <a class="nav-link" href="#audit-ledger">Signed Audit Ledger</a>
      </nav>
    </div>
  </header>

  <main id="main-content" tabindex="-1" class="container">
    <section id="overview" class="section-block" aria-labelledby="heading-overview">
      <h2 id="heading-overview">Arena KPI Overview</h2>
      <div class="kpi-grid">
        <article class="card">
          <p class="kpi-label">Verified Arena XP</p>
          <p class="kpi-value">${escapeHtml(telemetry.arenaXp ?? 0)} XP</p>
          <p class="kpi-foot">Exec: ${escapeHtml(telemetry.xpBreakdown?.executionXp ?? 0)} &middot; Vol: ${escapeHtml(telemetry.xpBreakdown?.volumeXp ?? 0)} &middot; Partner: ${escapeHtml(telemetry.xpBreakdown?.partnerBonusXp ?? 0)} &middot; Defense: ${escapeHtml(telemetry.xpBreakdown?.guardrailDefenseXp ?? 0)}</p>
        </article>
        <article class="card">
          <p class="kpi-label">Treasury NAV &amp; Daily PnL</p>
          <p class="kpi-value">${escapeHtml(formatUsd(telemetry.treasuryNavUsd))}</p>
          <p class="kpi-foot">Daily PnL: ${escapeHtml(formatUsd(telemetry.dailyRealizedPnlUsd))} (${escapeHtml(Number(telemetry.dailyDrawdownPct ?? 0).toFixed(2))}% drawdown)</p>
        </article>
        <article class="card">
          <p class="kpi-label">Approved Capital Volume</p>
          <p class="kpi-value">${escapeHtml(formatUsd(telemetry.totalApprovedVolumeUsd))}</p>
          <p class="kpi-foot">${escapeHtml(telemetry.approvedCount ?? 0)} approved &middot; ${escapeHtml(telemetry.rejectedCount ?? 0)} blocked by guardrails</p>
        </article>
        <article class="card">
          <p class="kpi-label">Ed25519 Agent Identity</p>
          <p class="kpi-value" style="font-size: 1rem;">
            <span class="mono">${escapeHtml(status.agentPublicKey || 'Unassigned')}</span>
          </p>
          <p class="kpi-foot">Mandate: ${escapeHtml(policy.mandateId || 'default')} &middot; Report: ${escapeHtml(generatedAt)}</p>
        </article>
      </div>
    </section>

    <section id="guardrails" class="section-block" aria-labelledby="heading-guardrails">
      <h2 id="heading-guardrails">Steve Capital / OOBE Policy Guardrails</h2>
      <div class="two-col">
        <article class="card">
          <h3>Active Risk Thresholds</h3>
          <dl class="kv-list">
            <div class="kv-item">
              <dt>Max Trade Allocation</dt>
              <dd class="mono">${escapeHtml(policy.maxTradeAllocationPct)}% of NAV</dd>
            </div>
            <div class="kv-item">
              <dt>Daily Drawdown Circuit Breaker</dt>
              <dd class="mono">${escapeHtml(policy.dailyDrawdownCircuitBreakerPct)}% daily loss</dd>
            </div>
            <div class="kv-item">
              <dt>Max Slippage Tolerance</dt>
              <dd class="mono">${escapeHtml(policy.maxSlippageBps)} bps</dd>
            </div>
            <div class="kv-item">
              <dt>Execution Cooldown Window</dt>
              <dd class="mono">${escapeHtml(policy.cooldownSeconds)} seconds</dd>
            </div>
            <div class="kv-item">
              <dt>SOL Fee Reserve Floor</dt>
              <dd class="mono">${escapeHtml(policy.minSolGasReserve)} SOL</dd>
            </div>
          </dl>
        </article>

        <article class="card">
          <h3>Authorized Assets &amp; Execution Adapters</h3>
          <p class="cell-secondary">Strictly enforces Solana SPL mint pubkey whitelisting and approved DeFi protocol adapters.</p>
          <ul class="token-list" aria-label="Allowed SPL Mints">
            ${allowedMintSymbols.map((sym) => `<li class="token-chip">${escapeHtml(sym)}</li>`).join('')}
          </ul>
          <ul class="token-list" aria-label="Allowed Protocols">
            ${(policy.allowedProtocols || []).map((proto) => `<li class="token-chip">${escapeHtml(proto)}</li>`).join('')}
          </ul>
          ${telemetry.circuitBreakerReason ? `<p class="cell-secondary" style="margin-top:0.85rem;color:var(--danger-ink);font-weight:600;">Active Breaker Note: ${escapeHtml(telemetry.circuitBreakerReason)}</p>` : ''}
        </article>
      </div>
    </section>

    <section id="network-probe" class="section-block" aria-labelledby="heading-network">
      <h2 id="heading-network">Solana RPC Probe &amp; Jupiter Quote Routing</h2>
      <div class="two-col">
        <article class="card">
          <h3>Solana Devnet JSON-RPC Telemetry ${devnetStatusBadge}</h3>
          ${devnetProbe ? `
          <dl class="kv-list">
            <div class="kv-item">
              <dt>Network &amp; Endpoint</dt>
              <dd class="mono">${escapeHtml(devnetProbe.network)} (${escapeHtml(devnetProbe.endpoint)})</dd>
            </div>
            <div class="kv-item">
              <dt>Validator Health / Core</dt>
              <dd class="mono">${escapeHtml(devnetProbe.health?.health || 'unknown')} &middot; solana-core ${escapeHtml(devnetProbe.version?.version?.['solana-core'] || 'n/a')}</dd>
            </div>
            <div class="kv-item">
              <dt>Observed Slot &amp; Balance</dt>
              <dd class="mono">slot ${escapeHtml(devnetProbe.slot?.slot ?? 'n/a')} &middot; ${escapeHtml(devnetProbe.balance?.sol ?? 0)} SOL</dd>
            </div>
            <div class="kv-item">
              <dt>Memo Tx Simulation</dt>
              <dd class="mono">${devnetProbe.simulation?.simulated ? `Simulated (${devnetProbe.simulation.err ? JSON.stringify(devnetProbe.simulation.err) : 'OK'}, ${devnetProbe.simulation.unitsConsumed ?? 0} CU)` : escapeHtml(devnetProbe.simulation?.error || 'Skipped')}</dd>
            </div>
          </dl>` : `<p class="cell-secondary">Run <code>node bin/solsentinel.js --devnet-probe --export-report</code> to attach live Solana Devnet telemetry.</p>`}
        </article>

        <article class="card">
          <h3>Jupiter Swap Quote Log</h3>
          <div class="table-wrap" style="box-shadow:none;">
            <table>
              <caption>Jupiter route quotes captured during autonomous evaluation</caption>
              <thead>
                <tr>
                  <th scope="col">Pair</th>
                  <th scope="col">Base Units</th>
                  <th scope="col">USD</th>
                  <th scope="col">Impact / Slip</th>
                  <th scope="col">Source</th>
                </tr>
              </thead>
              <tbody>
                ${quotesHtml}
              </tbody>
            </table>
          </div>
        </article>
      </div>
    </section>

    <section id="audit-ledger" class="section-block" aria-labelledby="heading-ledger">
      <h2 id="heading-ledger">Ed25519 Signed Hash-Chained Audit Ledger</h2>

      <div class="toolbar">
        <div class="filter-group" role="group" aria-label="Filter audit entries by verdict">
          <button type="button" class="btn-filter" data-filter="all" aria-pressed="true">All (${escapeHtml(auditLog.length)})</button>
          <button type="button" class="btn-filter" data-filter="approved" aria-pressed="false">Approved</button>
          <button type="button" class="btn-filter" data-filter="rejected" aria-pressed="false">Rejected</button>
          <button type="button" class="btn-filter" data-filter="breaker" aria-pressed="false">Breaker Events</button>
        </div>

        <div class="search-field">
          <label for="audit-search-input">Search ledger (ID, protocol, mint, error code)</label>
          <input id="audit-search-input" type="search" placeholder="e.g. ERR_EXCESSIVE_SLIPPAGE or kamino">
        </div>
      </div>

      <p id="ledger-live-status" class="live-status" role="status" aria-live="polite">
        Showing ${escapeHtml(auditLog.length)} of ${escapeHtml(auditLog.length)} signed audit entries.
      </p>

      <div class="table-wrap">
        <table>
          <caption>Signed policy evaluation and circuit-breaker audit entries</caption>
          <thead>
            <tr>
              <th scope="col">Seq</th>
              <th scope="col">Proposal / Time</th>
              <th scope="col">Action &amp; Route</th>
              <th scope="col">Size &amp; Slippage</th>
              <th scope="col">Verdict &amp; XP</th>
              <th scope="col">Guardrail Evidence &amp; Proof</th>
            </tr>
          </thead>
          <tbody id="audit-tbody">
            ${rowsHtml}
            <tr id="empty-filter-row" class="empty-state-row" hidden>
              <td colspan="6">No audit entries match your current filter and search criteria.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="container">
      <p style="margin:0;">
        <strong>SolSentinel v1.0.0</strong> &mdash; Pure Node.js Ed25519 Capital Risk Agent &amp; Atlassian Rovo MCP Bridge. Generated ${escapeHtml(generatedAt)}.
      </p>
    </div>
  </footer>

  <script id="solsentinel-telemetry-json" type="application/json">${safeJsonForHtmlScript({
    agentPublicKey: status.agentPublicKey || null,
    auditVerification,
    totalEntries: auditLog.length
  })}</script>

  <script>
    (function () {
      'use strict';

      var filterButtons = Array.prototype.slice.call(document.querySelectorAll('.btn-filter'));
      var searchInput = document.getElementById('audit-search-input');
      var rows = Array.prototype.slice.call(document.querySelectorAll('.audit-row'));
      var emptyRow = document.getElementById('empty-filter-row');
      var liveStatus = document.getElementById('ledger-live-status');
      var activeFilter = 'all';

      function applyFilters() {
        var query = searchInput ? searchInput.value.trim().toLowerCase() : '';
        var visibleCount = 0;

        rows.forEach(function (row) {
          var bucket = row.getAttribute('data-bucket') || '';
          var haystack = row.getAttribute('data-search') || '';
          var matchesFilter = activeFilter === 'all' || bucket === activeFilter;
          var matchesQuery = !query || haystack.indexOf(query) !== -1;
          var show = matchesFilter && matchesQuery;
          row.hidden = !show;
          if (show) visibleCount += 1;
        });

        if (emptyRow) {
          emptyRow.hidden = visibleCount > 0;
        }
        if (liveStatus) {
          liveStatus.textContent = 'Showing ' + visibleCount + ' of ' + rows.length + ' signed audit entries.';
        }
      }

      filterButtons.forEach(function (btn) {
        btn.addEventListener('click', function () {
          activeFilter = btn.getAttribute('data-filter') || 'all';
          filterButtons.forEach(function (other) {
            other.setAttribute('aria-pressed', other === btn ? 'true' : 'false');
          });
          applyFilters();
        });
      });

      if (searchInput) {
        searchInput.addEventListener('input', applyFilters);
      }

      document.addEventListener('click', function (event) {
        var toggle = event.target && event.target.closest ? event.target.closest('.proof-toggle') : null;
        if (!toggle) return;
        var targetId = toggle.getAttribute('data-target');
        var panel = targetId ? document.getElementById(targetId) : null;
        if (!panel) return;
        var nextExpanded = toggle.getAttribute('aria-expanded') !== 'true';
        toggle.setAttribute('aria-expanded', nextExpanded ? 'true' : 'false');
        toggle.textContent = nextExpanded ? 'Hide Ed25519 Proof' : 'Inspect Ed25519 Proof';
        panel.hidden = !nextExpanded;
      });
    })();
  </script>
</body>
</html>
`;
}

module.exports = {
  escapeHtml,
  renderArenaReportHtml
};
