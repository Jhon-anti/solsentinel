#!/usr/bin/env node
'use strict';

const path = require('path');
const {
  SolSentinelAgent,
  DEFAULT_REPORT_PATH,
  DEFAULT_STATE_PATH
} = require('../src/agent');
const { startStdioServer } = require('../src/atlassianMcpBridge');

function parseArgs(argv) {
  const flags = {
    simulate: false,
    devnetProbe: false,
    status: false,
    exportReport: false,
    mcpStdio: false,
    json: false,
    help: false,
    network: 'devnet',
    out: DEFAULT_REPORT_PATH,
    state: DEFAULT_STATE_PATH
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--simulate') flags.simulate = true;
    else if (arg === '--devnet-probe') flags.devnetProbe = true;
    else if (arg === '--status') flags.status = true;
    else if (arg === '--export-report') flags.exportReport = true;
    else if (arg === '--mcp' || arg === '--mcp-stdio') flags.mcpStdio = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--help' || arg === '-h') flags.help = true;
    else if (arg === '--network' && argv[i + 1]) {
      flags.network = argv[++i];
    } else if (arg === '--out' && argv[i + 1]) {
      flags.out = path.resolve(argv[++i]);
    } else if (arg === '--state' && argv[i + 1]) {
      flags.state = path.resolve(argv[++i]);
    }
  }

  return flags;
}

function printHelp() {
  process.stdout.write(`SolSentinel v1.0.0 — Autonomous Solana Capital Agent & Atlassian MCP Bridge

Usage:
  solsentinel [options]

Options:
  --simulate        Run 8-scenario Steve Capital / OOBE Protocol risk & rebalance simulation
  --devnet-probe    Probe live Solana Devnet JSON-RPC health, version, slot, blockhash & Memo tx
  --status          Display Ed25519 agent identity, policy limits, Arena XP, and audit integrity
  --export-report   Generate accessible WCAG 2.2 AA HTML report (default: reports/arena-report.html)
  --mcp-stdio       Launch Atlassian Codegeist 2026 JSON-RPC 2.0 MCP server on stdio
  --network <net>   Solana network: devnet (default), mainnet-beta, or testnet
  --out <path>      Custom output path for HTML Arena report
  --state <path>    Custom path for persisted telemetry state JSON
  --json            Print structured JSON output
  -h, --help        Show this help message
`);
}

async function main() {
  const flags = parseArgs(process.argv.slice(2));

  if (flags.help) {
    printHelp();
    return;
  }

  if (flags.mcpStdio) {
    startStdioServer();
    return;
  }

  if (!flags.simulate && !flags.devnetProbe && !flags.status && !flags.exportReport) {
    flags.status = true;
  }

  const agent = new SolSentinelAgent({
    network: flags.network,
    statePath: flags.state
  });

  agent.loadState(flags.state);

  const output = {};

  if (flags.simulate) {
    output.simulation = await agent.runSimulation();
    if (!flags.json) {
      const s = output.simulation;
      process.stdout.write(
        `\n[SolSentinel Simulation] Scenarios matched: ${s.scenariosMatched}/${s.scenariosRun} | ` +
        `Arena XP: ${s.status.telemetry.arenaXp} XP | ` +
        `Breaker: ${s.status.telemetry.circuitBreakerTripped ? 'TRIPPED' : 'ARMED'} | ` +
        `Audit Chain: ${s.status.auditVerification.valid ? 'VERIFIED' : 'INVALID'}\n`
      );
      for (const sc of s.outcomes) {
        const tag = sc.assertionMatched ? 'PASS' : 'FAIL';
        const codes = sc.violationCodes.length ? ` (${sc.violationCodes.join(', ')})` : '';
        process.stdout.write(`  - [${tag}] ${sc.id}: ${sc.verdict}${codes} [+${sc.xpAwarded} XP]\n`);
      }
    }
  }

  if (flags.devnetProbe) {
    output.devnetProbe = await agent.runDevnetProbe();
    if (!flags.json) {
      const p = output.devnetProbe;
      process.stdout.write(
        `\n[SolSentinel ${p.network} Probe] Reachable: ${p.reachable} | Health: ${p.health?.health} | ` +
        `Core: ${p.version?.version?.['solana-core'] || 'n/a'} | Slot: ${p.slot?.slot ?? 'n/a'} | ` +
        `Balance: ${p.balance?.sol ?? 'n/a'} SOL | Quote Source: ${p.quoteProbe?.source}\n`
      );
    }
  }

  if (flags.status) {
    output.status = agent.getStatus();
    if (!flags.json) {
      const st = output.status;
      process.stdout.write(
        `\n[SolSentinel Status] Pubkey: ${st.agentPublicKey}\n` +
        `  Mandate: ${st.mandateId} | Network: ${st.network}\n` +
        `  Treasury NAV: $${st.telemetry.treasuryNavUsd.toFixed(2)} | Daily Drawdown: ${st.telemetry.dailyDrawdownPct.toFixed(2)}%\n` +
        `  Arena XP: ${st.telemetry.arenaXp} XP | Volume: $${st.telemetry.totalApprovedVolumeUsd.toFixed(2)}\n` +
        `  Circuit Breaker: ${st.telemetry.circuitBreakerTripped ? 'TRIPPED' : 'ARMED'}\n` +
        `  Signed Audit Log: ${st.auditVerification.verifiedEntries}/${st.auditVerification.totalEntries} verified (${st.auditVerification.valid})\n`
      );
    }
  }

  if (flags.exportReport) {
    output.report = agent.exportArenaReport(flags.out);
    if (!flags.json) {
      process.stdout.write(`\n[SolSentinel Report] Exported accessible Arena report -> ${output.report.outputPath} (${output.report.bytes} bytes)\n`);
    }
  }

  if (flags.json) {
    process.stdout.write(`${JSON.stringify(output, null, 2)}\n`);
  }
}

main().catch((err) => {
  process.stderr.write(`[SolSentinel Error] ${err && err.stack ? err.stack : err}\n`);
  process.exit(1);
});
