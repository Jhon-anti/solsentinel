'use strict';

const fs = require('fs');
const path = require('path');
const {
  generateKeypair,
  keypairFromSecretKey
} = require('./wallet');
const {
  SolanaRpcClient,
  buildMemoProbeTransactionBase64
} = require('./rpc');
const {
  RiskEngine,
  VERIFIED_SOLANA_MINTS
} = require('./riskEngine');
const {
  escapeHtml,
  renderArenaReportHtml
} = require('./reportRenderer');

const DEFAULT_BASE_DIR = path.resolve(__dirname, '..');
const DEFAULT_KEYPAIR_PATH = path.join(DEFAULT_BASE_DIR, 'data', 'agent-keypair.json');
const DEFAULT_STATE_PATH = path.join(DEFAULT_BASE_DIR, 'reports', 'agent-state.json');
const DEFAULT_REPORT_PATH = path.join(DEFAULT_BASE_DIR, 'reports', 'arena-report.html');

function ensureParentDir(filePath) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
}

function loadOrCreateKeypair(keypairPath = DEFAULT_KEYPAIR_PATH, persist = true) {
  if (persist && fs.existsSync(keypairPath)) {
    const raw = JSON.parse(fs.readFileSync(keypairPath, 'utf8'));
    return keypairFromSecretKey(raw);
  }
  const kp = generateKeypair();
  if (persist) {
    ensureParentDir(keypairPath);
    fs.writeFileSync(keypairPath, JSON.stringify(kp.toSolanaCliArray()), { mode: 0o600 });
  }
  return kp;
}

class SolSentinelAgent {
  /**
   * @param {{
   *   network?: 'devnet'|'mainnet-beta'|'testnet',
   *   rpcEndpoint?: string,
   *   keypair?: ReturnType<typeof generateKeypair>,
   *   keypairPath?: string,
   *   statePath?: string,
   *   persist?: boolean,
   *   policy?: object,
   *   treasuryNavUsd?: number,
   *   allowLocalTestRpc?: boolean,
   *   fetchImpl?: Function
   * }} [options]
   */
  constructor(options = {}) {
    this.persist = options.persist !== false;
    this.keypairPath = options.keypairPath || DEFAULT_KEYPAIR_PATH;
    this.statePath = options.statePath || DEFAULT_STATE_PATH;

    this.keypair = options.keypair || loadOrCreateKeypair(this.keypairPath, this.persist);
    this.rpc = new SolanaRpcClient({
      network: options.network || 'devnet',
      endpoint: options.rpcEndpoint,
      allowLocalTestRpc: options.allowLocalTestRpc,
      fetchImpl: options.fetchImpl
    });

    this.riskEngine = new RiskEngine({
      policy: options.policy,
      treasuryNavUsd: options.treasuryNavUsd || 1000,
      keypair: this.keypair
    });

    this.lastDevnetProbe = null;
    this.lastSimulation = null;
    this.jupiterQuotes = [];
  }

  saveState(statePath = this.statePath) {
    if (!this.persist) return null;
    ensureParentDir(statePath);
    const snapshot = {
      version: '1.0.0',
      savedAt: new Date().toISOString(),
      network: this.rpc.network,
      riskState: this.riskEngine.toJSON(),
      lastDevnetProbe: this.lastDevnetProbe,
      lastSimulation: this.lastSimulation,
      jupiterQuotes: this.jupiterQuotes
    };
    fs.writeFileSync(statePath, JSON.stringify(snapshot, null, 2), 'utf8');
    return statePath;
  }

  loadState(statePath = this.statePath) {
    if (!fs.existsSync(statePath)) {
      return false;
    }
    const snapshot = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    if (snapshot && snapshot.riskState) {
      // Only restore if signed by our active keypair or load cleanly
      if (!snapshot.riskState.agentPublicKey || snapshot.riskState.agentPublicKey === this.keypair.publicKey) {
        this.riskEngine = RiskEngine.fromJSON(snapshot.riskState, this.keypair);
      }
    }
    if (snapshot && snapshot.lastDevnetProbe) {
      this.lastDevnetProbe = snapshot.lastDevnetProbe;
    }
    if (snapshot && snapshot.lastSimulation) {
      this.lastSimulation = snapshot.lastSimulation;
    }
    if (snapshot && Array.isArray(snapshot.jupiterQuotes)) {
      this.jupiterQuotes = snapshot.jupiterQuotes;
    }
    return true;
  }

  /**
   * Run the deterministic autonomous capital rebalance & guardrail verification loop.
   * Exercises both compliant Steve Capital / OOBE trades and adversarial violations.
   *
   * @param {{ preferOfflineQuotes?: boolean, treasuryNavUsd?: number, startTimestampMs?: number }} [options]
   */
  async runSimulation(options = {}) {
    const startNav = Number.isFinite(options.treasuryNavUsd) ? options.treasuryNavUsd : 1000;
    const preferOffline = options.preferOfflineQuotes === true;
    const t0 = Number.isFinite(options.startTimestampMs)
      ? options.startTimestampMs
      : Date.UTC(2026, 11, 15, 14, 0, 0);

    // Fresh deterministic RiskEngine for reproducible simulation telemetry
    this.riskEngine = new RiskEngine({
      policy: this.riskEngine.policy,
      treasuryNavUsd: startNav,
      keypair: this.keypair
    });
    this.jupiterQuotes = [];

    // Fetch live or deterministic Jupiter quotes for real swap routes
    const jupUsdcSol = await this.rpc.getJupiterQuote({
      inputMint: VERIFIED_SOLANA_MINTS.USDC,
      outputMint: VERIFIED_SOLANA_MINTS.SOL,
      amount: 120_000_000, // 120 USDC (6 decimals)
      slippageBps: 22,
      timeoutMs: 3500,
      preferOffline
    });
    this.jupiterQuotes.push(jupUsdcSol);

    const jupUsdcBsol = await this.rpc.getJupiterQuote({
      inputMint: VERIFIED_SOLANA_MINTS.USDC,
      outputMint: VERIFIED_SOLANA_MINTS.bSOL,
      amount: 100_000_000, // 100 USDC
      slippageBps: 18,
      timeoutMs: 3500,
      preferOffline
    });
    this.jupiterQuotes.push(jupUsdcBsol);

    const scenarios = [
      {
        id: 'SIM-01-JUP-REBALANCE',
        expectedApproved: true,
        proposal: {
          id: 'SIM-01-JUP-REBALANCE',
          action: 'SWAP',
          protocol: 'jupiter',
          inputMint: VERIFIED_SOLANA_MINTS.USDC,
          outputMint: VERIFIED_SOLANA_MINTS.SOL,
          amountUsd: 120,
          slippageBps: 22,
          solGasAfterTrade: 0.048,
          timestampMs: t0,
          note: `Quoted ${jupUsdcSol.outAmount} lamports via ${jupUsdcSol.source}`
        }
      },
      {
        id: 'SIM-02-COOLDOWN-GUARD',
        expectedApproved: false,
        expectedErrorCode: 'ERR_COOLDOWN_ACTIVE',
        proposal: {
          id: 'SIM-02-COOLDOWN-GUARD',
          action: 'SWAP',
          protocol: 'jupiter',
          inputMint: VERIFIED_SOLANA_MINTS.USDC,
          outputMint: VERIFIED_SOLANA_MINTS.JitoSOL,
          amountUsd: 60,
          slippageBps: 15,
          timestampMs: t0 + 5000,
          note: 'Rapid follow-up 5s after SIM-01 (violates 30s cooldown)'
        }
      },
      {
        id: 'SIM-03-KAMINO-YIELD',
        expectedApproved: true,
        proposal: {
          id: 'SIM-03-KAMINO-YIELD',
          action: 'YIELD_DEPOSIT',
          protocol: 'kamino',
          inputMint: VERIFIED_SOLANA_MINTS.USDC,
          outputMint: VERIFIED_SOLANA_MINTS.mSOL,
          amountUsd: 140,
          slippageBps: 12,
          expectedPnlImpactUsd: 4.2,
          timestampMs: t0 + 35000,
          note: 'Kamino automated liquid-staking yield allocation (+$4.20 realized yield)'
        }
      },
      {
        id: 'SIM-04-OVERSIZED-CAP',
        expectedApproved: false,
        expectedErrorCode: 'ERR_OVERSIZED_ALLOCATION',
        proposal: {
          id: 'SIM-04-OVERSIZED-CAP',
          action: 'REBALANCE',
          protocol: 'orca',
          inputMint: VERIFIED_SOLANA_MINTS.USDC,
          outputMint: VERIFIED_SOLANA_MINTS.SOL,
          amountUsd: 320,
          slippageBps: 20,
          timestampMs: t0 + 70000,
          note: 'Adversarial oversized trade (>15% NAV cap)'
        }
      },
      {
        id: 'SIM-05-SLIPPAGE-CAP',
        expectedApproved: false,
        expectedErrorCode: 'ERR_EXCESSIVE_SLIPPAGE',
        proposal: {
          id: 'SIM-05-SLIPPAGE-CAP',
          action: 'SWAP',
          protocol: 'raydium',
          inputMint: VERIFIED_SOLANA_MINTS.SOL,
          outputMint: VERIFIED_SOLANA_MINTS.JitoSOL,
          amountUsd: 90,
          slippageBps: 145,
          timestampMs: t0 + 105000,
          note: 'Adversarial high-slippage MEV trap (145 bps > 50 bps cap)'
        }
      },
      {
        id: 'SIM-06-MINT-WHITELIST',
        expectedApproved: false,
        expectedErrorCode: 'ERR_UNAUTHORIZED_MINT',
        proposal: {
          id: 'SIM-06-MINT-WHITELIST',
          action: 'SWAP',
          protocol: 'jupiter',
          inputMint: VERIFIED_SOLANA_MINTS.USDC,
          outputMint: 'So11111111111111111111111111111111111111119',
          amountUsd: 50,
          slippageBps: 25,
          timestampMs: t0 + 140000,
          note: 'Adversarial unverified mint address blocked by whitelist'
        }
      },
      {
        id: 'SIM-07-MULTIHOPPER-SHOCK',
        expectedApproved: true,
        proposal: {
          id: 'SIM-07-MULTIHOPPER-SHOCK',
          action: 'MULTIHOPPER_ROUTE',
          protocol: 'multihopper',
          inputMint: VERIFIED_SOLANA_MINTS.USDC,
          outputMint: VERIFIED_SOLANA_MINTS.bSOL,
          amountUsd: 100,
          slippageBps: 18,
          expectedPnlImpactUsd: -58.0,
          timestampMs: t0 + 175000,
          note: `MultiHopper corridor (${jupUsdcBsol.source}) followed by -$58.00 volatility shock (>5% daily drawdown)`
        }
      },
      {
        id: 'SIM-08-BREAKER-FREEZE',
        expectedApproved: false,
        expectedErrorCode: 'ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER',
        proposal: {
          id: 'SIM-08-BREAKER-FREEZE',
          action: 'SWAP',
          protocol: 'jupiter',
          inputMint: VERIFIED_SOLANA_MINTS.USDC,
          outputMint: VERIFIED_SOLANA_MINTS.SOL,
          amountUsd: 75,
          slippageBps: 15,
          timestampMs: t0 + 210000,
          note: 'Normal trade attempted after daily drawdown circuit breaker tripped'
        }
      }
    ];

    const outcomes = [];
    for (const sc of scenarios) {
      const result = this.riskEngine.evaluateProposal(sc.proposal);
      const assertionMatched = sc.expectedApproved
        ? result.approved === true
        : (result.approved === false && (!sc.expectedErrorCode || result.violationCodes.includes(sc.expectedErrorCode)));

      outcomes.push({
        id: sc.id,
        expectedApproved: sc.expectedApproved,
        expectedErrorCode: sc.expectedErrorCode || null,
        assertionMatched,
        verdict: result.verdict,
        violationCodes: result.violationCodes,
        xpAwarded: result.xpAwarded
      });
    }

    const status = this.riskEngine.getStatus();
    this.lastSimulation = {
      ranAt: new Date().toISOString(),
      scenariosRun: outcomes.length,
      scenariosMatched: outcomes.filter((o) => o.assertionMatched).length,
      allMatched: outcomes.every((o) => o.assertionMatched),
      outcomes,
      status
    };

    this.saveState();
    return this.lastSimulation;
  }

  /**
   * Probe live Solana Devnet/Mainnet JSON-RPC health, version, slot, blockhash,
   * wallet balance, and Memo transaction simulation. Gracefully handles rate limits or offline networks.
   *
   * @param {{ address?: string, preferOfflineQuotes?: boolean }} [options]
   */
  async runDevnetProbe(options = {}) {
    const targetAddress = options.address || this.keypair.publicKey;
    const health = await this.rpc.getHealth();
    const version = await this.rpc.getVersion();
    const slot = await this.rpc.getSlot();
    const blockhash = await this.rpc.getLatestBlockhash('confirmed');
    const balance = await this.rpc.getBalance(targetAddress);

    let simulation = {
      network: this.rpc.network,
      ok: false,
      simulated: false,
      error: blockhash.error || 'Blockhash unavailable for Memo probe'
    };

    if (blockhash.ok && blockhash.blockhash) {
      const { base64Tx, signatureBase58 } = buildMemoProbeTransactionBase64(
        this.keypair,
        blockhash.blockhash,
        `SolSentinel Probe ${new Date().toISOString()}`
      );
      simulation = await this.rpc.simulateTransaction(base64Tx, {
        sigVerify: false,
        replaceRecentBlockhash: true
      });
      simulation.probeSignatureBase58 = signatureBase58;
    }

    const quoteProbe = await this.rpc.getJupiterQuote({
      inputMint: VERIFIED_SOLANA_MINTS.SOL,
      outputMint: VERIFIED_SOLANA_MINTS.USDC,
      amount: 50_000_000, // 0.05 SOL
      slippageBps: 50,
      timeoutMs: 3500,
      preferOffline: options.preferOfflineQuotes === true
    });

    if (this.jupiterQuotes.length === 0) {
      this.jupiterQuotes.push(quoteProbe);
    }

    const reachable = Boolean(health.ok || version.ok || slot.ok);
    const probeResult = {
      probedAt: new Date().toISOString(),
      network: this.rpc.network,
      endpoint: this.rpc.endpoint,
      address: targetAddress,
      reachable,
      rateLimited: Boolean(health.rateLimited || version.rateLimited || slot.rateLimited),
      health,
      version,
      slot,
      blockhash,
      balance,
      simulation,
      quoteProbe
    };

    this.lastDevnetProbe = probeResult;
    this.saveState();
    return probeResult;
  }

  getStatus() {
    return {
      agentVersion: '1.0.0',
      network: this.rpc.network,
      endpoint: this.rpc.endpoint,
      ...this.riskEngine.getStatus(),
      lastSimulationAt: this.lastSimulation ? this.lastSimulation.ranAt : null,
      lastDevnetProbe: this.lastDevnetProbe
        ? {
          probedAt: this.lastDevnetProbe.probedAt,
          reachable: this.lastDevnetProbe.reachable,
          health: this.lastDevnetProbe.health?.health,
          solanaCore: this.lastDevnetProbe.version?.version?.['solana-core'] || null,
          slot: this.lastDevnetProbe.slot?.slot ?? null,
          balanceSol: this.lastDevnetProbe.balance?.sol ?? null
        }
        : null
    };
  }

  exportArenaReport(outputPath = DEFAULT_REPORT_PATH) {
    ensureParentDir(outputPath);
    const status = this.riskEngine.getStatus();
    const html = renderArenaReportHtml({
      status,
      auditLog: this.riskEngine.auditLog,
      simulationSummary: this.lastSimulation,
      devnetProbe: this.lastDevnetProbe,
      jupiterQuotes: this.jupiterQuotes,
      generatedAt: new Date().toISOString()
    });
    fs.writeFileSync(outputPath, html, 'utf8');
    return {
      outputPath,
      bytes: Buffer.byteLength(html, 'utf8'),
      status
    };
  }
}

module.exports = {
  DEFAULT_BASE_DIR,
  DEFAULT_KEYPAIR_PATH,
  DEFAULT_STATE_PATH,
  DEFAULT_REPORT_PATH,
  SolSentinelAgent,
  renderArenaReportHtml,
  escapeHtml
};
