'use strict';

const crypto = require('crypto');
const {
  generateKeypair,
  canonicalizePayload,
  signPayload,
  verifyPayload,
  isValidSolanaAddress
} = require('./wallet');

const VERIFIED_SOLANA_MINTS = Object.freeze({
  SOL: 'So11111111111111111111111111111111111111112',
  USDC: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  USDT: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',
  mSOL: 'mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So',
  JitoSOL: 'J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn',
  bSOL: 'bSo13r4TkiE4KumL71LsHTPpL2euBYLFx6h9HP3piy1'
});

const MINT_TO_SYMBOL = Object.freeze(
  Object.fromEntries(Object.entries(VERIFIED_SOLANA_MINTS).map(([sym, mint]) => [mint, sym]))
);

const DEFAULT_POLICY = Object.freeze({
  mandateId: 'oobe-steve-capital-v1',
  maxTradeAllocationPct: 15,
  dailyDrawdownCircuitBreakerPct: 5,
  maxSlippageBps: 50,
  allowedMints: Object.values(VERIFIED_SOLANA_MINTS),
  allowedProtocols: ['jupiter', 'kamino', 'multihopper', 'orca', 'raydium', 'meteora', 'adrena', 'magicblock'],
  cooldownSeconds: 30,
  minSolGasReserve: 0.02
});

function resolveMintAddress(mintOrSymbol) {
  if (typeof mintOrSymbol !== 'string') return '';
  const trimmed = mintOrSymbol.trim();
  if (VERIFIED_SOLANA_MINTS[trimmed]) {
    return VERIFIED_SOLANA_MINTS[trimmed];
  }
  return trimmed;
}

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

class RiskEngine {
  /**
   * @param {{
   *   policy?: Partial<typeof DEFAULT_POLICY>,
   *   treasuryNavUsd?: number,
   *   keypair?: ReturnType<typeof generateKeypair>,
   *   initialState?: object
   * }} [options]
   */
  constructor(options = {}) {
    this.keypair = options.keypair || generateKeypair();
    const rawPolicy = { ...DEFAULT_POLICY, ...(options.policy || {}) };
    this.policy = {
      mandateId: String(rawPolicy.mandateId || DEFAULT_POLICY.mandateId),
      maxTradeAllocationPct: Number(rawPolicy.maxTradeAllocationPct),
      dailyDrawdownCircuitBreakerPct: Number(rawPolicy.dailyDrawdownCircuitBreakerPct),
      maxSlippageBps: Number(rawPolicy.maxSlippageBps),
      allowedMints: Array.from(new Set((rawPolicy.allowedMints || DEFAULT_POLICY.allowedMints).map(resolveMintAddress))),
      allowedProtocols: Array.from(new Set((rawPolicy.allowedProtocols || DEFAULT_POLICY.allowedProtocols).map((p) => String(p).toLowerCase()))),
      cooldownSeconds: Number(rawPolicy.cooldownSeconds),
      minSolGasReserve: Number(rawPolicy.minSolGasReserve)
    };

    const startingNav = Number.isFinite(options.treasuryNavUsd) && options.treasuryNavUsd > 0
      ? Number(options.treasuryNavUsd)
      : 1000;

    this.initialDailyNavUsd = startingNav;
    this.treasuryNavUsd = startingNav;
    this.dailyRealizedPnlUsd = 0;
    this.lastExecutedAtMs = null;
    this.circuitBreakerTripped = false;
    this.circuitBreakerReason = null;
    this.arenaXp = 0;
    this.xpBreakdown = {
      executionXp: 0,
      volumeXp: 0,
      partnerBonusXp: 0,
      guardrailDefenseXp: 0
    };
    this.totalApprovedVolumeUsd = 0;
    this.approvedCount = 0;
    this.rejectedCount = 0;
    this.auditLog = [];
  }

  getDailyDrawdownPct() {
    if (this.initialDailyNavUsd <= 0) return 0;
    if (this.dailyRealizedPnlUsd >= 0) return 0;
    return Number(((-this.dailyRealizedPnlUsd / this.initialDailyNavUsd) * 100).toFixed(4));
  }

  _appendSignedAuditEntry(payloadObj) {
    const seq = this.auditLog.length + 1;
    const prevHash = this.auditLog.length > 0
      ? this.auditLog[this.auditLog.length - 1].entryHash
      : '0'.repeat(64);
    const canonicalPayloadBytes = canonicalizePayload(payloadObj);
    const entryHash = sha256Hex(Buffer.concat([
      Buffer.from(`${prevHash}:`, 'utf8'),
      canonicalPayloadBytes
    ]));
    const signature = signPayload(entryHash, this.keypair);

    const entry = {
      seq,
      prevHash,
      entryHash,
      signer: this.keypair.publicKey,
      signature,
      payload: payloadObj
    };
    this.auditLog.push(entry);
    return entry;
  }

  /**
   * Record realized PnL (e.g. yield gain or market drawdown) and auto-trip the
   * daily drawdown circuit breaker if loss reaches or exceeds policy threshold.
   *
   * @param {number} deltaUsd
   * @param {string} [reason]
   * @param {number} [timestampMs]
   */
  recordPnl(deltaUsd, reason = 'mark-to-market', timestampMs = Date.now()) {
    if (!Number.isFinite(deltaUsd)) {
      throw new TypeError('PnL deltaUsd must be a finite number');
    }
    this.dailyRealizedPnlUsd = Number((this.dailyRealizedPnlUsd + deltaUsd).toFixed(4));
    this.treasuryNavUsd = Math.max(0.01, Number((this.treasuryNavUsd + deltaUsd).toFixed(4)));
    const drawdownPct = this.getDailyDrawdownPct();

    let breakerTriggeredNow = false;
    if (!this.circuitBreakerTripped && drawdownPct >= this.policy.dailyDrawdownCircuitBreakerPct) {
      this.circuitBreakerTripped = true;
      this.circuitBreakerReason = `Daily drawdown ${drawdownPct.toFixed(2)}% reached circuit breaker limit ${this.policy.dailyDrawdownCircuitBreakerPct}% (${reason})`;
      breakerTriggeredNow = true;

      this._appendSignedAuditEntry({
        eventType: 'CIRCUIT_BREAKER_TRIPPED',
        mandateId: this.policy.mandateId,
        timestampIso: new Date(timestampMs).toISOString(),
        deltaUsd,
        dailyRealizedPnlUsd: this.dailyRealizedPnlUsd,
        treasuryNavUsd: this.treasuryNavUsd,
        drawdownPct,
        thresholdPct: this.policy.dailyDrawdownCircuitBreakerPct,
        reason: this.circuitBreakerReason
      });
    }

    return {
      dailyRealizedPnlUsd: this.dailyRealizedPnlUsd,
      treasuryNavUsd: this.treasuryNavUsd,
      drawdownPct,
      circuitBreakerTripped: this.circuitBreakerTripped,
      breakerTriggeredNow
    };
  }

  /**
   * Explicitly reset the circuit breaker after operator review.
   */
  resetCircuitBreaker(operatorNote = 'manual-operator-reset', timestampMs = Date.now()) {
    this.circuitBreakerTripped = false;
    this.circuitBreakerReason = null;
    this.initialDailyNavUsd = this.treasuryNavUsd;
    this.dailyRealizedPnlUsd = 0;

    return this._appendSignedAuditEntry({
      eventType: 'CIRCUIT_BREAKER_RESET',
      mandateId: this.policy.mandateId,
      timestampIso: new Date(timestampMs).toISOString(),
      operatorNote,
      treasuryNavUsd: this.treasuryNavUsd
    });
  }

  /**
   * Evaluate a proposed autonomous capital action against all OOBE / Steve Capital invariants.
   *
   * @param {{
   *   id?: string,
   *   action?: string,
   *   protocol?: string,
   *   inputMint: string,
   *   outputMint: string,
   *   amountUsd: number,
   *   slippageBps: number,
   *   expectedPnlImpactUsd?: number,
   *   solGasAfterTrade?: number,
   *   timestampMs?: number,
   *   note?: string
   * }} proposal
   */
  evaluateProposal(proposal) {
    if (!proposal || typeof proposal !== 'object') {
      throw new TypeError('Proposal must be a non-null object');
    }

    const nowMs = Number.isFinite(proposal.timestampMs) ? proposal.timestampMs : Date.now();
    const id = String(proposal.id || `prop-${this.auditLog.length + 1}`);
    const action = String(proposal.action || 'SWAP').toUpperCase();
    const protocol = String(proposal.protocol || 'jupiter').toLowerCase();
    const inputMint = resolveMintAddress(proposal.inputMint || '');
    const outputMint = resolveMintAddress(proposal.outputMint || '');
    const amountUsd = Number(proposal.amountUsd);
    const slippageBps = Number(proposal.slippageBps);
    const currentDrawdownPct = this.getDailyDrawdownPct();

    const violations = [];

    // 1. Daily drawdown circuit breaker invariant
    if (this.circuitBreakerTripped || currentDrawdownPct >= this.policy.dailyDrawdownCircuitBreakerPct) {
      this.circuitBreakerTripped = true;
      if (!this.circuitBreakerReason) {
        this.circuitBreakerReason = `Daily drawdown ${currentDrawdownPct.toFixed(2)}% >= ${this.policy.dailyDrawdownCircuitBreakerPct}% limit`;
      }
      violations.push({
        code: 'ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER',
        message: `Execution frozen: ${this.circuitBreakerReason}`
      });
    }

    // 2. Numeric sanity
    if (!Number.isFinite(amountUsd) || amountUsd <= 0) {
      violations.push({
        code: 'ERR_INVALID_AMOUNT',
        message: `Proposal amountUsd must be > 0 (received ${proposal.amountUsd})`
      });
    }
    if (!Number.isFinite(slippageBps) || slippageBps < 0) {
      violations.push({
        code: 'ERR_INVALID_SLIPPAGE',
        message: `Proposal slippageBps must be >= 0 (received ${proposal.slippageBps})`
      });
    }

    // 3. Allowed Mint whitelist
    if (!isValidSolanaAddress(inputMint) || !this.policy.allowedMints.includes(inputMint)) {
      violations.push({
        code: 'ERR_UNAUTHORIZED_MINT',
        message: `Input mint "${proposal.inputMint}" is not on the OOBE verified asset whitelist`
      });
    }
    if (!isValidSolanaAddress(outputMint) || !this.policy.allowedMints.includes(outputMint)) {
      violations.push({
        code: 'ERR_UNAUTHORIZED_MINT',
        message: `Output mint "${proposal.outputMint}" is not on the OOBE verified asset whitelist`
      });
    }

    // 4. Allowed Protocol check
    if (!this.policy.allowedProtocols.includes(protocol)) {
      violations.push({
        code: 'ERR_UNAUTHORIZED_PROTOCOL',
        message: `Protocol "${protocol}" is outside authorized Steve Capital execution adapters`
      });
    }

    // 5. Max trade allocation ceiling (% of NAV)
    const allocationPct = this.treasuryNavUsd > 0 && Number.isFinite(amountUsd)
      ? Number(((amountUsd / this.treasuryNavUsd) * 100).toFixed(4))
      : 100;
    if (Number.isFinite(amountUsd) && allocationPct > this.policy.maxTradeAllocationPct) {
      violations.push({
        code: 'ERR_OVERSIZED_ALLOCATION',
        message: `Trade allocation ${allocationPct.toFixed(2)}% ($${amountUsd.toFixed(2)} of $${this.treasuryNavUsd.toFixed(2)} NAV) exceeds maxTradeAllocationPct=${this.policy.maxTradeAllocationPct}%`
      });
    }

    // 6. Max slippage bps check
    if (Number.isFinite(slippageBps) && slippageBps > this.policy.maxSlippageBps) {
      violations.push({
        code: 'ERR_EXCESSIVE_SLIPPAGE',
        message: `Slippage ${slippageBps} bps exceeds maxSlippageBps=${this.policy.maxSlippageBps} bps`
      });
    }

    // 7. Cooldown enforcement
    let cooldownRemainingSec = 0;
    if (this.lastExecutedAtMs !== null) {
      const elapsedSec = (nowMs - this.lastExecutedAtMs) / 1000;
      if (elapsedSec < this.policy.cooldownSeconds) {
        cooldownRemainingSec = Number((this.policy.cooldownSeconds - elapsedSec).toFixed(2));
        violations.push({
          code: 'ERR_COOLDOWN_ACTIVE',
          message: `Cooldown active: ${cooldownRemainingSec}s remaining of ${this.policy.cooldownSeconds}s window`
        });
      }
    }

    // 8. Optional SOL gas reserve check
    if (Number.isFinite(proposal.solGasAfterTrade) && proposal.solGasAfterTrade < this.policy.minSolGasReserve) {
      violations.push({
        code: 'ERR_LOW_SOL_GAS_RESERVE',
        message: `Post-trade SOL gas reserve ${proposal.solGasAfterTrade} SOL falls below ${this.policy.minSolGasReserve} SOL safety floor`
      });
    }

    const approved = violations.length === 0;
    const verdict = approved ? 'APPROVED' : 'REJECTED';

    let xpAwarded = 0;
    if (approved) {
      const execXp = 100;
      const volXp = Math.round(amountUsd * 1.5);
      const partnerBonus = (protocol === 'multihopper' || protocol === 'kamino' || protocol === 'magicblock') ? 35 : 0;
      xpAwarded = execXp + volXp + partnerBonus;

      this.xpBreakdown.executionXp += execXp;
      this.xpBreakdown.volumeXp += volXp;
      this.xpBreakdown.partnerBonusXp += partnerBonus;
      this.arenaXp += xpAwarded;
      this.approvedCount += 1;
      this.totalApprovedVolumeUsd = Number((this.totalApprovedVolumeUsd + amountUsd).toFixed(4));
      this.lastExecutedAtMs = nowMs;
    } else {
      // Award small guardrail defense XP only if breaker wasn't already tripped (rewards active defense)
      const defenseXp = violations.some((v) => v.code === 'ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER') ? 0 : 25;
      xpAwarded = defenseXp;
      this.xpBreakdown.guardrailDefenseXp += defenseXp;
      this.arenaXp += defenseXp;
      this.rejectedCount += 1;
    }

    const inputSymbol = MINT_TO_SYMBOL[inputMint] || inputMint.slice(0, 6);
    const outputSymbol = MINT_TO_SYMBOL[outputMint] || outputMint.slice(0, 6);

    const auditEntry = this._appendSignedAuditEntry({
      eventType: 'POLICY_EVALUATION',
      mandateId: this.policy.mandateId,
      proposalId: id,
      timestampIso: new Date(nowMs).toISOString(),
      action,
      protocol,
      pair: `${inputSymbol}/${outputSymbol}`,
      inputMint,
      outputMint,
      amountUsd: Number.isFinite(amountUsd) ? amountUsd : 0,
      allocationPct,
      slippageBps: Number.isFinite(slippageBps) ? slippageBps : 0,
      treasuryNavUsd: this.treasuryNavUsd,
      dailyDrawdownPct: currentDrawdownPct,
      verdict,
      violations,
      xpAwarded,
      totalArenaXp: this.arenaXp,
      note: proposal.note ? String(proposal.note) : ''
    });

    let postExecutionPnl = null;
    if (approved && Number.isFinite(proposal.expectedPnlImpactUsd) && proposal.expectedPnlImpactUsd !== 0) {
      postExecutionPnl = this.recordPnl(
        Number(proposal.expectedPnlImpactUsd),
        `${id} (${action} ${inputSymbol}/${outputSymbol})`,
        nowMs + 1
      );
    }

    return {
      proposalId: id,
      approved,
      verdict,
      violations,
      violationCodes: violations.map((v) => v.code),
      allocationPct,
      slippageBps,
      cooldownRemainingSec,
      xpAwarded,
      totalArenaXp: this.arenaXp,
      treasuryNavUsd: this.treasuryNavUsd,
      dailyDrawdownPct: this.getDailyDrawdownPct(),
      circuitBreakerTripped: this.circuitBreakerTripped,
      postExecutionPnl,
      auditEntry
    };
  }

  /**
   * Cryptographically verify every hash-chain link and Ed25519 signature in the audit log.
   *
   * @param {Array} [entries]
   * @returns {{ valid: boolean, totalEntries: number, verifiedEntries: number, brokenAtSeq: number|null, reason: string|null }}
   */
  verifyAuditLog(entries = this.auditLog) {
    if (!Array.isArray(entries)) {
      return { valid: false, totalEntries: 0, verifiedEntries: 0, brokenAtSeq: 0, reason: 'Audit log is not an array' };
    }

    let expectedPrevHash = '0'.repeat(64);
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!entry || entry.prevHash !== expectedPrevHash) {
        return {
          valid: false,
          totalEntries: entries.length,
          verifiedEntries: i,
          brokenAtSeq: entry ? entry.seq : i + 1,
          reason: 'Hash chain prevHash mismatch'
        };
      }

      const recomputedHash = sha256Hex(Buffer.concat([
        Buffer.from(`${entry.prevHash}:`, 'utf8'),
        canonicalizePayload(entry.payload)
      ]));

      if (recomputedHash !== entry.entryHash) {
        return {
          valid: false,
          totalEntries: entries.length,
          verifiedEntries: i,
          brokenAtSeq: entry.seq,
          reason: 'Payload SHA-256 entryHash mismatch'
        };
      }

      if (!verifyPayload(entry.entryHash, entry.signature, entry.signer)) {
        return {
          valid: false,
          totalEntries: entries.length,
          verifiedEntries: i,
          brokenAtSeq: entry.seq,
          reason: 'Ed25519 signature verification failed'
        };
      }

      expectedPrevHash = entry.entryHash;
    }

    return {
      valid: true,
      totalEntries: entries.length,
      verifiedEntries: entries.length,
      brokenAtSeq: null,
      reason: null
    };
  }

  getStatus() {
    const auditVerification = this.verifyAuditLog();
    return {
      mandateId: this.policy.mandateId,
      agentPublicKey: this.keypair.publicKey,
      policy: {
        ...this.policy,
        allowedMintSymbols: this.policy.allowedMints.map((m) => MINT_TO_SYMBOL[m] || m)
      },
      telemetry: {
        initialDailyNavUsd: this.initialDailyNavUsd,
        treasuryNavUsd: this.treasuryNavUsd,
        dailyRealizedPnlUsd: this.dailyRealizedPnlUsd,
        dailyDrawdownPct: this.getDailyDrawdownPct(),
        circuitBreakerTripped: this.circuitBreakerTripped,
        circuitBreakerReason: this.circuitBreakerReason,
        arenaXp: this.arenaXp,
        xpBreakdown: { ...this.xpBreakdown },
        totalApprovedVolumeUsd: this.totalApprovedVolumeUsd,
        approvedCount: this.approvedCount,
        rejectedCount: this.rejectedCount,
        lastExecutedAtIso: this.lastExecutedAtMs ? new Date(this.lastExecutedAtMs).toISOString() : null
      },
      auditVerification
    };
  }

  toJSON() {
    return {
      agentPublicKey: this.keypair.publicKey,
      policy: this.policy,
      initialDailyNavUsd: this.initialDailyNavUsd,
      treasuryNavUsd: this.treasuryNavUsd,
      dailyRealizedPnlUsd: this.dailyRealizedPnlUsd,
      lastExecutedAtMs: this.lastExecutedAtMs,
      circuitBreakerTripped: this.circuitBreakerTripped,
      circuitBreakerReason: this.circuitBreakerReason,
      arenaXp: this.arenaXp,
      xpBreakdown: this.xpBreakdown,
      totalApprovedVolumeUsd: this.totalApprovedVolumeUsd,
      approvedCount: this.approvedCount,
      rejectedCount: this.rejectedCount,
      auditLog: this.auditLog
    };
  }

  static fromJSON(snapshot, keypair) {
    const engine = new RiskEngine({
      policy: snapshot.policy,
      treasuryNavUsd: snapshot.initialDailyNavUsd || 1000,
      keypair
    });
    engine.treasuryNavUsd = Number(snapshot.treasuryNavUsd ?? engine.treasuryNavUsd);
    engine.dailyRealizedPnlUsd = Number(snapshot.dailyRealizedPnlUsd ?? 0);
    engine.lastExecutedAtMs = snapshot.lastExecutedAtMs ?? null;
    engine.circuitBreakerTripped = Boolean(snapshot.circuitBreakerTripped);
    engine.circuitBreakerReason = snapshot.circuitBreakerReason || null;
    engine.arenaXp = Number(snapshot.arenaXp ?? 0);
    engine.xpBreakdown = { ...engine.xpBreakdown, ...(snapshot.xpBreakdown || {}) };
    engine.totalApprovedVolumeUsd = Number(snapshot.totalApprovedVolumeUsd ?? 0);
    engine.approvedCount = Number(snapshot.approvedCount ?? 0);
    engine.rejectedCount = Number(snapshot.rejectedCount ?? 0);
    engine.auditLog = Array.isArray(snapshot.auditLog) ? snapshot.auditLog : [];
    return engine;
  }
}

module.exports = {
  VERIFIED_SOLANA_MINTS,
  MINT_TO_SYMBOL,
  DEFAULT_POLICY,
  resolveMintAddress,
  RiskEngine
};
