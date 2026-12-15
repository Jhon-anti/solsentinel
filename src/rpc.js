'use strict';

const net = require('net');
const {
  fromBase58,
  isValidSolanaAddress,
  signPayload
} = require('./wallet');

const SOLANA_NETWORKS = Object.freeze({
  devnet: 'https://api.devnet.solana.com',
  'mainnet-beta': 'https://api.mainnet-beta.solana.com',
  testnet: 'https://api.testnet.solana.com'
});

const DEFAULT_JUPITER_QUOTE_URL = 'https://lite-api.jup.ag/swap/v1/quote';
const MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';

const TOKEN_REFERENCE_TABLE = Object.freeze({
  So11111111111111111111111111111111111111112: { symbol: 'SOL', decimals: 9, usdPrice: 145.0 },
  EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: { symbol: 'USDC', decimals: 6, usdPrice: 1.0 },
  Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB: { symbol: 'USDT', decimals: 6, usdPrice: 1.0 },
  mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So: { symbol: 'mSOL', decimals: 9, usdPrice: 174.5 },
  J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn: { symbol: 'JitoSOL', decimals: 9, usdPrice: 169.2 },
  bSo13r4TkiE4KumL71LsHTPpL2euBYLFx6h9HP3piy1: { symbol: 'bSOL', decimals: 9, usdPrice: 164.0 }
});

function isPrivateOrBlockedIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isPrivateOrBlockedIpv6(ip) {
  const normalized = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (normalized === '::' || normalized === '::1') return true;
  if (normalized.startsWith('::ffff:')) {
    const mappedV4 = normalized.slice('::ffff:'.length);
    if (net.isIPv4(mappedV4)) {
      return isPrivateOrBlockedIpv4(mappedV4);
    }
  }
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // unique local
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
    return true; // link-local fe80::/10
  }
  return false;
}

/**
 * Validate outbound RPC / API URLs with strict SSRF defenses.
 * Rejects non-HTTPS URLs, credentials in URLs, private IPv4/IPv6 ranges,
 * loopback addresses, cloud metadata hosts, and internal hostnames.
 *
 * @param {string} urlString
 * @param {{ allowLocalTestRpc?: boolean }} [options]
 * @returns {string} normalized URL string
 */
function validateRpcUrl(urlString, options = {}) {
  if (typeof urlString !== 'string' || urlString.trim().length === 0) {
    throw new Error('SSRF Guard: RPC URL must be a non-empty string');
  }

  let parsed;
  try {
    parsed = new URL(urlString.trim());
  } catch {
    throw new Error('SSRF Guard: Invalid URL syntax');
  }

  if (parsed.username || parsed.password) {
    throw new Error('SSRF Guard: Embedded URL credentials are prohibited');
  }

  const allowLocal = options.allowLocalTestRpc === true;
  if (!allowLocal && parsed.protocol !== 'https:') {
    throw new Error(`SSRF Guard: Only HTTPS RPC endpoints are permitted (received "${parsed.protocol}")`);
  }
  if (allowLocal && parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`SSRF Guard: Unsupported protocol "${parsed.protocol}"`);
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) {
    throw new Error('SSRF Guard: Missing hostname');
  }

  if (!allowLocal) {
    if (
      host === 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host === 'metadata.google.internal' ||
      host === 'metadata'
    ) {
      throw new Error(`SSRF Guard: Blocked internal/metadata hostname "${host}"`);
    }

    const ipVersion = net.isIP(host);
    if (ipVersion === 4 && isPrivateOrBlockedIpv4(host)) {
      throw new Error(`SSRF Guard: Blocked private/loopback IPv4 address "${host}"`);
    }
    if (ipVersion === 6 && isPrivateOrBlockedIpv6(host)) {
      throw new Error(`SSRF Guard: Blocked private/loopback IPv6 address "${host}"`);
    }
  }

  return parsed.toString();
}

function encodeCompactU16(value) {
  const bytes = [];
  let rem = value >>> 0;
  while (true) {
    let elem = rem & 0x7f;
    rem >>= 7;
    if (rem === 0) {
      bytes.push(elem);
      break;
    }
    bytes.push(elem | 0x80);
  }
  return Buffer.from(bytes);
}

/**
 * Construct a real signed Solana legacy Memo transaction encoded in Base64
 * using pure Node.js crypto/Buffer serialization (zero native deps).
 *
 * @param {{ publicKey: string, publicKeyBytes: Buffer, secretSeedBytes: Buffer }} keypair
 * @param {string} recentBlockhash - Base58 32-byte blockhash
 * @param {string} [memoText]
 * @returns {{ base64Tx: string, signatureBase58: string }}
 */
function buildMemoProbeTransactionBase64(keypair, recentBlockhash, memoText = 'SolSentinel OOBE Guard Probe') {
  if (!keypair || !keypair.publicKeyBytes) {
    throw new Error('Valid SolSentinel keypair is required to build transaction');
  }
  const blockhashBytes = fromBase58(recentBlockhash);
  if (blockhashBytes.length !== 32) {
    throw new Error('recentBlockhash must decode to 32 bytes');
  }

  const memoProgramBytes = fromBase58(MEMO_PROGRAM_ID);
  const memoData = Buffer.from(String(memoText).slice(0, 128), 'utf8');

  // Legacy Message:
  // Header: [numRequiredSignatures=1, numReadonlySignedAccounts=0, numReadonlyUnsignedAccounts=1]
  // Account keys: [feePayer(signer, writable), memoProgram(unsigned, readonly)]
  const header = Buffer.from([1, 0, 1]);
  const numAccounts = encodeCompactU16(2);
  const accountKeys = Buffer.concat([keypair.publicKeyBytes, memoProgramBytes]);

  // Instruction: programIdIndex=1, accountIndices=[0], data=memoData
  const numInstructions = encodeCompactU16(1);
  const programIdIndex = Buffer.from([1]);
  const ixAccountsCount = encodeCompactU16(1);
  const ixAccountIndices = Buffer.from([0]);
  const ixDataLen = encodeCompactU16(memoData.length);
  const instruction = Buffer.concat([
    programIdIndex,
    ixAccountsCount,
    ixAccountIndices,
    ixDataLen,
    memoData
  ]);

  const message = Buffer.concat([
    header,
    numAccounts,
    accountKeys,
    blockhashBytes,
    numInstructions,
    instruction
  ]);

  const signatureBase58 = signPayload(message, keypair);
  const signatureBytes = fromBase58(signatureBase58);
  const transaction = Buffer.concat([
    encodeCompactU16(1),
    signatureBytes,
    message
  ]);

  return {
    base64Tx: transaction.toString('base64'),
    signatureBase58
  };
}

class SolanaRpcClient {
  /**
   * @param {{
   *   network?: 'devnet'|'mainnet-beta'|'testnet',
   *   endpoint?: string,
   *   jupiterEndpoint?: string,
   *   timeoutMs?: number,
   *   allowLocalTestRpc?: boolean,
   *   fetchImpl?: Function
   * }} [options]
   */
  constructor(options = {}) {
    this.network = options.network || 'devnet';
    const rawEndpoint = options.endpoint || SOLANA_NETWORKS[this.network];
    if (!rawEndpoint) {
      throw new Error(`Unsupported Solana network "${this.network}". Use devnet, mainnet-beta, testnet, or supply endpoint.`);
    }
    this.allowLocalTestRpc = options.allowLocalTestRpc === true;
    this.endpoint = validateRpcUrl(rawEndpoint, { allowLocalTestRpc: this.allowLocalTestRpc });
    this.jupiterEndpoint = validateRpcUrl(
      options.jupiterEndpoint || DEFAULT_JUPITER_QUOTE_URL,
      { allowLocalTestRpc: this.allowLocalTestRpc }
    );
    this.timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 8000;
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
    this.requestSeq = 1;
  }

  async rpcCall(method, params = [], opts = {}) {
    const id = this.requestSeq++;
    const timeoutMs = Number.isFinite(opts.timeoutMs) ? opts.timeoutMs : this.timeoutMs;
    const startedAt = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await this.fetchImpl(this.endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'User-Agent': 'SolSentinel/1.0.0'
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id,
          method,
          params
        }),
        redirect: 'error',
        signal: controller.signal
      });

      const latencyMs = Date.now() - startedAt;

      if (response.status === 429) {
        return {
          ok: false,
          rateLimited: true,
          httpStatus: 429,
          latencyMs,
          error: 'Solana RPC rate-limited (HTTP 429)'
        };
      }

      if (!response.ok) {
        return {
          ok: false,
          rateLimited: false,
          httpStatus: response.status,
          latencyMs,
          error: `Solana RPC HTTP ${response.status}`
        };
      }

      const payload = await response.json();
      if (payload && payload.error) {
        return {
          ok: false,
          rateLimited: payload.error.code === 429 || /rate limit|too many/i.test(payload.error.message || ''),
          rpcError: payload.error,
          latencyMs,
          error: payload.error.message || 'Solana JSON-RPC error'
        };
      }

      return {
        ok: true,
        result: payload ? payload.result : null,
        latencyMs
      };
    } catch (err) {
      const latencyMs = Date.now() - startedAt;
      const isAbort = err && err.name === 'AbortError';
      return {
        ok: false,
        rateLimited: false,
        offlineOrTimeout: true,
        latencyMs,
        error: isAbort ? `RPC timeout after ${timeoutMs}ms` : (err && err.message ? err.message : 'Network error')
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async getHealth() {
    const res = await this.rpcCall('getHealth');
    return {
      network: this.network,
      endpoint: this.endpoint,
      ok: res.ok,
      health: res.ok ? res.result : (res.rateLimited ? 'rate-limited' : 'unreachable'),
      rateLimited: Boolean(res.rateLimited),
      latencyMs: res.latencyMs,
      error: res.error || null
    };
  }

  async getVersion() {
    const res = await this.rpcCall('getVersion');
    return {
      network: this.network,
      ok: res.ok,
      version: res.ok ? res.result : null,
      rateLimited: Boolean(res.rateLimited),
      latencyMs: res.latencyMs,
      error: res.error || null
    };
  }

  async getSlot() {
    const res = await this.rpcCall('getSlot', [{ commitment: 'confirmed' }]);
    return {
      network: this.network,
      ok: res.ok,
      slot: res.ok ? res.result : null,
      rateLimited: Boolean(res.rateLimited),
      latencyMs: res.latencyMs,
      error: res.error || null
    };
  }

  async getBalance(address) {
    if (!isValidSolanaAddress(address)) {
      throw new Error(`Invalid Solana Base58 address: "${address}"`);
    }
    const res = await this.rpcCall('getBalance', [address, { commitment: 'confirmed' }]);
    if (!res.ok) {
      return {
        network: this.network,
        address,
        ok: false,
        lamports: null,
        sol: null,
        rateLimited: Boolean(res.rateLimited),
        latencyMs: res.latencyMs,
        error: res.error || null
      };
    }
    const lamports = res.result && typeof res.result.value === 'number' ? res.result.value : 0;
    return {
      network: this.network,
      address,
      ok: true,
      lamports,
      sol: Number((lamports / 1e9).toFixed(9)),
      slot: res.result && res.result.context ? res.result.context.slot : null,
      latencyMs: res.latencyMs,
      error: null
    };
  }

  async getLatestBlockhash(commitment = 'confirmed') {
    const res = await this.rpcCall('getLatestBlockhash', [{ commitment }]);
    if (!res.ok) {
      return {
        network: this.network,
        ok: false,
        blockhash: null,
        lastValidBlockHeight: null,
        rateLimited: Boolean(res.rateLimited),
        latencyMs: res.latencyMs,
        error: res.error || null
      };
    }
    const val = res.result && res.result.value ? res.result.value : {};
    return {
      network: this.network,
      ok: true,
      blockhash: val.blockhash || null,
      lastValidBlockHeight: val.lastValidBlockHeight || null,
      slot: res.result && res.result.context ? res.result.context.slot : null,
      latencyMs: res.latencyMs,
      error: null
    };
  }

  async simulateTransaction(base64Tx, options = {}) {
    if (typeof base64Tx !== 'string' || base64Tx.length === 0) {
      throw new Error('simulateTransaction requires a non-empty base64 transaction string');
    }
    const config = {
      encoding: 'base64',
      sigVerify: options.sigVerify === true,
      replaceRecentBlockhash: options.replaceRecentBlockhash !== false && options.sigVerify !== true,
      commitment: options.commitment || 'processed'
    };
    const res = await this.rpcCall('simulateTransaction', [base64Tx, config]);
    if (!res.ok) {
      return {
        network: this.network,
        ok: false,
        simulated: false,
        rateLimited: Boolean(res.rateLimited),
        latencyMs: res.latencyMs,
        error: res.error || null
      };
    }
    const val = res.result && res.result.value ? res.result.value : {};
    return {
      network: this.network,
      ok: true,
      simulated: true,
      err: val.err || null,
      logs: Array.isArray(val.logs) ? val.logs : [],
      unitsConsumed: typeof val.unitsConsumed === 'number' ? val.unitsConsumed : null,
      slot: res.result && res.result.context ? res.result.context.slot : null,
      latencyMs: res.latencyMs
    };
  }

  /**
   * Compute a deterministic offline swap quote when Jupiter API is unreachable,
   * timed out, or running in airgapped simulation mode.
   */
  computeDeterministicFallbackQuote({ inputMint, outputMint, amount, slippageBps = 50, reason = 'offline-mode' }) {
    const inToken = TOKEN_REFERENCE_TABLE[inputMint] || { symbol: 'TOKEN_IN', decimals: 6, usdPrice: 1.0 };
    const outToken = TOKEN_REFERENCE_TABLE[outputMint] || { symbol: 'TOKEN_OUT', decimals: 6, usdPrice: 1.0 };

    const rawAmount = BigInt(amount);
    const inUnits = Number(rawAmount) / Math.pow(10, inToken.decimals);
    const notionalUsd = inUnits * inToken.usdPrice;

    // Deterministic simulated AMM fee (0.08%) + mild size-aware price impact
    const priceImpactPct = Number(Math.min(1.5, 0.02 + (notionalUsd / 25000)).toFixed(4));
    const effectiveRate = (inToken.usdPrice / outToken.usdPrice) * (1 - priceImpactPct / 100) * 0.9992;
    const outUnits = inUnits * effectiveRate;
    const outAmount = Math.max(1, Math.floor(outUnits * Math.pow(10, outToken.decimals))).toString();

    return {
      ok: true,
      source: 'deterministic-offline-fallback',
      fallbackReason: reason,
      inputMint,
      outputMint,
      inputSymbol: inToken.symbol,
      outputSymbol: outToken.symbol,
      inAmount: rawAmount.toString(),
      outAmount,
      notionalUsd: Number(notionalUsd.toFixed(4)),
      priceImpactPct,
      slippageBps,
      routePlan: [
        {
          amm: 'SolSentinel-Simulated-CLMM',
          label: `${inToken.symbol}->${outToken.symbol}`,
          percent: 100
        }
      ]
    };
  }

  /**
   * Fetch a live Jupiter v1/v6 quote, falling back deterministically if airgapped or timed out.
   *
   * @param {{
   *   inputMint: string,
   *   outputMint: string,
   *   amount: number|string|bigint,
   *   slippageBps?: number,
   *   timeoutMs?: number,
   *   preferOffline?: boolean
   * }} params
   */
  async getJupiterQuote(params) {
    const {
      inputMint,
      outputMint,
      amount,
      slippageBps = 50,
      timeoutMs = 4500,
      preferOffline = false
    } = params || {};

    if (!isValidSolanaAddress(inputMint) || !isValidSolanaAddress(outputMint)) {
      throw new Error('Invalid inputMint or outputMint Solana address');
    }
    const parsedAmount = BigInt(amount);
    if (parsedAmount <= 0n) {
      throw new Error('Quote amount must be a positive integer in base units');
    }

    if (preferOffline) {
      return this.computeDeterministicFallbackQuote({
        inputMint,
        outputMint,
        amount: parsedAmount.toString(),
        slippageBps,
        reason: 'offline-simulation-requested'
      });
    }

    const url = new URL(this.jupiterEndpoint);
    url.searchParams.set('inputMint', inputMint);
    url.searchParams.set('outputMint', outputMint);
    url.searchParams.set('amount', parsedAmount.toString());
    url.searchParams.set('slippageBps', String(slippageBps));

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await this.fetchImpl(url.toString(), {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          'User-Agent': 'SolSentinel/1.0.0'
        },
        redirect: 'error',
        signal: controller.signal
      });

      if (!response.ok) {
        return this.computeDeterministicFallbackQuote({
          inputMint,
          outputMint,
          amount: parsedAmount.toString(),
          slippageBps,
          reason: `jupiter-http-${response.status}`
        });
      }

      const data = await response.json();
      if (!data || !data.outAmount) {
        return this.computeDeterministicFallbackQuote({
          inputMint,
          outputMint,
          amount: parsedAmount.toString(),
          slippageBps,
          reason: 'jupiter-malformed-response'
        });
      }

      const inToken = TOKEN_REFERENCE_TABLE[inputMint] || { symbol: 'TOKEN_IN', decimals: 6, usdPrice: 1 };
      const outToken = TOKEN_REFERENCE_TABLE[outputMint] || { symbol: 'TOKEN_OUT', decimals: 6, usdPrice: 1 };
      const inUnits = Number(parsedAmount) / Math.pow(10, inToken.decimals);

      return {
        ok: true,
        source: 'jupiter-live',
        fallbackReason: null,
        inputMint,
        outputMint,
        inputSymbol: inToken.symbol,
        outputSymbol: outToken.symbol,
        inAmount: String(data.inAmount || parsedAmount.toString()),
        outAmount: String(data.outAmount),
        notionalUsd: Number((inUnits * inToken.usdPrice).toFixed(4)),
        priceImpactPct: Number(data.priceImpactPct || 0),
        slippageBps: Number(data.slippageBps ?? slippageBps),
        routePlan: Array.isArray(data.routePlan)
          ? data.routePlan.map((step) => ({
            amm: step && step.swapInfo ? step.swapInfo.label || step.swapInfo.ammKey : 'Jupiter',
            percent: step ? step.percent : 100
          }))
          : []
      };
    } catch (err) {
      return this.computeDeterministicFallbackQuote({
        inputMint,
        outputMint,
        amount: parsedAmount.toString(),
        slippageBps,
        reason: err && err.name === 'AbortError' ? `timeout-${timeoutMs}ms` : 'network-unreachable'
      });
    } finally {
      clearTimeout(timer);
    }
  }
}

module.exports = {
  SOLANA_NETWORKS,
  DEFAULT_JUPITER_QUOTE_URL,
  MEMO_PROGRAM_ID,
  TOKEN_REFERENCE_TABLE,
  validateRpcUrl,
  buildMemoProbeTransactionBase64,
  SolanaRpcClient
};
