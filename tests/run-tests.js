'use strict';

const assert = require('assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const {
  toBase58,
  fromBase58,
  isValidSolanaAddress,
  generateKeypair,
  keypairFromSecretKey,
  signPayload,
  verifyPayload
} = require('../src/wallet');
const {
  validateRpcUrl,
  SolanaRpcClient,
  buildMemoProbeTransactionBase64
} = require('../src/rpc');
const {
  RiskEngine,
  VERIFIED_SOLANA_MINTS
} = require('../src/riskEngine');
const {
  SolSentinelAgent,
  renderArenaReportHtml
} = require('../src/agent');
const {
  AtlassianMcpBridge
} = require('../src/atlassianMcpBridge');

const results = [];

async function test(name, fn) {
  const started = Date.now();
  try {
    await fn();
    const ms = Date.now() - started;
    results.push({ name, ok: true, ms });
    process.stdout.write(`  PASS  ${name} (${ms}ms)\n`);
  } catch (err) {
    const ms = Date.now() - started;
    results.push({ name, ok: false, ms, err });
    process.stdout.write(`  FAIL  ${name} (${ms}ms)\n        ${err && err.stack ? err.stack : err}\n`);
  }
}

async function run() {
  process.stdout.write('\nSolSentinel v1.0.0 Test Suite\n========================================\n');

  await test('Wallet: Base58 encode/decode roundtrip with leading zero bytes & error checks', () => {
    assert.equal(toBase58(Buffer.alloc(0)), '');
    assert.deepEqual(fromBase58(''), Buffer.alloc(0));

    const leadingZeros = Buffer.from([0, 0, 1, 2, 3, 255, 16]);
    const b58 = toBase58(leadingZeros);
    assert.ok(b58.startsWith('11'));
    assert.deepEqual(fromBase58(b58), leadingZeros);

    assert.throws(() => fromBase58('0OIl_invalid'), /Invalid Base58 character/);
  });

  await test('Wallet: Ed25519 Solana keypair generation, deterministic seed & CLI roundtrip', () => {
    const kp1 = generateKeypair();
    assert.equal(kp1.publicKeyBytes.length, 32);
    assert.equal(kp1.secretKeyBytes.length, 64);
    assert.equal(isValidSolanaAddress(kp1.publicKey), true);
    assert.equal(isValidSolanaAddress('not-a-valid-solana-address'), false);

    const cliArr = kp1.toSolanaCliArray();
    assert.equal(cliArr.length, 64);
    const restored = keypairFromSecretKey(cliArr);
    assert.equal(restored.publicKey, kp1.publicKey);
    assert.equal(restored.secretKeyBase58, kp1.secretKeyBase58);

    const seed = Buffer.alloc(32, 7);
    const detA = generateKeypair(seed);
    const detB = generateKeypair(seed);
    assert.equal(detA.publicKey, detB.publicKey);
  });

  await test('Wallet: Detached Ed25519 signPayload & verifyPayload (canonical JSON + tamper rejection)', () => {
    const kp = generateKeypair();
    const otherKp = generateKeypair();

    const sigStr = signPayload('OOBE-Steve-Capital-Mandate', kp);
    assert.equal(fromBase58(sigStr).length, 64);
    assert.equal(verifyPayload('OOBE-Steve-Capital-Mandate', sigStr, kp.publicKey), true);
    assert.equal(verifyPayload('OOBE-Steve-Capital-Mandate-TAMPERED', sigStr, kp.publicKey), false);
    assert.equal(verifyPayload('OOBE-Steve-Capital-Mandate', sigStr, otherKp.publicKey), false);
    assert.equal(verifyPayload('OOBE-Steve-Capital-Mandate', 'badSig', kp.publicKey), false);

    // Canonical object key order invariance
    const objSig = signPayload({ b: 2, a: { y: 9, x: 1 } }, kp);
    assert.equal(verifyPayload({ a: { x: 1, y: 9 }, b: 2 }, objSig, kp.publicKey), true);
  });

  await test('RiskEngine: Policy approvals, guardrail rejections & daily drawdown circuit-breaker', () => {
    const engine = new RiskEngine({
      treasuryNavUsd: 1000,
      policy: {
        maxTradeAllocationPct: 15,
        dailyDrawdownCircuitBreakerPct: 5,
        maxSlippageBps: 50,
        cooldownSeconds: 30
      }
    });

    const t0 = 1_765_800_000_000;

    // 1. Compliant trade
    const okRes = engine.evaluateProposal({
      id: 'T-01',
      action: 'SWAP',
      protocol: 'jupiter',
      inputMint: VERIFIED_SOLANA_MINTS.USDC,
      outputMint: VERIFIED_SOLANA_MINTS.SOL,
      amountUsd: 120,
      slippageBps: 25,
      timestampMs: t0
    });
    assert.equal(okRes.approved, true);
    assert.ok(okRes.xpAwarded > 100);

    // 2. Cooldown violation (+5s)
    const cooldownRes = engine.evaluateProposal({
      id: 'T-02',
      action: 'SWAP',
      protocol: 'jupiter',
      inputMint: VERIFIED_SOLANA_MINTS.USDC,
      outputMint: VERIFIED_SOLANA_MINTS.SOL,
      amountUsd: 50,
      slippageBps: 10,
      timestampMs: t0 + 5000
    });
    assert.equal(cooldownRes.approved, false);
    assert.ok(cooldownRes.violationCodes.includes('ERR_COOLDOWN_ACTIVE'));

    // 3. Oversized allocation (>15%)
    const sizeRes = engine.evaluateProposal({
      id: 'T-03',
      action: 'SWAP',
      protocol: 'jupiter',
      inputMint: VERIFIED_SOLANA_MINTS.USDC,
      outputMint: VERIFIED_SOLANA_MINTS.SOL,
      amountUsd: 260,
      slippageBps: 15,
      timestampMs: t0 + 40000
    });
    assert.equal(sizeRes.approved, false);
    assert.ok(sizeRes.violationCodes.includes('ERR_OVERSIZED_ALLOCATION'));

    // 4. Excessive slippage (>50 bps)
    const slipRes = engine.evaluateProposal({
      id: 'T-04',
      action: 'SWAP',
      protocol: 'orca',
      inputMint: VERIFIED_SOLANA_MINTS.SOL,
      outputMint: VERIFIED_SOLANA_MINTS.JitoSOL,
      amountUsd: 80,
      slippageBps: 140,
      timestampMs: t0 + 80000
    });
    assert.equal(slipRes.approved, false);
    assert.ok(slipRes.violationCodes.includes('ERR_EXCESSIVE_SLIPPAGE'));

    // 5. Unauthorized mint
    const mintRes = engine.evaluateProposal({
      id: 'T-05',
      action: 'SWAP',
      protocol: 'jupiter',
      inputMint: VERIFIED_SOLANA_MINTS.USDC,
      outputMint: 'So11111111111111111111111111111111111111119',
      amountUsd: 50,
      slippageBps: 15,
      timestampMs: t0 + 120000
    });
    assert.equal(mintRes.approved, false);
    assert.ok(mintRes.violationCodes.includes('ERR_UNAUTHORIZED_MINT'));

    // 6. Daily drawdown circuit-breaker trip (-$55 = 5.5% > 5%)
    const pnl = engine.recordPnl(-55, 'simulated-drawdown', t0 + 150000);
    assert.equal(pnl.circuitBreakerTripped, true);
    assert.equal(pnl.breakerTriggeredNow, true);

    const blockedAfterTrip = engine.evaluateProposal({
      id: 'T-06',
      action: 'SWAP',
      protocol: 'jupiter',
      inputMint: VERIFIED_SOLANA_MINTS.USDC,
      outputMint: VERIFIED_SOLANA_MINTS.SOL,
      amountUsd: 50,
      slippageBps: 10,
      timestampMs: t0 + 200000
    });
    assert.equal(blockedAfterTrip.approved, false);
    assert.ok(blockedAfterTrip.violationCodes.includes('ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER'));

    // 7. Signed audit log integrity + tamper detection
    const verification = engine.verifyAuditLog();
    assert.equal(verification.valid, true);
    assert.equal(verification.verifiedEntries, engine.auditLog.length);

    const tampered = JSON.parse(JSON.stringify(engine.auditLog));
    tampered[0].payload.amountUsd = 999999;
    assert.equal(engine.verifyAuditLog(tampered).valid, false);
  });

  await test('RPC Security: SSRF guard blocks private/loopback/metadata/non-HTTPS URLs & Jupiter offline fallback works', async () => {
    const blockedUrls = [
      'http://api.devnet.solana.com',
      'http://127.0.0.1:8899',
      'https://localhost:8899',
      'https://169.254.169.254/latest/meta-data/',
      'https://10.0.0.1/rpc',
      'https://172.16.5.4/rpc',
      'https://192.168.1.10/rpc',
      'https://user:secret@api.devnet.solana.com',
      'https://[::1]:8899'
    ];
    for (const bad of blockedUrls) {
      assert.throws(() => validateRpcUrl(bad), /SSRF Guard/);
    }
    assert.equal(validateRpcUrl('https://api.devnet.solana.com'), 'https://api.devnet.solana.com/');

    const offlineClient = new SolanaRpcClient({
      network: 'devnet',
      fetchImpl: async () => {
        throw new Error('Simulated airgapped ECONNREFUSED');
      }
    });

    const quote = await offlineClient.getJupiterQuote({
      inputMint: VERIFIED_SOLANA_MINTS.USDC,
      outputMint: VERIFIED_SOLANA_MINTS.SOL,
      amount: 100_000_000,
      slippageBps: 40
    });
    assert.equal(quote.ok, true);
    assert.equal(quote.source, 'deterministic-offline-fallback');
    assert.ok(BigInt(quote.outAmount) > 0n);
  });

  await test('Agent Simulation & Accessible HTML Report: Generates WCAG 2.2 AA report with XSS escaping', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'solsentinel-test-'));
    try {
      const agent = new SolSentinelAgent({
        keypairPath: path.join(tmpDir, 'keypair.json'),
        statePath: path.join(tmpDir, 'state.json'),
        persist: true
      });

      const sim = await agent.runSimulation({ preferOfflineQuotes: true });
      assert.equal(sim.scenariosRun, 8);
      assert.equal(sim.scenariosMatched, 8);
      assert.equal(sim.allMatched, true);
      assert.equal(sim.status.telemetry.circuitBreakerTripped, true);
      assert.equal(sim.status.auditVerification.valid, true);

      const reportOut = path.join(tmpDir, 'arena-report.html');
      const exported = agent.exportArenaReport(reportOut);
      assert.equal(fs.existsSync(exported.outputPath), true);

      const html = fs.readFileSync(reportOut, 'utf8');
      const h1Matches = html.match(/<h1[\s>]/g) || [];
      assert.equal(h1Matches.length, 1, 'Expected single <h1> landmark');
      assert.ok(html.includes('<main id="main-content"'));
      assert.ok(html.includes('<nav class="section-nav"'));
      assert.ok(html.includes('<label for="audit-search-input"'));
      assert.ok(html.includes(':focus-visible'));
      assert.ok(html.includes('min-height: 44px'));
      assert.equal(/tailwindcss|@tailwind/i.test(html), false, 'Must not contain TailwindCSS');

      // Verify strict HTML escaping against XSS payloads
      const xssHtml = renderArenaReportHtml({
        status: sim.status,
        auditLog: [{
          seq: 1,
          prevHash: '0'.repeat(64),
          entryHash: 'a'.repeat(64),
          signer: agent.keypair.publicKey,
          signature: 'sig',
          payload: {
            proposalId: '<script>alert("xss")</script>',
            action: 'SWAP',
            protocol: 'jupiter',
            pair: 'USDC/SOL',
            verdict: 'REJECTED',
            violations: [{ code: 'ERR_TEST', message: '<img src=x onerror=alert(1)>' }]
          }
        }]
      });
      assert.equal(xssHtml.includes('<script>alert("xss")</script>'), false);
      assert.equal(xssHtml.includes('<img src=x onerror=alert(1)>'), false);
      assert.ok(xssHtml.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('Live Solana Devnet JSON-RPC Probe: getHealth, getVersion & Memo simulation (graceful rate-limit/offline handling)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'solsentinel-probe-'));
    try {
      const agent = new SolSentinelAgent({
        network: 'devnet',
        persist: false
      });

      const probe = await agent.runDevnetProbe({ preferOfflineQuotes: true });
      assert.equal(probe.network, 'devnet');
      assert.ok(probe.health && typeof probe.health.health === 'string');
      assert.ok(probe.version && 'ok' in probe.version);

      if (probe.reachable) {
        assert.equal(probe.health.ok, true);
        assert.equal(probe.health.health, 'ok');
        assert.equal(probe.version.ok, true);
        assert.ok(probe.version.version && probe.version.version['solana-core']);
        assert.ok(probe.blockhash.ok && probe.blockhash.blockhash);
        assert.equal(probe.simulation.simulated, true);
      } else {
        // Rate-limited or airgapped sandbox — verify clean structured failure without throwing
        assert.equal(typeof probe.health.error, 'string');
      }

      // Also verify pure-Node Memo binary transaction builder deterministically
      const kp = generateKeypair(Buffer.alloc(32, 3));
      const { base64Tx, signatureBase58 } = buildMemoProbeTransactionBase64(
        kp,
        kp.publicKey,
        'SolSentinel Unit Probe'
      );
      assert.ok(Buffer.from(base64Tx, 'base64').length > 100);
      assert.equal(fromBase58(signatureBase58).length, 64);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('Atlassian MCP Bridge (In-Process): initialize, tools/list, tools/call, resources & prompts', async () => {
    const bridge = new AtlassianMcpBridge();

    const initRes = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-06-18', clientInfo: { name: 'test-client', version: '1.0' } }
    });
    assert.equal(initRes.result.protocolVersion, '2025-06-18');
    assert.equal(initRes.result.serverInfo.name, 'solsentinel-atlassian-mcp');

    const listRes = await bridge.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const toolNames = listRes.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes('audit_solana_treasury_policy'));
    assert.ok(toolNames.includes('verify_treasury_signature_and_audit_log'));
    assert.ok(toolNames.includes('create_jira_treasury_risk_ticket'));
    assert.ok(toolNames.includes('generate_confluence_ops_audit_brief'));
    assert.ok(toolNames.includes('probe_solana_network_guard'));

    // Approve call
    const approveCall = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'audit_solana_treasury_policy',
        arguments: {
          proposalId: 'TREAS-101',
          protocol: 'kamino',
          inputMint: 'USDC',
          outputMint: 'SOL',
          amountUsd: 100,
          slippageBps: 20
        }
      }
    });
    assert.equal(approveCall.result.isError, false);
    assert.equal(approveCall.result.structuredContent.approved, true);
    assert.equal(approveCall.result.structuredContent.rovoVerdict, 'APPROVE_EXECUTION');

    // Reject call (oversized + high slippage)
    const rejectCall = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'audit_solana_treasury_policy',
        arguments: {
          proposalId: 'TREAS-102',
          protocol: 'jupiter',
          inputMint: 'USDC',
          outputMint: 'SOL',
          amountUsd: 500,
          slippageBps: 200
        }
      }
    });
    assert.equal(rejectCall.result.structuredContent.approved, false);
    assert.equal(rejectCall.result.structuredContent.atlassianOpsSeverity, 'P1_HIGH');

    // Verify signed audit entry returned above
    const verifyCall = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'verify_treasury_signature_and_audit_log',
        arguments: {
          auditLog: [approveCall.result.structuredContent.auditEntry]
        }
      }
    });
    assert.equal(verifyCall.result.structuredContent.cryptographicSeal, 'VERIFIED_ED25519');

    // Create Jira ticket payload
    const jiraCall = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'create_jira_treasury_risk_ticket',
        arguments: {
          projectKey: 'OPS',
          incidentTitle: 'Daily drawdown 5.5% triggered circuit breaker',
          violationCodes: ['ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER'],
          drawdownPct: 5.5,
          linkedRunbookPageId: '987654'
        }
      }
    });
    assert.equal(jiraCall.result.structuredContent.jiraIssuePayload.fields.project.key, 'OPS');
    assert.equal(jiraCall.result.structuredContent.jiraIssuePayload.fields.priority.name, 'Highest');
    assert.equal(jiraCall.result.structuredContent.jiraIssuePayload.fields.description.type, 'doc');

    // Generate Confluence ADF brief
    const confCall = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: {
        name: 'generate_confluence_ops_audit_brief',
        arguments: { spaceKey: 'TREASURY', releaseTag: 'epoch-2026-12', includeLiveTelemetry: false }
      }
    });
    assert.equal(confCall.result.structuredContent.spaceKey, 'TREASURY');
    assert.equal(confCall.result.structuredContent.confluenceAdf.type, 'doc');

    // Probe offline mock guard
    const probeCall = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: {
        name: 'probe_solana_network_guard',
        arguments: { network: 'devnet', offlineMock: true }
      }
    });
    assert.equal(probeCall.result.structuredContent.releaseGateVerdict, 'HOLD_TREASURY_OPS_OFFLINE');

    // Resources & Prompts
    const resList = await bridge.handleMessage({ jsonrpc: '2.0', id: 9, method: 'resources/list' });
    assert.equal(resList.result.resources.length, 3);
    const resRead = await bridge.handleMessage({
      jsonrpc: '2.0',
      id: 10,
      method: 'resources/read',
      params: { uri: 'solsentinel://forge/manifest' }
    });
    assert.ok(resRead.result.contents[0].text.includes('rovo:mcp:'));

    const promptList = await bridge.handleMessage({ jsonrpc: '2.0', id: 11, method: 'prompts/list' });
    assert.equal(promptList.result.prompts.length, 2);
  });

  await test('Atlassian MCP Bridge (Real Stdio Subprocess): NDJSON initialize, tools/list & tools/call over pipes', async () => {
    const serverPath = path.resolve(__dirname, '../src/atlassianMcpBridge.js');
    const child = spawn(process.execPath, [serverPath], {
      stdio: ['pipe', 'pipe', 'pipe']
    });

    const responses = [];
    let stdoutBuf = '';
    let stderrBuf = '';

    child.stderr.on('data', (d) => {
      stderrBuf += d.toString('utf8');
    });

    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`Stdio MCP subprocess timed out; stderr=${stderrBuf}`));
      }, 6000);

      child.stdout.on('data', (chunk) => {
        stdoutBuf += chunk.toString('utf8');
        const lines = stdoutBuf.split('\n');
        stdoutBuf = lines.pop();
        for (const line of lines) {
          if (line.trim()) {
            responses.push(JSON.parse(line));
          }
        }
        if (responses.length >= 3) {
          child.stdin.end();
        }
      });

      child.on('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });

      child.on('close', (code) => {
        clearTimeout(timer);
        if (code !== 0) {
          reject(new Error(`MCP subprocess exited with code ${code}; stderr=${stderrBuf}`));
          return;
        }
        resolve();
      });

      const msgs = [
        { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
        { jsonrpc: '2.0', method: 'notifications/initialized' },
        { jsonrpc: '2.0', id: 2, method: 'tools/list' },
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'audit_solana_treasury_policy',
            arguments: {
              inputMint: 'USDC',
              outputMint: 'SOL',
              amountUsd: 110,
              slippageBps: 15
            }
          }
        }
      ];

      for (const m of msgs) {
        child.stdin.write(`${JSON.stringify(m)}\n`);
      }
    });

    assert.equal(responses.length, 3);
    assert.equal(responses[0].id, 1);
    assert.equal(responses[0].result.serverInfo.name, 'solsentinel-atlassian-mcp');
    assert.equal(responses[1].id, 2);
    assert.equal(responses[1].result.tools.length, 5);
    assert.equal(responses[2].id, 3);
    assert.equal(responses[2].result.structuredContent.approved, true);
    assert.equal(stderrBuf, '');
  });

  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  process.stdout.write(`========================================\nSummary: ${passed}/${results.length} passed, ${failed} failed\n\n`);
  if (failed > 0) {
    process.exit(1);
  }
}

run().catch((err) => {
  process.stderr.write(`Fatal test runner error: ${err && err.stack ? err.stack : err}\n`);
  process.exit(1);
});
