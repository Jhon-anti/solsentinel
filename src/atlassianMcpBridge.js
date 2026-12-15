'use strict';

const fs = require('fs');
const path = require('path');
const {
  generateKeypair,
  verifyPayload,
  isValidSolanaAddress
} = require('./wallet');
const {
  SolanaRpcClient
} = require('./rpc');
const {
  RiskEngine,
  DEFAULT_POLICY,
  VERIFIED_SOLANA_MINTS
} = require('./riskEngine');
const {
  DEFAULT_STATE_PATH
} = require('./agent');

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const FORGE_MANIFEST_PATH = fs.existsSync(path.resolve(__dirname, '..', 'forge', 'manifest.yml'))
  ? path.resolve(__dirname, '..', 'forge', 'manifest.yml')
  : path.resolve(__dirname, '..', 'manifest.yml');

const TOOLS = [
  {
    name: 'audit_solana_treasury_policy',
    description: 'Evaluates a proposed Solana treasury swap or yield action against OOBE Protocol / Steve Capital guardrails (allocation %, slippage bps, mint whitelist, cooldown, and daily drawdown circuit breaker) and returns a signed risk verdict mapped to Atlassian Jira Ops severity.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        proposalId: { type: 'string', description: 'Unique proposal or Jira change key (e.g. TREAS-42)' },
        action: { type: 'string', description: 'Action type (SWAP, YIELD_DEPOSIT, REBALANCE, MULTIHOPPER_ROUTE)' },
        protocol: { type: 'string', description: 'Target Solana protocol adapter (jupiter, kamino, multihopper, orca, raydium)' },
        inputMint: { type: 'string', description: 'Solana input SPL mint address or verified symbol (SOL, USDC, USDT, mSOL, JitoSOL, bSOL)' },
        outputMint: { type: 'string', description: 'Solana output SPL mint address or verified symbol' },
        amountUsd: { type: 'number', description: 'Proposed notional trade value in USD' },
        slippageBps: { type: 'number', description: 'Quoted slippage tolerance in basis points (100 bps = 1%)' },
        treasuryNavUsd: { type: 'number', description: 'Optional treasury Net Asset Value in USD (defaults to 1000)' },
        dailyRealizedPnlUsd: { type: 'number', description: 'Optional realized daily PnL in USD to test drawdown breaker' }
      },
      required: ['inputMint', 'outputMint', 'amountUsd', 'slippageBps']
    },
    annotations: {
      title: 'Audit Solana Treasury Policy',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    x_atlassianForge: {
      actionKey: 'audit-solana-treasury-policy',
      actionVerb: 'GET'
    }
  },
  {
    name: 'verify_treasury_signature_and_audit_log',
    description: 'Cryptographically verifies Ed25519 Solana Base58 detached signatures and/or a full SHA-256 hash-chained policy audit ledger for Atlassian compliance evidence.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        payload: { type: ['string', 'object'], description: 'Signed string or JSON payload object (for single-signature verification)' },
        signature: { type: 'string', description: 'Base58 Ed25519 detached signature (64 bytes decoded)' },
        publicKey: { type: 'string', description: 'Solana Base58 Ed25519 public key of the signer' },
        auditLog: {
          type: 'array',
          description: 'Optional array of hash-chained SolSentinel audit entries to verify end-to-end',
          items: { type: 'object' }
        }
      }
    },
    annotations: {
      title: 'Verify Ed25519 Signature & Audit Chain',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    x_atlassianForge: {
      actionKey: 'verify-treasury-signature',
      actionVerb: 'GET'
    }
  },
  {
    name: 'create_jira_treasury_risk_ticket',
    description: 'Generates a structured Jira Cloud / JSM Ops Risk Audit issue payload (including Atlassian Document Format ADF body, priority, Teamwork Graph context, and remediation steps) for a SolSentinel guardrail alert or circuit-breaker event.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        projectKey: { type: 'string', description: 'Target Jira project key (e.g. OPS or TREAS)' },
        incidentTitle: { type: 'string', description: 'Short summary of the guardrail or treasury risk event' },
        violationCodes: {
          type: 'array',
          items: { type: 'string' },
          description: 'SolSentinel violation codes (e.g. ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER, ERR_EXCESSIVE_SLIPPAGE)'
        },
        agentPublicKey: { type: 'string', description: 'Solana Ed25519 agent pubkey' },
        drawdownPct: { type: 'number', description: 'Observed daily drawdown percentage' },
        linkedRunbookPageId: { type: 'string', description: 'Optional Confluence runbook page ID for Teamwork Graph linkage' }
      },
      required: ['projectKey', 'incidentTitle']
    },
    annotations: {
      title: 'Create Jira Treasury Risk Ticket Payload',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false
    },
    x_atlassianForge: {
      actionKey: 'create-jira-treasury-risk-ticket',
      actionVerb: 'POST'
    }
  },
  {
    name: 'generate_confluence_ops_audit_brief',
    description: 'Builds a Confluence Ops Risk Audit & Treasury Sign-Off brief in both Markdown and Atlassian Document Format (ADF) summarizing Arena XP, guardrail configuration, and verified Ed25519 audit telemetry.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        spaceKey: { type: 'string', description: 'Confluence target space key (e.g. SECOPS or TREASURY)' },
        releaseTag: { type: 'string', description: 'Release or epoch identifier (e.g. oobe-arena-epoch-12)' },
        includeLiveTelemetry: { type: 'boolean', description: 'Whether to merge persisted reports/agent-state.json telemetry' }
      },
      required: ['spaceKey']
    },
    annotations: {
      title: 'Generate Confluence Ops Audit Brief',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    x_atlassianForge: {
      actionKey: 'generate-confluence-ops-audit-brief',
      actionVerb: 'POST'
    }
  },
  {
    name: 'probe_solana_network_guard',
    description: 'Probes Solana RPC (devnet or mainnet-beta) validator health, solana-core version, slot, and optional wallet balance to compute a Jira Release / Treasury Gate readiness verdict.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        network: {
          type: 'string',
          enum: ['devnet', 'mainnet-beta', 'testnet'],
          description: 'Solana cluster to probe (defaults to devnet)'
        },
        walletAddress: {
          type: 'string',
          description: 'Optional Solana Base58 wallet address to inspect balance'
        },
        offlineMock: {
          type: 'boolean',
          description: 'If true, returns deterministic offline readiness check without outbound network request'
        }
      }
    },
    annotations: {
      title: 'Probe Solana Network Guard',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true
    },
    x_atlassianForge: {
      actionKey: 'probe-solana-network-guard',
      actionVerb: 'GET'
    }
  }
];

const RESOURCES = [
  {
    uri: 'solsentinel://policy/current',
    name: 'Active OOBE / Steve Capital Risk Policy',
    description: 'Default SolSentinel allocation, slippage, mint whitelist, cooldown, and circuit-breaker parameters.',
    mimeType: 'application/json'
  },
  {
    uri: 'solsentinel://forge/manifest',
    name: 'Atlassian Forge Codegeist 2026 Manifest',
    description: 'Canonical Atlassian Forge manifest.yml declaring rovo:mcp, rovo:agent, jira:projectPage, and 5 typed actions.',
    mimeType: 'text/yaml'
  },
  {
    uri: 'solsentinel://arena/telemetry',
    name: 'SolSentinel Arena Telemetry Snapshot',
    description: 'Latest Arena XP, NAV, circuit-breaker status, and signed audit ledger from agent-state.json.',
    mimeType: 'application/json'
  }
];

const PROMPTS = [
  {
    name: 'rovo_treasury_incident_triage',
    description: 'Guide Atlassian Rovo Agent to triage a Solana treasury guardrail violation, verify Ed25519 signatures, and draft a Jira Ops Risk ticket.',
    arguments: [
      { name: 'projectKey', description: 'Jira project key (e.g. OPS)', required: true },
      { name: 'violationCode', description: 'Violation code such as ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER', required: true }
    ]
  },
  {
    name: 'codegeist_release_guard_review',
    description: 'Run a pre-deployment Solana + Atlassian release gate check combining network health probe and Confluence audit brief generation.',
    arguments: [
      { name: 'spaceKey', description: 'Confluence space key (e.g. TREASURY)', required: true },
      { name: 'network', description: 'Solana cluster (devnet or mainnet-beta)', required: false }
    ]
  }
];

function buildAdfParagraph(text) {
  return {
    type: 'paragraph',
    content: [{ type: 'text', text: String(text) }]
  };
}

function buildAdfHeading(level, text) {
  return {
    type: 'heading',
    attrs: { level },
    content: [{ type: 'text', text: String(text) }]
  };
}

function buildAdfBulletList(items) {
  return {
    type: 'bulletList',
    content: items.map((item) => ({
      type: 'listItem',
      content: [buildAdfParagraph(item)]
    }))
  };
}

function readTelemetrySnapshot(statePath = DEFAULT_STATE_PATH) {
  try {
    if (fs.existsSync(statePath)) {
      return JSON.parse(fs.readFileSync(statePath, 'utf8'));
    }
  } catch {
    // ignore corrupt/unavailable state file
  }
  return null;
}

class AtlassianMcpBridge {
  /**
   * @param {{
   *   keypair?: ReturnType<typeof generateKeypair>,
   *   statePath?: string,
   *   rpcClientFactory?: Function
   * }} [options]
   */
  constructor(options = {}) {
    this.keypair = options.keypair || generateKeypair();
    this.statePath = options.statePath || DEFAULT_STATE_PATH;
    this.rpcClientFactory = options.rpcClientFactory || ((network) => new SolanaRpcClient({ network }));
    this.initialized = false;
  }

  async handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return {
        jsonrpc: '2.0',
        id: msg && msg.id !== undefined ? msg.id : null,
        error: {
          code: -32600,
          message: 'Invalid JSON-RPC 2.0 request'
        }
      };
    }

    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id') && msg.id !== undefined && msg.id !== null;
    const { id, method, params = {} } = msg;

    // Notifications must not receive a JSON-RPC response
    if (!hasId) {
      if (method === 'notifications/initialized') {
        this.initialized = true;
      }
      return null;
    }

    try {
      let result;

      if (method === 'initialize') {
        const requestedVersion = params && typeof params.protocolVersion === 'string'
          ? params.protocolVersion
          : SUPPORTED_PROTOCOL_VERSIONS[0];
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
          ? requestedVersion
          : SUPPORTED_PROTOCOL_VERSIONS[0];

        this.initialized = true;
        result = {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
            prompts: { listChanged: false }
          },
          serverInfo: {
            name: 'solsentinel-atlassian-mcp',
            title: 'SolSentinel Atlassian Rovo MCP Bridge (Codegeist 2026)',
            version: '1.0.0'
          },
          instructions: 'Use SolSentinel tools to evaluate OOBE / Steve Capital Solana treasury policies, verify Ed25519 audit proofs, generate Jira Ops Risk tickets, publish Confluence ADF audit briefs, and probe Solana Devnet/Mainnet readiness.'
        };
      } else if (method === 'ping') {
        result = {};
      } else if (method === 'tools/list') {
        result = { tools: TOOLS };
      } else if (method === 'tools/call') {
        result = await this._callTool(params);
      } else if (method === 'resources/list') {
        result = { resources: RESOURCES };
      } else if (method === 'resources/read') {
        result = this._readResource(params);
      } else if (method === 'prompts/list') {
        result = { prompts: PROMPTS };
      } else if (method === 'prompts/get') {
        result = this._getPrompt(params);
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32601,
            message: `Method not found: ${method}`
          }
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        result
      };
    } catch (err) {
      const code = err && typeof err.rpcCode === 'number' ? err.rpcCode : -32603;
      return {
        jsonrpc: '2.0',
        id,
        error: {
          code,
          message: err && err.message ? err.message : 'Internal server error'
        }
      };
    }
  }

  async _callTool(params) {
    if (!params || typeof params.name !== 'string') {
      const err = new Error('tools/call requires params.name');
      err.rpcCode = -32602;
      throw err;
    }

    const toolName = params.name;
    const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
    let payload;

    if (toolName === 'audit_solana_treasury_policy') {
      if (!args.inputMint || !args.outputMint || !Number.isFinite(Number(args.amountUsd)) || !Number.isFinite(Number(args.slippageBps))) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Invalid arguments: inputMint, outputMint, amountUsd, and slippageBps are required.' }]
        };
      }
      const nav = Number.isFinite(Number(args.treasuryNavUsd)) && Number(args.treasuryNavUsd) > 0
        ? Number(args.treasuryNavUsd)
        : 1000;
      const engine = new RiskEngine({ treasuryNavUsd: nav, keypair: this.keypair });
      if (Number.isFinite(Number(args.dailyRealizedPnlUsd)) && Number(args.dailyRealizedPnlUsd) !== 0) {
        engine.recordPnl(Number(args.dailyRealizedPnlUsd), 'mcp-policy-check');
      }

      const evaluation = engine.evaluateProposal({
        id: args.proposalId || 'MCP-AUDIT-1',
        action: args.action || 'SWAP',
        protocol: args.protocol || 'jupiter',
        inputMint: String(args.inputMint),
        outputMint: String(args.outputMint),
        amountUsd: Number(args.amountUsd),
        slippageBps: Number(args.slippageBps)
      });

      const opsSeverity = evaluation.approved
        ? 'NONE'
        : (evaluation.violationCodes.includes('ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER') || evaluation.violationCodes.includes('ERR_UNAUTHORIZED_MINT')
          ? 'P0_CRITICAL'
          : 'P1_HIGH');

      payload = {
        tool: toolName,
        rovoVerdict: evaluation.approved ? 'APPROVE_EXECUTION' : 'BLOCK_AND_ESCALATE',
        atlassianOpsSeverity: opsSeverity,
        approved: evaluation.approved,
        violationCodes: evaluation.violationCodes,
        violations: evaluation.violations,
        allocationPct: evaluation.allocationPct,
        slippageBps: evaluation.slippageBps,
        xpAwarded: evaluation.xpAwarded,
        circuitBreakerTripped: evaluation.circuitBreakerTripped,
        auditEntry: evaluation.auditEntry
      };
    } else if (toolName === 'verify_treasury_signature_and_audit_log') {
      let signatureCheck = null;
      if (args.payload !== undefined && args.signature && args.publicKey) {
        signatureCheck = {
          publicKey: String(args.publicKey),
          valid: verifyPayload(args.payload, String(args.signature), String(args.publicKey))
        };
      }

      let chainCheck = null;
      if (Array.isArray(args.auditLog)) {
        const verifier = new RiskEngine({ keypair: this.keypair });
        chainCheck = verifier.verifyAuditLog(args.auditLog);
      }

      if (!signatureCheck && !chainCheck) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Supply either (payload, signature, publicKey) or auditLog[] to verify.' }]
        };
      }

      const allValid = (signatureCheck ? signatureCheck.valid : true) && (chainCheck ? chainCheck.valid : true);
      payload = {
        tool: toolName,
        cryptographicSeal: allValid ? 'VERIFIED_ED25519' : 'VERIFICATION_FAILED',
        signatureCheck,
        chainCheck
      };
    } else if (toolName === 'create_jira_treasury_risk_ticket') {
      if (!args.projectKey || !args.incidentTitle) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Invalid arguments: projectKey and incidentTitle are required.' }]
        };
      }

      const codes = Array.isArray(args.violationCodes) ? args.violationCodes : ['ERR_POLICY_REVIEW'];
      const isCritical = codes.includes('ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER') || codes.includes('ERR_UNAUTHORIZED_MINT');
      const priority = isCritical ? 'Highest' : 'High';
      const summary = `[SolSentinel Guard] ${String(args.incidentTitle).slice(0, 180)}`;
      const drawdownText = Number.isFinite(Number(args.drawdownPct))
        ? `${Number(args.drawdownPct).toFixed(2)}%`
        : 'N/A';

      const adfDescription = {
        version: 1,
        type: 'doc',
        content: [
          buildAdfHeading(2, 'Automated Solana Treasury Risk Alert'),
          buildAdfParagraph(`SolSentinel blocked or flagged an autonomous capital operation on behalf of agent ${args.agentPublicKey || this.keypair.publicKey}.`),
          buildAdfBulletList([
            `Triggered Invariant Codes: ${codes.join(', ')}`,
            `Observed Daily Drawdown: ${drawdownText}`,
            `Jira Ops Priority: ${priority}`,
            `Linked Confluence Runbook: ${args.linkedRunbookPageId || 'Pending operator attachment'}`
          ]),
          buildAdfHeading(3, 'Required Operator Remediation Steps'),
          buildAdfBulletList([
            'Inspect Ed25519 signed audit entry hash in SolSentinel Arena Telemetry.',
            'Confirm whether market volatility or unverified SPL mint injection caused the trigger.',
            'Execute manual circuit-breaker reset only after treasury reconciliation.'
          ])
        ]
      };

      payload = {
        tool: toolName,
        forgeAction: 'create-jira-treasury-risk-ticket',
        jiraIssuePayload: {
          fields: {
            project: { key: String(args.projectKey).toUpperCase() },
            issuetype: { name: 'Incident' },
            summary,
            priority: { name: priority },
            labels: ['solsentinel', 'oobe-protocol', 'treasury-guard', ...codes.map((c) => c.toLowerCase())],
            description: adfDescription
          }
        },
        teamworkGraphLinks: args.linkedRunbookPageId
          ? [{ relation: 'HAS_RUNBOOK', targetConfluencePageId: String(args.linkedRunbookPageId) }]
          : []
      };
    } else if (toolName === 'generate_confluence_ops_audit_brief') {
      if (!args.spaceKey) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Invalid argument: spaceKey is required.' }]
        };
      }

      const spaceKey = String(args.spaceKey).toUpperCase();
      const releaseTag = String(args.releaseTag || 'oobe-arena-epoch-current');
      const snapshot = args.includeLiveTelemetry !== false ? readTelemetrySnapshot(this.statePath) : null;
      const riskState = snapshot && snapshot.riskState ? snapshot.riskState : null;
      const navUsd = riskState ? riskState.treasuryNavUsd : 1000;
      const arenaXp = riskState ? riskState.arenaXp : 0;
      const breaker = riskState && riskState.circuitBreakerTripped ? 'TRIPPED' : 'ARMED';
      const approvedCount = riskState ? riskState.approvedCount : 0;
      const rejectedCount = riskState ? riskState.rejectedCount : 0;
      const agentPub = (riskState && riskState.agentPublicKey) || this.keypair.publicKey;

      const title = `SolSentinel Treasury Risk Audit Brief — ${releaseTag}`;
      const markdown = [
        `# ${title}`,
        '',
        `- **Confluence Space:** \`${spaceKey}\``,
        `- **Agent Ed25519 Pubkey:** \`${agentPub}\``,
        `- **Circuit Breaker State:** **${breaker}**`,
        `- **Treasury NAV:** $${Number(navUsd).toFixed(2)} USD`,
        `- **Verified Arena XP:** ${arenaXp} XP`,
        `- **Evaluations:** ${approvedCount} approved / ${rejectedCount} blocked by guardrails`,
        '',
        '## Enforced OOBE / Steve Capital Policy Limits',
        `- Max Trade Allocation: ${DEFAULT_POLICY.maxTradeAllocationPct}% NAV`,
        `- Daily Drawdown Circuit Breaker: ${DEFAULT_POLICY.dailyDrawdownCircuitBreakerPct}%`,
        `- Max Slippage: ${DEFAULT_POLICY.maxSlippageBps} bps`,
        `- Cooldown Window: ${DEFAULT_POLICY.cooldownSeconds}s`
      ].join('\n');

      const adf = {
        version: 1,
        type: 'doc',
        content: [
          buildAdfHeading(1, title),
          buildAdfParagraph(`Automated Atlassian Codegeist 2026 Treasury Audit generated for space ${spaceKey}.`),
          buildAdfBulletList([
            `Agent Identity (Ed25519): ${agentPub}`,
            `Circuit Breaker State: ${breaker}`,
            `Treasury NAV: $${Number(navUsd).toFixed(2)} USD`,
            `Arena XP: ${arenaXp} XP (${approvedCount} approved / ${rejectedCount} blocked)`,
            `Policy Limits: <= ${DEFAULT_POLICY.maxTradeAllocationPct}% allocation, <= ${DEFAULT_POLICY.maxSlippageBps} bps slippage, <= ${DEFAULT_POLICY.dailyDrawdownCircuitBreakerPct}% daily drawdown`
          ])
        ]
      };

      payload = {
        tool: toolName,
        spaceKey,
        releaseTag,
        title,
        markdown,
        confluenceAdf: adf
      };
    } else if (toolName === 'probe_solana_network_guard') {
      const network = args.network || 'devnet';
      if (args.walletAddress && !isValidSolanaAddress(String(args.walletAddress))) {
        return {
          isError: true,
          content: [{ type: 'text', text: `Invalid Solana walletAddress: "${args.walletAddress}"` }]
        };
      }

      if (args.offlineMock) {
        payload = {
          tool: toolName,
          network,
          reachable: false,
          mode: 'offline-mock',
          releaseGateVerdict: 'HOLD_TREASURY_OPS_OFFLINE',
          health: { ok: false, health: 'offline-mock' },
          verifiedMintsCount: Object.keys(VERIFIED_SOLANA_MINTS).length
        };
      } else {
        const rpc = this.rpcClientFactory(network);
        const health = await rpc.getHealth();
        const version = await rpc.getVersion();
        const slot = await rpc.getSlot();
        const balance = args.walletAddress ? await rpc.getBalance(String(args.walletAddress)) : null;
        const gateReady = Boolean(health.ok && version.ok);

        payload = {
          tool: toolName,
          network,
          endpoint: rpc.endpoint,
          reachable: Boolean(health.ok || version.ok || slot.ok),
          releaseGateVerdict: gateReady ? 'SHIP_CONFIDENTLY' : 'HOLD_TREASURY_OPS',
          health,
          version,
          slot,
          balance
        };
      }
    } else {
      const err = new Error(`Unknown MCP tool: ${toolName}`);
      err.rpcCode = -32602;
      throw err;
    }

    return {
      content: [
        {
          type: 'text',
          text: JSON.stringify(payload, null, 2)
        }
      ],
      structuredContent: payload,
      isError: false
    };
  }

  _readResource(params) {
    const uri = params && params.uri ? String(params.uri) : '';
    if (uri === 'solsentinel://policy/current') {
      return {
        contents: [
          {
            uri,
            mimeType: 'application/json',
            text: JSON.stringify({ policy: DEFAULT_POLICY, verifiedMints: VERIFIED_SOLANA_MINTS }, null, 2)
          }
        ]
      };
    }
    if (uri === 'solsentinel://forge/manifest') {
      const manifestText = fs.existsSync(FORGE_MANIFEST_PATH)
        ? fs.readFileSync(FORGE_MANIFEST_PATH, 'utf8')
        : 'modules:\n  rovo:mcp:\n    - key: solsentinel-mcp-server\n';
      return {
        contents: [
          {
            uri,
            mimeType: 'text/yaml',
            text: manifestText
          }
        ]
      };
    }
    if (uri === 'solsentinel://arena/telemetry') {
      const snapshot = readTelemetrySnapshot(this.statePath) || { message: 'No persisted telemetry snapshot yet; run solsentinel --simulate' };
      return {
        contents: [
          {
            uri,
            mimeType: 'application/json',
            text: JSON.stringify(snapshot, null, 2)
          }
        ]
      };
    }

    const err = new Error(`Resource not found: ${uri}`);
    err.rpcCode = -32002;
    throw err;
  }

  _getPrompt(params) {
    const name = params && params.name ? String(params.name) : '';
    const args = params && params.arguments ? params.arguments : {};

    if (name === 'rovo_treasury_incident_triage') {
      const projectKey = args.projectKey || 'OPS';
      const violationCode = args.violationCode || 'ERR_DAILY_DRAWDOWN_CIRCUIT_BREAKER';
      return {
        description: 'Rovo Agent triage workflow for SolSentinel Solana treasury alerts.',
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: `Triage Solana guardrail alert ${violationCode} for Jira project ${projectKey}. Call verify_treasury_signature_and_audit_log first, then generate a Jira risk ticket using create_jira_treasury_risk_ticket.`
            }
          }
        ]
      };
    }

    if (name === 'codegeist_release_guard_review') {
      const spaceKey = args.spaceKey || 'TREASURY';
      const network = args.network || 'devnet';
      return {
        description: 'Pre-release Solana & Atlassian audit workflow.',
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: `Probe Solana ${network} via probe_solana_network_guard and publish a Confluence Ops Audit Brief into space ${spaceKey} via generate_confluence_ops_audit_brief.`
            }
          }
        ]
      };
    }

    const err = new Error(`Prompt not found: ${name}`);
    err.rpcCode = -32602;
    throw err;
  }
}

/**
 * Start a real stdio JSON-RPC 2.0 MCP server compatible with both standard NDJSON
 * (line-delimited JSON) and Content-Length header framing.
 * Logs diagnostics strictly to stderr so stdout remains clean JSON-RPC.
 */
function startStdioServer(options = {}) {
  const input = options.input || process.stdin;
  const output = options.output || process.stdout;
  const errOut = options.errOut || process.stderr;
  const server = new AtlassianMcpBridge(options);

  let rawBuffer = Buffer.alloc(0);
  let processing = Promise.resolve();

  function writeFramedResponse(responseObj, useContentLength) {
    const json = JSON.stringify(responseObj);
    if (useContentLength) {
      const len = Buffer.byteLength(json, 'utf8');
      output.write(`Content-Length: ${len}\r\n\r\n${json}`);
    } else {
      output.write(`${json}\n`);
    }
  }

  function enqueueJsonMessage(jsonStr, useContentLength) {
    processing = processing.then(async () => {
      let msg;
      try {
        msg = JSON.parse(jsonStr);
      } catch {
        writeFramedResponse({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error: malformed JSON' }
        }, useContentLength);
        return;
      }

      const response = await server.handleMessage(msg);
      if (response !== null) {
        writeFramedResponse(response, useContentLength);
      }
    }).catch((err) => {
      errOut.write(`[SolSentinel MCP Error] ${err && err.stack ? err.stack : err}\n`);
    });
  }

  function drainBuffer() {
    while (rawBuffer.length > 0) {
      // Skip leading whitespace/newlines cleanly
      let offset = 0;
      while (offset < rawBuffer.length && (rawBuffer[offset] === 0x0d || rawBuffer[offset] === 0x0a || rawBuffer[offset] === 0x20 || rawBuffer[offset] === 0x09)) {
        offset += 1;
      }
      if (offset > 0) {
        rawBuffer = rawBuffer.subarray(offset);
      }
      if (rawBuffer.length === 0) break;

      const preview = rawBuffer.subarray(0, 32).toString('utf8');
      if (/^Content-Length:/i.test(preview)) {
        const headerEndCrlf = rawBuffer.indexOf('\r\n\r\n');
        const headerEndLf = rawBuffer.indexOf('\n\n');
        const useCrlf = headerEndCrlf !== -1 && (headerEndLf === -1 || headerEndCrlf < headerEndLf);
        const headerEnd = useCrlf ? headerEndCrlf : headerEndLf;
        const sepLen = useCrlf ? 4 : 2;
        if (headerEnd === -1) break;

        const headerText = rawBuffer.subarray(0, headerEnd).toString('utf8');
        const match = headerText.match(/Content-Length:\s*(\d+)/i);
        if (!match) {
          rawBuffer = rawBuffer.subarray(headerEnd + sepLen);
          continue;
        }
        const contentLen = Number(match[1]);
        const totalNeeded = headerEnd + sepLen + contentLen;
        if (rawBuffer.length < totalNeeded) break;

        const body = rawBuffer.subarray(headerEnd + sepLen, totalNeeded).toString('utf8');
        rawBuffer = rawBuffer.subarray(totalNeeded);
        enqueueJsonMessage(body, true);
      } else {
        const nlIndex = rawBuffer.indexOf('\n');
        if (nlIndex === -1) break;
        const line = rawBuffer.subarray(0, nlIndex).toString('utf8').trim();
        rawBuffer = rawBuffer.subarray(nlIndex + 1);
        if (line.length > 0) {
          enqueueJsonMessage(line, false);
        }
      }
    }
  }

  input.on('data', (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    rawBuffer = Buffer.concat([rawBuffer, bufChunk]);
    drainBuffer();
  });

  input.on('end', () => {
    const trailing = rawBuffer.toString('utf8').trim();
    if (trailing.length > 0 && trailing.startsWith('{')) {
      rawBuffer = Buffer.alloc(0);
      enqueueJsonMessage(trailing, false);
    }
  });

  return server;
}

if (require.main === module) {
  startStdioServer();
}

module.exports = {
  SUPPORTED_PROTOCOL_VERSIONS,
  FORGE_MANIFEST_PATH,
  TOOLS,
  RESOURCES,
  PROMPTS,
  AtlassianMcpBridge,
  startStdioServer
};
