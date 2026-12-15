'use strict';

const { AtlassianMcpBridge } = require('./src/atlassianMcpBridge');

const bridge = new AtlassianMcpBridge();

async function invokeAction(toolName, args) {
  const res = await bridge.handleMessage({
    jsonrpc: '2.0',
    id: `forge-${Date.now()}`,
    method: 'tools/call',
    params: { name: toolName, arguments: args || {} }
  });
  if (res.error) {
    throw new Error(res.error.message);
  }
  return res.result && res.result.structuredContent ? res.result.structuredContent : res.result;
}

exports.uiResolver = async () => {
  const brief = await invokeAction('generate_confluence_ops_audit_brief', {
    spaceKey: 'TREASURY',
    includeLiveTelemetry: true
  });
  return { ok: true, bridge: 'solsentinel-atlassian-mcp', summary: brief };
};

exports.auditTreasuryPolicyHandler = async (payload) => invokeAction('audit_solana_treasury_policy', payload);
exports.verifySignatureHandler = async (payload) => invokeAction('verify_treasury_signature_and_audit_log', payload);
exports.createJiraRiskTicketHandler = async (payload) => invokeAction('create_jira_treasury_risk_ticket', payload);
exports.generateConfluenceBriefHandler = async (payload) => invokeAction('generate_confluence_ops_audit_brief', payload);
exports.probeNetworkGuardHandler = async (payload) => invokeAction('probe_solana_network_guard', payload);
