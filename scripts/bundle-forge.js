#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const SRC_DIR = path.join(ROOT_DIR, 'src');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const FORGE_DIR = path.join(ROOT_DIR, 'forge');
const FORGE_SRC_DIR = path.join(FORGE_DIR, 'src');
const FORGE_STATIC_DIR = path.join(FORGE_DIR, 'static');
const FORGE_INDEX_PATH = path.join(FORGE_DIR, 'index.js');

function bundleForge() {
  if (!fs.existsSync(SRC_DIR)) {
    throw new Error(`Missing source directory: ${SRC_DIR}`);
  }
  if (!fs.existsSync(FORGE_DIR)) {
    throw new Error(`Missing forge directory: ${FORGE_DIR}`);
  }

  // Cleanly rebuild forge/src/ from src/*.js
  fs.rmSync(FORGE_SRC_DIR, { recursive: true, force: true });
  fs.mkdirSync(FORGE_SRC_DIR, { recursive: true });

  const entries = fs.readdirSync(SRC_DIR, { withFileTypes: true });
  const copied = [];
  for (const entry of entries) {
    if (entry.isFile() && entry.name.endsWith('.js')) {
      const from = path.join(SRC_DIR, entry.name);
      const to = path.join(FORGE_SRC_DIR, entry.name);
      fs.copyFileSync(from, to);
      copied.push(entry.name);
    }
  }

  // Stage self-contained Custom UI static directory inside forge/static/
  fs.rmSync(FORGE_STATIC_DIR, { recursive: true, force: true });
  fs.mkdirSync(FORGE_STATIC_DIR, { recursive: true });
  const staticCopied = [];
  if (fs.existsSync(PUBLIC_DIR)) {
    for (const fileName of ['index.html', 'arena-report.html']) {
      const srcHtml = path.join(PUBLIC_DIR, fileName);
      if (fs.existsSync(srcHtml)) {
        fs.copyFileSync(srcHtml, path.join(FORGE_STATIC_DIR, fileName));
        staticCopied.push(fileName);
      }
    }
  }

  // Update forge/index.js so standalone `forge deploy` inside forge/ resolves ./src/atlassianMcpBridge
  if (!fs.existsSync(FORGE_INDEX_PATH)) {
    throw new Error(`Missing forge entrypoint: ${FORGE_INDEX_PATH}`);
  }

  let indexSrc = fs.readFileSync(FORGE_INDEX_PATH, 'utf8');
  const updatedIndexSrc = indexSrc.replace(
    /require\(['"]\.\.\/src\/atlassianMcpBridge['"]\)/g,
    "require('./src/atlassianMcpBridge')"
  );

  if (updatedIndexSrc !== indexSrc) {
    fs.writeFileSync(FORGE_INDEX_PATH, updatedIndexSrc, 'utf8');
  } else if (!updatedIndexSrc.includes("require('./src/atlassianMcpBridge')")) {
    throw new Error('Could not verify ./src/atlassianMcpBridge require in forge/index.js');
  }

  // Also stage forge/src/index.js for Forge CLI 16+ bundler/linter resolution
  const forgeSrcIndexPath = path.join(FORGE_SRC_DIR, 'index.js');
  const forgeSrcIndexContent = updatedIndexSrc.replace(
    /require\(['"]\.\/src\/atlassianMcpBridge['"]\)/g,
    "require('./atlassianMcpBridge')"
  );
  fs.writeFileSync(forgeSrcIndexPath, forgeSrcIndexContent, 'utf8');

  // Verify standalone resolution of forge/index.js and forge/src/index.js
  const expectedHandlers = [
    'uiResolver',
    'auditTreasuryPolicyHandler',
    'verifySignatureHandler',
    'createJiraRiskTicketHandler',
    'generateConfluenceBriefHandler',
    'probeNetworkGuardHandler'
  ];
  for (const entryPath of [FORGE_INDEX_PATH, forgeSrcIndexPath]) {
    delete require.cache[require.resolve(entryPath)];
    const resolved = require(entryPath);
    for (const fn of expectedHandlers) {
      if (typeof resolved[fn] !== 'function') {
        throw new Error(`Forge handler export missing after bundle in ${entryPath}: ${fn}`);
      }
    }
  }

  process.stdout.write(
    `Bundled ${copied.length} modules + index.js into forge/src/ (${copied.join(', ')}) and ${staticCopied.length} UI files into forge/static/ (${staticCopied.join(', ')}); verified forge/index.js and forge/src/index.js handlers.\n`
  );
}

if (require.main === module) {
  bundleForge();
}

module.exports = { bundleForge };
