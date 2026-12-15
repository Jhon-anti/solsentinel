#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const SOURCE_REPORT = path.join(ROOT_DIR, 'reports', 'arena-report.html');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

function buildPages() {
  if (!fs.existsSync(SOURCE_REPORT)) {
    throw new Error(`Source report not found: ${SOURCE_REPORT}`);
  }
  const html = fs.readFileSync(SOURCE_REPORT, 'utf8');
  fs.mkdirSync(PUBLIC_DIR, { recursive: true });
  const indexOut = path.join(PUBLIC_DIR, 'index.html');
  const reportOut = path.join(PUBLIC_DIR, 'arena-report.html');
  fs.writeFileSync(indexOut, html, 'utf8');
  fs.writeFileSync(reportOut, html, 'utf8');
  process.stdout.write(
    `Generated public/index.html and public/arena-report.html (${Buffer.byteLength(html, 'utf8')} bytes each).\n`
  );
}

if (require.main === module) {
  buildPages();
}

module.exports = { buildPages };
