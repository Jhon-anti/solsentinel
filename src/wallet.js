'use strict';

const crypto = require('crypto');

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map(BASE58_ALPHABET.split('').map((ch, idx) => [ch, idx]));

// ASN.1 DER prefixes for Ed25519 keys in Node.js crypto
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/**
 * Encode bytes (or UTF-8 string) into Solana/Bitcoin Base58 representation.
 * Preserves leading zero bytes as leading '1' characters.
 *
 * @param {Buffer|Uint8Array|number[]|string} input
 * @returns {string}
 */
function toBase58(input) {
  let bytes;
  if (Buffer.isBuffer(input)) {
    bytes = input;
  } else if (input instanceof Uint8Array || Array.isArray(input)) {
    bytes = Buffer.from(input);
  } else if (typeof input === 'string') {
    bytes = Buffer.from(input, 'utf8');
  } else {
    throw new TypeError('toBase58 expects a Buffer, Uint8Array, byte array, or string');
  }

  if (bytes.length === 0) {
    return '';
  }

  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros += 1;
  }

  // Base256 -> Base58 conversion in big-endian digit array
  const size = Math.ceil((bytes.length - leadingZeros) * 138 / 100) + 1;
  const digits = new Uint8Array(size);
  let length = 0;

  for (let i = leadingZeros; i < bytes.length; i += 1) {
    let carry = bytes[i];
    let j = 0;
    for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k -= 1, j += 1) {
      carry += 256 * digits[k];
      digits[k] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    length = j;
  }

  let start = size - length;
  while (start < size && digits[start] === 0) {
    start += 1;
  }

  let out = '1'.repeat(leadingZeros);
  for (let i = start; i < size; i += 1) {
    out += BASE58_ALPHABET[digits[i]];
  }
  return out;
}

/**
 * Decode a Base58 string back into a raw Buffer.
 *
 * @param {string} encoded
 * @returns {Buffer}
 */
function fromBase58(encoded) {
  if (typeof encoded !== 'string') {
    throw new TypeError('fromBase58 expects a string');
  }
  if (encoded.length === 0) {
    return Buffer.alloc(0);
  }

  let leadingOnes = 0;
  while (leadingOnes < encoded.length && encoded[leadingOnes] === '1') {
    leadingOnes += 1;
  }

  const size = Math.ceil((encoded.length - leadingOnes) * 733 / 1000) + 1;
  const bytes = new Uint8Array(size);
  let length = 0;

  for (let i = leadingOnes; i < encoded.length; i += 1) {
    const val = BASE58_MAP.get(encoded[i]);
    if (val === undefined) {
      throw new Error(`Invalid Base58 character "${encoded[i]}" at index ${i}`);
    }
    let carry = val;
    let j = 0;
    for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k -= 1, j += 1) {
      carry += 58 * bytes[k];
      bytes[k] = carry % 256;
      carry = Math.floor(carry / 256);
    }
    length = j;
  }

  let start = size - length;
  while (start < size && bytes[start] === 0) {
    start += 1;
  }

  const decodedLen = leadingOnes + (size - start);
  const out = Buffer.alloc(decodedLen);
  for (let i = 0; i < size - start; i += 1) {
    out[leadingOnes + i] = bytes[start + i];
  }
  return out;
}

/**
 * Validate whether a string is a syntactically valid 32-byte Solana Base58 address.
 *
 * @param {string} address
 * @returns {boolean}
 */
function isValidSolanaAddress(address) {
  if (typeof address !== 'string' || address.length < 32 || address.length > 44) {
    return false;
  }
  try {
    return fromBase58(address).length === 32;
  } catch {
    return false;
  }
}

function buildPublicKeyObject(rawPublicKey32) {
  if (!Buffer.isBuffer(rawPublicKey32) || rawPublicKey32.length !== 32) {
    throw new Error('Ed25519 public key must be exactly 32 bytes');
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, rawPublicKey32]);
  return crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

function buildPrivateKeyObject(rawSeed32) {
  if (!Buffer.isBuffer(rawSeed32) || rawSeed32.length !== 32) {
    throw new Error('Ed25519 private seed must be exactly 32 bytes');
  }
  const pkcs8 = Buffer.concat([ED25519_PKCS8_PREFIX, rawSeed32]);
  return crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}

function extractRawPublicKey(publicKeyObj) {
  const spki = publicKeyObj.export({ type: 'spki', format: 'der' });
  if (spki.length !== 44 || !spki.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    throw new Error('Unexpected Ed25519 SPKI DER structure');
  }
  return spki.subarray(12);
}

function extractRawSeed(privateKeyObj) {
  const pkcs8 = privateKeyObj.export({ type: 'pkcs8', format: 'der' });
  if (pkcs8.length !== 48 || !pkcs8.subarray(0, 16).equals(ED25519_PKCS8_PREFIX)) {
    throw new Error('Unexpected Ed25519 PKCS8 DER structure');
  }
  return pkcs8.subarray(16);
}

/**
 * Generate a Solana-compatible Ed25519 keypair using pure Node.js crypto.
 * Optionally accepts a deterministic 32-byte seed for reproducible testing.
 *
 * @param {Buffer|Uint8Array} [seedBytes]
 * @returns {{
 *   publicKey: string,
 *   publicKeyBytes: Buffer,
 *   secretSeedBytes: Buffer,
 *   secretKeyBytes: Buffer,
 *   secretKeyBase58: string,
 *   toSolanaCliArray: () => number[]
 * }}
 */
function generateKeypair(seedBytes) {
  let publicKeyObj;
  let privateKeyObj;

  if (seedBytes !== undefined && seedBytes !== null) {
    const seedBuf = Buffer.from(seedBytes);
    if (seedBuf.length !== 32) {
      throw new Error('Optional seedBytes must be exactly 32 bytes');
    }
    privateKeyObj = buildPrivateKeyObject(seedBuf);
    publicKeyObj = crypto.createPublicKey(privateKeyObj);
  } else {
    const pair = crypto.generateKeyPairSync('ed25519');
    publicKeyObj = pair.publicKey;
    privateKeyObj = pair.privateKey;
  }

  const publicKeyBytes = extractRawPublicKey(publicKeyObj);
  const secretSeedBytes = extractRawSeed(privateKeyObj);
  const secretKeyBytes = Buffer.concat([secretSeedBytes, publicKeyBytes]);

  return {
    publicKey: toBase58(publicKeyBytes),
    publicKeyBytes,
    secretSeedBytes,
    secretKeyBytes,
    secretKeyBase58: toBase58(secretKeyBytes),
    toSolanaCliArray() {
      return Array.from(secretKeyBytes);
    }
  };
}

/**
 * Reconstruct a keypair object from a 64-byte Solana secret key, 32-byte seed,
 * Base58 secret key string, or Solana CLI integer array.
 *
 * @param {Buffer|Uint8Array|number[]|string} secretInput
 */
function keypairFromSecretKey(secretInput) {
  let buf;
  if (typeof secretInput === 'string') {
    buf = fromBase58(secretInput.trim());
  } else if (Array.isArray(secretInput) || secretInput instanceof Uint8Array || Buffer.isBuffer(secretInput)) {
    buf = Buffer.from(secretInput);
  } else {
    throw new TypeError('Unsupported secret key format');
  }

  if (buf.length === 32) {
    return generateKeypair(buf);
  }
  if (buf.length === 64) {
    const kp = generateKeypair(buf.subarray(0, 32));
    if (!kp.publicKeyBytes.equals(buf.subarray(32, 64))) {
      throw new Error('Secret key public suffix does not match derived Ed25519 public key');
    }
    return kp;
  }
  throw new Error(`Expected 32-byte seed or 64-byte Solana secret key, got ${buf.length} bytes`);
}

function canonicalSort(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalSort);
  }
  if (value !== null && typeof value === 'object' && !(value instanceof Date)) {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        sorted[key] = canonicalSort(value[key]);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Convert strings, Buffers, or plain JSON objects into canonical byte payloads.
 *
 * @param {Buffer|Uint8Array|string|object} payload
 * @returns {Buffer}
 */
function canonicalizePayload(payload) {
  if (Buffer.isBuffer(payload)) {
    return payload;
  }
  if (payload instanceof Uint8Array) {
    return Buffer.from(payload);
  }
  if (typeof payload === 'string') {
    return Buffer.from(payload, 'utf8');
  }
  if (payload !== null && typeof payload === 'object') {
    return Buffer.from(JSON.stringify(canonicalSort(payload)), 'utf8');
  }
  throw new TypeError('Payload must be a Buffer, Uint8Array, string, or non-null object');
}

function resolvePrivateKeyObject(signingKey) {
  if (signingKey instanceof crypto.KeyObject) {
    return signingKey;
  }
  if (signingKey && typeof signingKey === 'object' && !Buffer.isBuffer(signingKey) && !(signingKey instanceof Uint8Array)) {
    if (signingKey.secretSeedBytes) {
      return buildPrivateKeyObject(Buffer.from(signingKey.secretSeedBytes));
    }
    if (signingKey.secretKeyBytes) {
      return buildPrivateKeyObject(Buffer.from(signingKey.secretKeyBytes).subarray(0, 32));
    }
    if (signingKey.secretKeyBase58) {
      return resolvePrivateKeyObject(signingKey.secretKeyBase58);
    }
  }
  if (typeof signingKey === 'string') {
    if (signingKey.includes('BEGIN PRIVATE KEY')) {
      return crypto.createPrivateKey(signingKey);
    }
    const raw = fromBase58(signingKey.trim());
    if (raw.length === 32 || raw.length === 64) {
      return buildPrivateKeyObject(raw.subarray(0, 32));
    }
    throw new Error('Base58 signing key must decode to 32 or 64 bytes');
  }
  if (Buffer.isBuffer(signingKey) || signingKey instanceof Uint8Array || Array.isArray(signingKey)) {
    const buf = Buffer.from(signingKey);
    if (buf.length === 48 && buf.subarray(0, 16).equals(ED25519_PKCS8_PREFIX)) {
      return crypto.createPrivateKey({ key: buf, format: 'der', type: 'pkcs8' });
    }
    if (buf.length === 32 || buf.length === 64) {
      return buildPrivateKeyObject(buf.subarray(0, 32));
    }
  }
  throw new TypeError('Invalid Ed25519 signing key provided');
}

function resolvePublicKeyObject(verifyingKey) {
  if (verifyingKey instanceof crypto.KeyObject) {
    return verifyingKey;
  }
  if (verifyingKey && typeof verifyingKey === 'object' && !Buffer.isBuffer(verifyingKey) && !(verifyingKey instanceof Uint8Array)) {
    if (verifyingKey.publicKeyBytes) {
      return buildPublicKeyObject(Buffer.from(verifyingKey.publicKeyBytes));
    }
    if (verifyingKey.publicKey) {
      return resolvePublicKeyObject(verifyingKey.publicKey);
    }
  }
  if (typeof verifyingKey === 'string') {
    if (verifyingKey.includes('BEGIN PUBLIC KEY')) {
      return crypto.createPublicKey(verifyingKey);
    }
    return buildPublicKeyObject(fromBase58(verifyingKey.trim()));
  }
  if (Buffer.isBuffer(verifyingKey) || verifyingKey instanceof Uint8Array || Array.isArray(verifyingKey)) {
    const buf = Buffer.from(verifyingKey);
    if (buf.length === 44 && buf.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
      return crypto.createPublicKey({ key: buf, format: 'der', type: 'spki' });
    }
    return buildPublicKeyObject(buf);
  }
  throw new TypeError('Invalid Ed25519 public key provided');
}

/**
 * Produce a detached Ed25519 signature encoded in Base58 (64 bytes raw).
 *
 * @param {Buffer|Uint8Array|string|object} payload
 * @param {*} signingKey - Keypair object, secretKeyBytes, Base58 secret, or KeyObject
 * @returns {string} Base58 detached signature
 */
function signPayload(payload, signingKey) {
  const messageBytes = canonicalizePayload(payload);
  const privateKeyObj = resolvePrivateKeyObject(signingKey);
  const signatureBytes = crypto.sign(null, messageBytes, privateKeyObj);
  return toBase58(signatureBytes);
}

/**
 * Verify a detached Ed25519 signature against a payload and Solana public key.
 * Returns false cleanly on malformed signatures or invalid inputs.
 *
 * @param {Buffer|Uint8Array|string|object} payload
 * @param {string|Buffer|Uint8Array} signature
 * @param {*} verifyingKey - Base58 Solana address, 32-byte Buffer, KeyObject, or keypair object
 * @returns {boolean}
 */
function verifyPayload(payload, signature, verifyingKey) {
  try {
    const messageBytes = canonicalizePayload(payload);
    const publicKeyObj = resolvePublicKeyObject(verifyingKey);

    let sigBytes;
    if (typeof signature === 'string') {
      sigBytes = fromBase58(signature.trim());
    } else if (Buffer.isBuffer(signature) || signature instanceof Uint8Array || Array.isArray(signature)) {
      sigBytes = Buffer.from(signature);
    } else {
      return false;
    }

    if (sigBytes.length !== 64) {
      return false;
    }

    return crypto.verify(null, messageBytes, publicKeyObj, sigBytes);
  } catch {
    return false;
  }
}

module.exports = {
  BASE58_ALPHABET,
  toBase58,
  fromBase58,
  isValidSolanaAddress,
  generateKeypair,
  keypairFromSecretKey,
  canonicalizePayload,
  signPayload,
  verifyPayload
};
