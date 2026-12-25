#!/usr/bin/env node
/**
 * Zero-dependency Ed25519 keygen, signer & verifier for NoSignalMaps UI Directory.
 * Uses Node.js built-in `node:crypto` (Node 18+).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        args[key] = true;
      } else {
        args[key] = next;
        i += 1;
      }
    }
  }
  return args;
}

function canonicalize(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalize);
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      out[k] = canonicalize(value[k]);
    }
    return out;
  }
  return value;
}

function stripSignatureFields(doc) {
  const copy = { ...doc };
  delete copy.signature;
  delete copy.signatureAlg;
  delete copy.publisherPubkey;
  return copy;
}

function rawEd25519PubkeyHex(publicKeyObject) {
  // Ed25519 SPKI DER ends with the raw 32-byte public key.
  const spki = publicKeyObject.export({ type: 'spki', format: 'der' });
  return spki.subarray(spki.length - 32).toString('hex');
}

function publicKeyFromRawHex(hex) {
  const clean = String(hex).trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error('Expected 64-character hex Ed25519 public key.');
  }
  // Standard ASN.1 DER prefix for Ed25519 SubjectPublicKeyInfo
  const prefix = Buffer.from('302a300506032b6570032100', 'hex');
  const spki = Buffer.concat([prefix, Buffer.from(clean, 'hex')]);
  return crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

function cmdKeygen(opts) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubHex = rawEd25519PubkeyHex(publicKey);

  if (opts['out-priv']) {
    const p = path.resolve(opts['out-priv']);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, privPem, { mode: 0o600 });
    console.log(`Wrote private key (0600): ${p}`);
  } else {
    process.stdout.write(privPem);
  }

  if (opts['out-pub']) {
    const p = path.resolve(opts['out-pub']);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, `${pubHex}\n`, 'utf8');
    console.log(`Wrote public key (64 hex): ${p}`);
  } else {
    console.log(`Public key (64 hex): ${pubHex}`);
  }
}

function cmdSign(opts) {
  if (!opts.in || !opts.out) {
    throw new Error('Usage: sign --in <directory.json> --out <signed.json> (--key-file <priv.pem> | --key-env <ENV>)');
  }
  let privPem;
  if (opts['key-file']) {
    privPem = fs.readFileSync(path.resolve(opts['key-file']), 'utf8');
  } else if (opts['key-env']) {
    privPem = process.env[opts['key-env']];
    if (!privPem) {
      throw new Error(`Environment variable "${opts['key-env']}" is empty or unset.`);
    }
  } else {
    throw new Error('Provide either --key-file <priv.pem> or --key-env <ENV>.');
  }

  const privateKey = crypto.createPrivateKey(privPem);
  const publicKey = crypto.createPublicKey(privateKey);
  const pubHex = rawEd25519PubkeyHex(publicKey);

  const doc = JSON.parse(fs.readFileSync(path.resolve(opts.in), 'utf8'));
  const unsigned = stripSignatureFields(doc);
  const payload = Buffer.from(JSON.stringify(canonicalize(unsigned)), 'utf8');
  const sigHex = crypto.sign(null, payload, privateKey).toString('hex');

  const signed = {
    ...unsigned,
    publisherPubkey: pubHex,
    signatureAlg: 'ed25519',
    signature: sigHex,
  };
  const outPath = path.resolve(opts.out);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(signed, null, 2)}\n`, 'utf8');
  console.log(`Signed ${outPath} (pubkey=${pubHex.slice(0, 12)}…)`);
}

function cmdVerify(opts) {
  if (!opts.in) {
    throw new Error('Usage: verify --in <signed.json> [--pubkey <64-hex>]');
  }
  const doc = JSON.parse(fs.readFileSync(path.resolve(opts.in), 'utf8'));
  const { signature, signatureAlg, publisherPubkey } = doc;
  if (signatureAlg !== 'ed25519') {
    throw new Error(`Unsupported signatureAlg: ${String(signatureAlg)}`);
  }
  if (!signature || !/^[0-9a-f]{128}$/.test(signature)) {
    throw new Error('Missing or invalid 128-hex Ed25519 signature.');
  }
  const expectedPub = (opts.pubkey || publisherPubkey || '').trim().toLowerCase();
  if (!expectedPub || (opts.pubkey && publisherPubkey && expectedPub !== publisherPubkey.toLowerCase())) {
    throw new Error('Publisher public key mismatch.');
  }

  const publicKey = publicKeyFromRawHex(expectedPub);
  const payload = Buffer.from(JSON.stringify(canonicalize(stripSignatureFields(doc))), 'utf8');
  const ok = crypto.verify(null, payload, publicKey, Buffer.from(signature, 'hex'));
  if (!ok) {
    throw new Error('Ed25519 signature verification FAILED (payload tampered or wrong key).');
  }
  console.log(`Signature VALID (pubkey=${expectedPub.slice(0, 12)}…, entries=${Array.isArray(doc.entries) ? doc.entries.length : 0})`);
}

const [subcmd, ...rest] = process.argv.slice(2);
const opts = parseArgs(rest);

try {
  if (subcmd === 'keygen') cmdKeygen(opts);
  else if (subcmd === 'sign') cmdSign(opts);
  else if (subcmd === 'verify') cmdVerify(opts);
  else {
    console.error('Usage: sign_directory.mjs <keygen|sign|verify> [options]');
    process.exit(1);
  }
} catch (err) {
  console.error(`ERROR: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
