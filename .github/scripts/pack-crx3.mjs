#!/usr/bin/env node
/**
 * Zero-dependency CRX3 packer matching Chromium's components/crx_file/crx_creator.cc.
 *
 * Format:
 *   "Cr24" (4 bytes)
 *   version = 3 (uint32 LE)
 *   header_length (uint32 LE)
 *   CrxFileHeader (protobuf):
 *     field 2 (repeated AsymmetricKeyProof, sha256_with_rsa):
 *       field 1 (bytes): DER SubjectPublicKeyInfo (public_key)
 *       field 2 (bytes): RSASSA-PKCS1-v1_5 SHA-256 signature
 *     field 10000 (bytes, signed_header_data):
 *       SignedData (protobuf):
 *         field 1 (bytes): 16-byte CRX ID (first 16 bytes of SHA-256(public_key))
 *   zip_bytes
 *
 * Signed input:
 *   "CRX3 SignedData\0" + uint32LE(signed_header_data.length) + signed_header_data + zip_bytes
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const CRX3_MAGIC = Buffer.from('Cr24', 'ascii');
const CRX3_VERSION = 3;
const SIGNED_DATA_PREFIX = Buffer.from('CRX3 SignedData\0', 'ascii');
const FIELD_SHA256_WITH_RSA = 2;
const FIELD_SIGNED_HEADER_DATA = 10000;
const FIELD_PUBLIC_KEY = 1;
const FIELD_SIGNATURE = 2;
const FIELD_CRX_ID = 1;
const WIRE_TYPE_LENGTH_DELIMITED = 2;

/**
 * Encode a non-negative integer as a protobuf base-128 varint.
 * @param {number} value
 * @returns {Buffer}
 */
function encodeVarint(value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid varint value: ${value}`);
  }
  const bytes = [];
  let n = BigInt(value);
  while (n >= 0x80n) {
    bytes.push(Number((n & 0x7fn) | 0x80n));
    n >>= 7n;
  }
  bytes.push(Number(n));
  return Buffer.from(bytes);
}

/**
 * Encode a length-delimited protobuf field.
 * @param {number} fieldNumber
 * @param {Buffer} payload
 * @returns {Buffer}
 */
function encodeLengthDelimited(fieldNumber, payload) {
  const tag = (fieldNumber << 3) | WIRE_TYPE_LENGTH_DELIMITED;
  return Buffer.concat([encodeVarint(tag), encodeVarint(payload.length), payload]);
}

/**
 * Decode a protobuf base-128 varint starting at offset.
 * @param {Buffer} buf
 * @param {number} offset
 * @returns {{ value: number, nextOffset: number }}
 */
function decodeVarint(buf, offset) {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < buf.length) {
    const byte = BigInt(buf[pos++]);
    result |= (byte & 0x7fn) << shift;
    if ((byte & 0x80n) === 0n) {
      if (result > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error('Protobuf varint exceeds MAX_SAFE_INTEGER');
      }
      return { value: Number(result), nextOffset: pos };
    }
    shift += 7n;
    if (shift > 63n) {
      throw new Error('Protobuf varint too long');
    }
  }
  throw new Error('Truncated protobuf varint');
}

/**
 * Decode length-delimited fields from a protobuf message buffer.
 * @param {Buffer} buf
 * @returns {Array<{ fieldNumber: number, data: Buffer }>}
 */
function decodeLengthDelimitedFields(buf) {
  const fields = [];
  let pos = 0;
  while (pos < buf.length) {
    const tagDec = decodeVarint(buf, pos);
    pos = tagDec.nextOffset;
    const wireType = tagDec.value & 0x07;
    const fieldNumber = tagDec.value >>> 3;
    if (wireType !== WIRE_TYPE_LENGTH_DELIMITED) {
      throw new Error(`Unexpected protobuf wire type ${wireType} for field ${fieldNumber}`);
    }
    const lenDec = decodeVarint(buf, pos);
    pos = lenDec.nextOffset;
    if (pos + lenDec.value > buf.length) {
      throw new Error(`Truncated protobuf field ${fieldNumber}`);
    }
    const data = buf.subarray(pos, pos + lenDec.value);
    pos += lenDec.value;
    fields.push({ fieldNumber, data });
  }
  return fields;
}

/**
 * Compute 16-byte CRX ID from DER-encoded SubjectPublicKeyInfo.
 * @param {Buffer} spkiDer
 * @returns {Buffer}
 */
function computeCrxIdBytes(spkiDer) {
  return crypto.createHash('sha256').update(spkiDer).digest().subarray(0, 16);
}

/**
 * Convert 16-byte CRX ID into a 32-character Chrome extension ID (a-p).
 * @param {Buffer} crxIdBytes
 * @returns {string}
 */
function crxIdBytesToExtensionId(crxIdBytes) {
  if (crxIdBytes.length !== 16) {
    throw new Error(`Expected 16 CRX ID bytes, got ${crxIdBytes.length}`);
  }
  const chars = [];
  for (const byte of crxIdBytes) {
    chars.push(String.fromCharCode(97 + ((byte >>> 4) & 0x0f)));
    chars.push(String.fromCharCode(97 + (byte & 0x0f)));
  }
  return chars.join('');
}

/**
 * Build the CRX3 signed input buffer.
 * @param {Buffer} signedHeaderData
 * @param {Buffer} zipBytes
 * @returns {Buffer}
 */
function buildSignedInput(signedHeaderData, zipBytes) {
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32LE(signedHeaderData.length, 0);
  return Buffer.concat([SIGNED_DATA_PREFIX, lenBuf, signedHeaderData, zipBytes]);
}

/**
 * Escape text for safe inclusion inside single-quoted XML attributes.
 * @param {string} value
 * @returns {string}
 */
function escapeXmlAttr(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

/**
 * Parse and self-verify a CRX3 buffer.
 * @param {Buffer} crxBytes
 * @returns {{ extensionId: string, headerLength: number, archiveLength: number }}
 */
function verifyCrx3Buffer(crxBytes) {
  if (crxBytes.length < 12) {
    throw new Error('CRX3 self-verify failed: file too short');
  }
  if (!crxBytes.subarray(0, 4).equals(CRX3_MAGIC)) {
    throw new Error('CRX3 self-verify failed: invalid magic header');
  }
  const version = crxBytes.readUInt32LE(4);
  if (version !== CRX3_VERSION) {
    throw new Error(`CRX3 self-verify failed: unexpected version ${version}`);
  }
  const headerLength = crxBytes.readUInt32LE(8);
  const archiveOffset = 12 + headerLength;
  if (archiveOffset > crxBytes.length) {
    throw new Error('CRX3 self-verify failed: header exceeds file length');
  }

  const headerBuf = crxBytes.subarray(12, archiveOffset);
  const archiveBytes = crxBytes.subarray(archiveOffset);
  const headerFields = decodeLengthDelimitedFields(headerBuf);

  const signedHeaderFields = headerFields.filter((f) => f.fieldNumber === FIELD_SIGNED_HEADER_DATA);
  if (signedHeaderFields.length !== 1) {
    throw new Error('CRX3 self-verify failed: expected exactly one signed_header_data field');
  }
  const signedHeaderData = signedHeaderFields[0].data;
  const signedDataFields = decodeLengthDelimitedFields(signedHeaderData);
  const crxIdFields = signedDataFields.filter((f) => f.fieldNumber === FIELD_CRX_ID);
  if (crxIdFields.length !== 1 || crxIdFields[0].data.length !== 16) {
    throw new Error('CRX3 self-verify failed: invalid SignedData.crx_id');
  }
  const crxIdBytes = crxIdFields[0].data;

  const proofFields = headerFields.filter((f) => f.fieldNumber === FIELD_SHA256_WITH_RSA);
  if (proofFields.length < 1) {
    throw new Error('CRX3 self-verify failed: missing sha256_with_rsa proof');
  }

  const signedInput = buildSignedInput(signedHeaderData, archiveBytes);
  let verified = false;
  for (const proofField of proofFields) {
    const subFields = decodeLengthDelimitedFields(proofField.data);
    const pubKeyField = subFields.find((f) => f.fieldNumber === FIELD_PUBLIC_KEY);
    const sigField = subFields.find((f) => f.fieldNumber === FIELD_SIGNATURE);
    if (!pubKeyField || !sigField) {
      throw new Error('CRX3 self-verify failed: malformed AsymmetricKeyProof');
    }
    const derivedId = computeCrxIdBytes(pubKeyField.data);
    if (!derivedId.equals(crxIdBytes)) {
      continue;
    }
    const pubKey = crypto.createPublicKey({
      key: pubKeyField.data,
      format: 'der',
      type: 'spki',
    });
    const ok = crypto.verify(
      'RSA-SHA256',
      signedInput,
      { key: pubKey, padding: crypto.constants.RSA_PKCS1_PADDING },
      sigField.data,
    );
    if (ok) {
      verified = true;
      break;
    }
  }

  if (!verified) {
    throw new Error('CRX3 self-verify failed: no RSA signature matched crx_id');
  }

  return {
    extensionId: crxIdBytesToExtensionId(crxIdBytes),
    headerLength,
    archiveLength: archiveBytes.length,
  };
}

/**
 * Pack a ZIP archive and RSA private key into a verified CRX3 buffer.
 * @param {Buffer} zipBytes
 * @param {crypto.KeyObject} privateKey
 * @returns {{ crxBytes: Buffer, extensionId: string }}
 */
function packCrx3(zipBytes, privateKey) {
  if (privateKey.type !== 'private' || privateKey.asymmetricKeyType !== 'rsa') {
    throw new Error('CRX3 private key must be an RSA private key');
  }
  const publicKey = crypto.createPublicKey(privateKey);
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const crxIdBytes = computeCrxIdBytes(spkiDer);

  const signedHeaderData = encodeLengthDelimited(FIELD_CRX_ID, crxIdBytes);
  const signedInput = buildSignedInput(signedHeaderData, zipBytes);
  const signature = crypto.sign(
    'RSA-SHA256',
    signedInput,
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING },
  );

  const proof = Buffer.concat([
    encodeLengthDelimited(FIELD_PUBLIC_KEY, spkiDer),
    encodeLengthDelimited(FIELD_SIGNATURE, signature),
  ]);
  const header = Buffer.concat([
    encodeLengthDelimited(FIELD_SHA256_WITH_RSA, proof),
    encodeLengthDelimited(FIELD_SIGNED_HEADER_DATA, signedHeaderData),
  ]);

  const versionBuf = Buffer.alloc(4);
  versionBuf.writeUInt32LE(CRX3_VERSION, 0);
  const headerLenBuf = Buffer.alloc(4);
  headerLenBuf.writeUInt32LE(header.length, 0);

  const crxBytes = Buffer.concat([CRX3_MAGIC, versionBuf, headerLenBuf, header, zipBytes]);
  const check = verifyCrx3Buffer(crxBytes);
  return { crxBytes, extensionId: check.extensionId };
}

/**
 * Generate a Chrome Omaha update.xml manifest.
 * @param {string} extensionId
 * @param {string} codebaseUrl
 * @param {string} version
 * @returns {string}
 */
function buildUpdateXml(extensionId, codebaseUrl, version) {
  if (!/^[a-p]{32}$/.test(extensionId)) {
    throw new Error(`Invalid extension ID: ${extensionId}`);
  }
  if (!/^https:\/\/\S+$/.test(codebaseUrl) || /[\x00-\x1f\x7f-\x9f;\\#]/.test(codebaseUrl)) {
    throw new Error(`Invalid codebase HTTPS URL: ${codebaseUrl}`);
  }
  if (!/^[0-9A-Za-z._+-]{1,64}$/.test(version)) {
    throw new Error(`Invalid extension version: ${version}`);
  }
  return [
    "<?xml version='1.0' encoding='UTF-8'?>",
    "<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>",
    `  <app appid='${escapeXmlAttr(extensionId)}'>`,
    `    <updatecheck codebase='${escapeXmlAttr(codebaseUrl)}' version='${escapeXmlAttr(version)}' />`,
    '  </app>',
    '</gupdate>',
    '',
  ].join('\n');
}

function parseArgs(argv) {
  const opts = {
    zip: '',
    key: '',
    out: '',
    xmlOut: '',
    codebase: '',
    version: '',
    printId: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--print-id') {
      opts.printId = true;
      continue;
    }
    if (arg === '--help' || arg === '-h') {
      process.stderr.write(
        'Usage: pack-crx3.mjs --zip <in.zip> --key <private.pem> --out <out.crx> ' +
          '[--xml-out <update.xml> --codebase <https://...> --version <ver>] [--print-id]\n',
      );
      process.exit(0);
    }
    if (i + 1 >= argv.length) {
      throw new Error(`Missing value for option: ${arg}`);
    }
    const val = argv[++i];
    switch (arg) {
      case '--zip':
        opts.zip = val;
        break;
      case '--key':
        opts.key = val;
        break;
      case '--out':
        opts.out = val;
        break;
      case '--xml-out':
        opts.xmlOut = val;
        break;
      case '--codebase':
        opts.codebase = val;
        break;
      case '--version':
        opts.version = val;
        break;
      default:
        throw new Error(`Unknown option: ${arg}`);
    }
  }
  if (!opts.zip || !opts.key || !opts.out) {
    throw new Error('--zip, --key, and --out are required');
  }
  if (opts.xmlOut && (!opts.codebase || !opts.version)) {
    throw new Error('--codebase and --version are required when --xml-out is set');
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const zipBytes = fs.readFileSync(opts.zip);
  if (zipBytes.length < 4 || zipBytes[0] !== 0x50 || zipBytes[1] !== 0x4b) {
    throw new Error('Input file does not appear to be a valid ZIP archive');
  }
  const keyPem = fs.readFileSync(opts.key);
  const privateKey = crypto.createPrivateKey({ key: keyPem, format: 'pem' });
  const { crxBytes, extensionId } = packCrx3(zipBytes, privateKey);

  fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
  fs.writeFileSync(opts.out, crxBytes);

  if (opts.xmlOut) {
    const xml = buildUpdateXml(extensionId, opts.codebase, opts.version);
    fs.mkdirSync(path.dirname(path.resolve(opts.xmlOut)), { recursive: true });
    fs.writeFileSync(opts.xmlOut, xml, 'utf8');
  }

  if (opts.printId) {
    process.stdout.write(`${extensionId}\n`);
  } else {
    process.stdout.write(`Packed ${opts.out} (${crxBytes.length} bytes), extensionId=${extensionId}\n`);
  }
}

main();
