// Encrypted local history prototype: local-first, metadata only.
// AES-256-GCM + PBKDF2-HMAC-SHA256, fresh 96-bit IV per seal, 16-byte salt,
// non-extractable key, AAD binds the canonical envelope header.
//
// Trust boundary (dot's findings):
// - History is an explicit, versioned allowlist schema (below), validated
//   before sealing AND after opening. Unknown fields are rejected, so a
//   secret value cannot ride in an unlisted field and no field can assert
//   trusted provenance: `provenance` may only be 'manual_import', and
//   opening a vault stamps every entry 'manual_import'. An imported vault
//   therefore never sets trusted provenance, whatever it claims.
// - The envelope is bounded and fully validated before any KDF/decrypt:
//   exact keys, exact format/version/kdf/cipher, bounded integer
//   iterations, exact salt/IV lengths, strict canonical base64, and a
//   ciphertext size cap. Bad headers fail closed without doing KDF work.
// - Base64 encode/decode is chunked, so large histories (thousands of
//   rows) cannot overflow the call stack via spread arguments.
const enc = new TextEncoder(), dec = new TextDecoder();

export const HISTORY_SCHEMA_VERSION = 1;
export const MAX_HISTORY_ENTRIES = 10_000;
export const MAX_HISTORY_BYTES = 4 * 1024 * 1024; // plaintext cap
// Ciphertext = plaintext + 16-byte GCM tag; cap the base64 form too so an
// oversized envelope is rejected before decoding or key derivation.
export const MAX_CIPHERTEXT_BYTES = MAX_HISTORY_BYTES + 16;
export const MAX_CIPHERTEXT_B64_LENGTH = 4 * Math.ceil(MAX_CIPHERTEXT_BYTES / 3);
export const MIN_ITERATIONS = 600_000; // OWASP PBKDF2-HMAC-SHA256 guidance
export const MAX_ITERATIONS = 2_000_000; // bound KDF work from a hostile header
const SALT_BYTES = 16, IV_BYTES = 12, TAG_BYTES = 16;
const FORMAT = 'scopemosaic-history', ENVELOPE_VERSION = 1;
const KDF = 'PBKDF2-HMAC-SHA256', CIPHER = 'AES-256-GCM';

// ---- chunked base64 -------------------------------------------------------
const B64_CHUNK = 0x8000;
function b64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += B64_CHUNK)
    bin += String.fromCharCode(...bytes.subarray(i, i + B64_CHUNK));
  return btoa(bin);
}
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
function unb64(s, field, { exactBytes = null, maxBytes = null, maxLength = null } = {}) {
  if (typeof s !== 'string' || s.length === 0 || s.length % 4 !== 0 ||
      (maxLength !== null && s.length > maxLength) || !B64_RE.test(s))
    throw new TypeError(`Invalid envelope: ${field}`);
  let bin;
  try { bin = atob(s); } catch { throw new TypeError(`Invalid envelope: ${field}`); }
  if ((exactBytes !== null && bin.length !== exactBytes) ||
      (maxBytes !== null && bin.length > maxBytes))
    throw new TypeError(`Invalid envelope: ${field} length`);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += B64_CHUNK) {
    const end = Math.min(i + B64_CHUNK, bin.length);
    for (let j = i; j < end; j++) out[j] = bin.charCodeAt(j);
  }
  if (b64(out) !== s) throw new TypeError(`Invalid envelope: ${field} not canonical base64`);
  return out;
}

// ---- history allowlist schema v1 ------------------------------------------
// { schemaVersion: 1, entries: [entry, ...] }
// Entry required: at, agentId, capability, scope.
// Entry optional: provider, resourceType, resourceId, sourceId, coverageId,
// sensitivity, destination, evidenceKind, status, observedAt, expiresAt,
// provenance ('manual_import' only). Nothing else, at either level.
const ALIAS = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/;
const ENTRY_REQUIRED = ['at', 'agentId', 'capability', 'scope'];
const ENTRY_OPTIONAL = ['provider', 'resourceType', 'resourceId', 'sourceId', 'coverageId',
  'sensitivity', 'destination', 'evidenceKind', 'status', 'observedAt', 'expiresAt', 'provenance'];
const ENTRY_FIELDS = new Set([...ENTRY_REQUIRED, ...ENTRY_OPTIONAL]);
const ENUMS = {
  capability: ['read', 'write', 'send', 'delete', 'admin', 'unknown'],
  scope: ['selected', 'all', 'unknown'],
  sensitivity: ['public', 'internal', 'sensitive', 'unknown'],
  destination: ['internal', 'external', 'unknown'],
  evidenceKind: ['provider', 'local', 'self_report', 'manual'],
  status: ['granted', 'revoked', 'unknown'],
};
const ALIAS_FIELDS = ['agentId', 'provider', 'resourceType', 'resourceId', 'sourceId', 'coverageId'];
const SECRET_VAL = /^(gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|-----BEGIN)/;
const fail = msg => { throw new TypeError(`Invalid history: ${msg}`); };
const isPlainObject = v => !!v && typeof v === 'object' && !Array.isArray(v) &&
  (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
function checkTime(value, path) {
  if (typeof value !== 'string' ||
      !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value) ||
      !Number.isFinite(Date.parse(value)) ||
      new Date(value).toISOString() !== (value.length === 20 ? value.replace('Z', '.000Z') : value))
    fail(`${path} must be an ISO-8601 UTC timestamp`);
}
export function assertMetadataOnly(history) {
  if (!isPlainObject(history)) fail('top level must be an object');
  for (const k of Object.keys(history))
    if (k !== 'schemaVersion' && k !== 'entries') fail(`unknown field $.${k}`);
  if (history.schemaVersion !== HISTORY_SCHEMA_VERSION)
    fail(`schemaVersion must be ${HISTORY_SCHEMA_VERSION}`);
  if (!Array.isArray(history.entries) || history.entries.length > MAX_HISTORY_ENTRIES)
    fail(`entries must be an array of at most ${MAX_HISTORY_ENTRIES}`);
  history.entries.forEach((e, i) => {
    const path = `$.entries[${i}]`;
    if (!isPlainObject(e)) fail(`${path} must be an object`);
    for (const k of Object.keys(e)) if (!ENTRY_FIELDS.has(k)) fail(`unknown field ${path}.${k}`);
    for (const k of ENTRY_REQUIRED) if (!Object.hasOwn(e, k)) fail(`missing field ${path}.${k}`);
    // Provenance is application-controlled, never vault-controlled.
    if (Object.hasOwn(e, 'provenance') && e.provenance !== 'manual_import')
      fail(`${path}.provenance may only be 'manual_import' in a vault`);
    checkTime(e.at, `${path}.at`);
    for (const k of ALIAS_FIELDS)
      if (Object.hasOwn(e, k) && (typeof e[k] !== 'string' || !ALIAS.test(e[k])))
        fail(`${path}.${k} must be a local alias id`);
    for (const [k, allowed] of Object.entries(ENUMS))
      if (Object.hasOwn(e, k) && !allowed.includes(e[k])) fail(`${path}.${k} is not an allowed value`);
    if (Object.hasOwn(e, 'observedAt')) checkTime(e.observedAt, `${path}.observedAt`);
    if (Object.hasOwn(e, 'expiresAt') && e.expiresAt !== null) checkTime(e.expiresAt, `${path}.expiresAt`);
    // Defense in depth: no allowlisted value may look like a secret. The
    // alias/enum/timestamp checks above already exclude such values.
    for (const v of Object.values(e))
      if (typeof v === 'string' && SECRET_VAL.test(v)) fail(`secret-like value at ${path}`);
  });
  return history;
}
export const validateHistory = assertMetadataOnly;
// Stamp the only provenance a vault may carry; returns a fresh object.
const asManualImport = history => ({
  schemaVersion: HISTORY_SCHEMA_VERSION,
  entries: history.entries.map(e => ({ ...e, provenance: 'manual_import' })),
});

// ---- envelope -------------------------------------------------------------
const headerOf = iterations => ({
  format: FORMAT, version: ENVELOPE_VERSION, kdf: KDF, iterations, cipher: CIPHER,
});
const aadOf = header => enc.encode(JSON.stringify(header));
function checkPassphrase(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length < 8)
    throw new TypeError('Passphrase too short');
  if (passphrase.length > 1024) throw new TypeError('Passphrase too long');
}
function checkIterations(iterations) {
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS)
    throw new TypeError(
      `Invalid envelope: iterations must be an integer in [${MIN_ITERATIONS}, ${MAX_ITERATIONS}]`);
}
const ENVELOPE_FIELDS = ['format', 'version', 'kdf', 'iterations', 'cipher', 'salt', 'iv', 'ciphertext'];
function validateEnvelope(envelope) {
  if (!isPlainObject(envelope)) throw new TypeError('Invalid envelope: not an object');
  const keys = Object.keys(envelope);
  if (keys.length !== ENVELOPE_FIELDS.length || ENVELOPE_FIELDS.some(k => !Object.hasOwn(envelope, k)))
    throw new TypeError('Invalid envelope: fields must be exactly ' + ENVELOPE_FIELDS.join(', '));
  if (envelope.format !== FORMAT) throw new TypeError('Invalid envelope: format');
  if (envelope.version !== ENVELOPE_VERSION) throw new TypeError('Invalid envelope: version');
  if (envelope.kdf !== KDF) throw new TypeError('Invalid envelope: kdf');
  if (envelope.cipher !== CIPHER) throw new TypeError('Invalid envelope: cipher');
  checkIterations(envelope.iterations);
  const salt = unb64(envelope.salt, 'salt', { exactBytes: SALT_BYTES });
  const iv = unb64(envelope.iv, 'iv', { exactBytes: IV_BYTES });
  const ciphertext = unb64(envelope.ciphertext, 'ciphertext',
    { maxBytes: MAX_CIPHERTEXT_BYTES, maxLength: MAX_CIPHERTEXT_B64_LENGTH });
  if (ciphertext.length <= TAG_BYTES) throw new TypeError('Invalid envelope: ciphertext length');
  return { header: headerOf(envelope.iterations), salt, iv, ciphertext };
}
async function derive(pass, salt, iterations) {
  const km = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, km,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
export async function sealHistory(passphrase, history, { iterations = MIN_ITERATIONS } = {}) {
  checkPassphrase(passphrase);
  checkIterations(iterations);
  assertMetadataOnly(history);
  const plaintext = enc.encode(JSON.stringify(asManualImport(history)));
  if (plaintext.length > MAX_HISTORY_BYTES)
    throw new TypeError(`Invalid history: exceeds ${MAX_HISTORY_BYTES} bytes`);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const header = headerOf(iterations);
  const key = await derive(passphrase, salt, iterations);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aadOf(header) }, key, plaintext);
  return { ...header, salt: b64(salt), iv: b64(iv), ciphertext: b64(new Uint8Array(ct)) };
}
export async function openHistory(passphrase, envelope) {
  checkPassphrase(passphrase);
  const { header, salt, iv, ciphertext } = validateEnvelope(envelope);
  const key = await derive(passphrase, salt, header.iterations);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aadOf(header) }, key, ciphertext);
  let parsed;
  try { parsed = JSON.parse(dec.decode(pt)); }
  catch { throw new TypeError('Invalid history: plaintext is not JSON'); }
  // Re-validate after opening: a crafted vault gets no more trust than a
  // pasted import, and provenance is stamped manual_import regardless.
  return asManualImport(assertMetadataOnly(parsed));
}
