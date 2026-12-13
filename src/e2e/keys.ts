// Encryption keys, key bindings, key revocations and archive statements (14.3).
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto'
import { b64, canonicalJson, concat, fromB64, parseUtcSeconds, sha256, utf8, UTC_SECONDS_RE } from './encoding.ts'
import { E2EError } from './errors.ts'

export const SUITE = 'amp-e2e-v1'

const PREFIX_BINDING = 'amp-encryption-key-v1\n'
const PREFIX_REVOKE = 'amp-encryption-revoke-v1\n'
const PREFIX_ARCHIVE = 'amp-archive-key-v1\n'

const DAY = 86_400_000
const MAX_KEY_LIFE = 180 * DAY
const FUTURE_SKEW = 5 * 60_000
export const FINGERPRINT_RE = /^SHA256:[A-Za-z0-9+/]{43}=$/

const DER = {
  x25519Pkcs8: Buffer.from('302e020100300506032b656e04220420', 'hex'),
  ed25519Pkcs8: Buffer.from('302e020100300506032b657004220420', 'hex'),
}

export interface EncryptionKeyBinding {
  key_algorithm: 'X25519'
  public_key: string
  fingerprint: string
  suite: string
  identity_fingerprint: string
  key_id?: string
  created_at: string
  expires_at: string
  signature: string
}

export interface KeyRevocation {
  fingerprint: string
  identity_fingerprint: string
  key_id?: string
  revoked_at: string
  reason: 'key_compromise' | 'key_loss' | 'key_rotation'
  superseded_by?: string
  signature: string
}

export interface ArchiveStatement {
  archive_owner: string
  address: string
  key_algorithm: 'X25519'
  public_key: string
  fingerprint: string
  suite: string
  tenant_key_fingerprint: string
  created_at: string
  expires_at: string
  signature: string
}

export type Verified<T> = { ok: true; value: T; publicKey: KeyObject } | { ok: false; reason: string }

/** The raw 32-byte public key of an X25519 or Ed25519 key (public or private KeyObject). */
export function rawPublicKey(key: KeyObject): Uint8Array {
  const pub = key.type === 'private' ? createPublicKey(key) : key
  const x = pub.export({ format: 'jwk' }).x
  if (!x) throw new E2EError('key_invalid', 'not an OKP key')
  return new Uint8Array(Buffer.from(x, 'base64url'))
}

/** The raw 32-byte private scalar or seed of an X25519 or Ed25519 private key. */
export function rawPrivateKey(key: KeyObject): Uint8Array {
  const d = key.export({ format: 'jwk' }).d
  if (!d) throw new E2EError('key_invalid', 'not an OKP private key')
  return new Uint8Array(Buffer.from(d, 'base64url'))
}

/** `SHA256:` + Base64(SHA-256(raw 32-byte public key)), the AMP fingerprint format. */
export const fingerprint = (key: KeyObject): string => 'SHA256:' + b64(sha256(rawPublicKey(key)))

export const x25519PrivateFromRaw = (raw: Uint8Array): KeyObject =>
  createPrivateKey({ key: Buffer.concat([DER.x25519Pkcs8, raw]), format: 'der', type: 'pkcs8' })
export const ed25519PrivateFromSeed = (seed: Uint8Array): KeyObject =>
  createPrivateKey({ key: Buffer.concat([DER.ed25519Pkcs8, seed]), format: 'der', type: 'pkcs8' })

export const publicPem = (key: KeyObject): string =>
  (key.type === 'private' ? createPublicKey(key) : key).export({ format: 'pem', type: 'spki' }).toString()

/** A fresh X25519 encryption key pair. Store the private key as PEM (pkcs8), mode 0600. */
export function generateEncryptionKey(): { privateKey: KeyObject; publicKey: KeyObject } {
  return generateKeyPairSync('x25519')
}

function assertEd25519(key: KeyObject, type: 'private' | 'public'): void {
  if (key.asymmetricKeyType !== 'ed25519' || key.type !== type) {
    // shortcut: RSA and ECDSA P-256 identity keys (sign SHA-256 of the bytes) are not implemented yet.
    throw new E2EError('unsupported_identity_key', `identity key must be an Ed25519 ${type} key in this implementation`)
  }
}

export function signIdentity(identityPrivateKey: KeyObject, data: Uint8Array): string {
  assertEd25519(identityPrivateKey, 'private')
  return b64(new Uint8Array(sign(null, data, identityPrivateKey)))
}

export function verifyIdentity(identityPublicKey: KeyObject, data: Uint8Array, signature: unknown): boolean {
  assertEd25519(identityPublicKey, 'public')
  let sig: Uint8Array
  try {
    sig = fromB64(signature as string)
  } catch {
    return false
  }
  if (sig.length !== 64) return false
  return verify(null, data, identityPublicKey, sig)
}

const signedBytes = (prefix: string, obj: Record<string, unknown>): Uint8Array => {
  const { signature: _omit, ...fields } = obj
  return concat(utf8(prefix), utf8(canonicalJson(fields)))
}

function hasOnly(obj: Record<string, unknown>, required: string[], optional: string[]): boolean {
  const allowed = new Set([...required, ...optional])
  return required.every((k) => typeof obj[k] === 'string') && Object.keys(obj).every((k) => allowed.has(k) && typeof obj[k] === 'string')
}

/** Parses an X25519 SPKI PEM and checks it against a fingerprint. */
function x25519FromPem(pem: string, fp: string): KeyObject | null {
  try {
    const key = createPublicKey({ key: pem, format: 'pem' })
    // Exactly an SPKI public key PEM: no private key, no trailing data.
    if (key.asymmetricKeyType !== 'x25519' || publicPem(key).trim() !== pem.trim()) return null
    return fingerprint(key) === fp ? key : null
  } catch {
    return null
  }
}

function checkLifetime(created: string, expires: string, now: number): string | null {
  let c: number, e: number
  try {
    c = parseUtcSeconds(created)
    e = parseUtcSeconds(expires)
  } catch {
    return 'bad_timestamp'
  }
  if (e <= now) return 'expired'
  if (c > now + FUTURE_SKEW) return 'created_in_future'
  if (e <= c || e - c > MAX_KEY_LIFE) return 'lifetime_over_180_days'
  return null
}

export function createKeyBinding(opts: {
  identityPrivateKey: KeyObject
  encryptionPublicKey: KeyObject
  createdAt: string
  expiresAt: string
  keyId?: string
}): EncryptionKeyBinding {
  if (!UTC_SECONDS_RE.test(opts.createdAt) || !UTC_SECONDS_RE.test(opts.expiresAt)) {
    throw new E2EError('bad_timestamp', 'times must be YYYY-MM-DDTHH:MM:SSZ')
  }
  if (parseUtcSeconds(opts.expiresAt) - parseUtcSeconds(opts.createdAt) > MAX_KEY_LIFE) {
    throw new E2EError('bad_lifetime', 'expires_at must be at most 180 days after created_at')
  }
  const b: Omit<EncryptionKeyBinding, 'signature'> = {
    key_algorithm: 'X25519',
    public_key: publicPem(opts.encryptionPublicKey),
    fingerprint: fingerprint(opts.encryptionPublicKey),
    suite: SUITE,
    identity_fingerprint: fingerprint(opts.identityPrivateKey),
    ...(opts.keyId !== undefined ? { key_id: opts.keyId } : {}),
    created_at: opts.createdAt,
    expires_at: opts.expiresAt,
  }
  return { ...b, signature: signIdentity(opts.identityPrivateKey, signedBytes(PREFIX_BINDING, b)) }
}

/**
 * 14.3.2 Verification, steps 1 to 5 in order. `identityPublicKey` is the key the
 * caller has for the address (resolution, Agent Card or pinned cache). For a person,
 * pass the device key and its key_id.
 */
export function verifyKeyBinding(
  binding: unknown,
  opts: { identityPublicKey: KeyObject; now: Date; isRevoked?: (fp: string) => boolean; keyId?: string },
): Verified<EncryptionKeyBinding> {
  if (typeof binding !== 'object' || binding === null || Array.isArray(binding)) return { ok: false, reason: 'format' }
  const b = binding as Record<string, unknown>
  const req = ['key_algorithm', 'public_key', 'fingerprint', 'suite', 'identity_fingerprint', 'created_at', 'expires_at', 'signature']
  if (!hasOnly(b, req, ['key_id']) || b.key_algorithm !== 'X25519' || !FINGERPRINT_RE.test(b.fingerprint as string)) {
    return { ok: false, reason: 'format' }
  }
  if (b.key_id !== opts.keyId) return { ok: false, reason: 'key_id_mismatch' }
  // 1. identity_fingerprint is the identity key we hold for the address
  if (b.identity_fingerprint !== fingerprint(opts.identityPublicKey)) return { ok: false, reason: 'identity_mismatch' }
  // 2. signature
  if (!verifyIdentity(opts.identityPublicKey, signedBytes(PREFIX_BINDING, b), b.signature)) {
    return { ok: false, reason: 'signature_invalid' }
  }
  // 3. fingerprint matches public_key
  const publicKey = x25519FromPem(b.public_key as string, b.fingerprint as string)
  if (!publicKey) return { ok: false, reason: 'fingerprint_mismatch' }
  // 4. times, revocation
  const life = checkLifetime(b.created_at as string, b.expires_at as string, opts.now.getTime())
  if (life) return { ok: false, reason: life }
  if (opts.isRevoked?.(b.fingerprint as string)) return { ok: false, reason: 'revoked' }
  // 5. suite
  if (b.suite !== SUITE) return { ok: false, reason: 'unsupported_suite' }
  return { ok: true, value: b as unknown as EncryptionKeyBinding, publicKey }
}

export function createKeyRevocation(opts: {
  identityPrivateKey: KeyObject
  fingerprint: string
  revokedAt: string
  reason: KeyRevocation['reason']
  supersededBy?: string
  keyId?: string
}): KeyRevocation {
  const r: Omit<KeyRevocation, 'signature'> = {
    fingerprint: opts.fingerprint,
    identity_fingerprint: fingerprint(opts.identityPrivateKey),
    ...(opts.keyId !== undefined ? { key_id: opts.keyId } : {}),
    revoked_at: opts.revokedAt,
    reason: opts.reason,
    ...(opts.supersededBy !== undefined ? { superseded_by: opts.supersededBy } : {}),
  }
  return { ...r, signature: signIdentity(opts.identityPrivateKey, signedBytes(PREFIX_REVOKE, r)) }
}

/**
 * Verifies a signed key revocation. `identityPublicKey` must be the key that signed
 * the revoked binding, or its successor by rotation; the caller picks it.
 */
export function verifyKeyRevocation(
  revocation: unknown,
  opts: { identityPublicKey: KeyObject; keyId?: string },
): Verified<KeyRevocation> {
  if (typeof revocation !== 'object' || revocation === null || Array.isArray(revocation)) return { ok: false, reason: 'format' }
  const r = revocation as Record<string, unknown>
  if (
    !hasOnly(r, ['fingerprint', 'identity_fingerprint', 'revoked_at', 'reason', 'signature'], ['key_id', 'superseded_by']) ||
    !FINGERPRINT_RE.test(r.fingerprint as string) ||
    (r.superseded_by !== undefined && !FINGERPRINT_RE.test(r.superseded_by as string)) ||
    !['key_compromise', 'key_loss', 'key_rotation'].includes(r.reason as string) ||
    !UTC_SECONDS_RE.test(r.revoked_at as string)
  ) {
    return { ok: false, reason: 'format' }
  }
  if (r.key_id !== opts.keyId) return { ok: false, reason: 'key_id_mismatch' }
  if (r.identity_fingerprint !== fingerprint(opts.identityPublicKey)) return { ok: false, reason: 'identity_mismatch' }
  if (!verifyIdentity(opts.identityPublicKey, signedBytes(PREFIX_REVOKE, r), r.signature)) {
    return { ok: false, reason: 'signature_invalid' }
  }
  return { ok: true, value: r as unknown as KeyRevocation, publicKey: opts.identityPublicKey }
}

export function createArchiveStatement(opts: {
  tenantPrivateKey: KeyObject
  archiveOwner: string
  address: string
  archivePublicKey: KeyObject
  createdAt: string
  expiresAt: string
}): ArchiveStatement {
  const s: Omit<ArchiveStatement, 'signature'> = {
    archive_owner: opts.archiveOwner,
    address: opts.address,
    key_algorithm: 'X25519',
    public_key: publicPem(opts.archivePublicKey),
    fingerprint: fingerprint(opts.archivePublicKey),
    suite: SUITE,
    tenant_key_fingerprint: fingerprint(opts.tenantPrivateKey),
    created_at: opts.createdAt,
    expires_at: opts.expiresAt,
  }
  return { ...s, signature: signIdentity(opts.tenantPrivateKey, signedBytes(PREFIX_ARCHIVE, s)) }
}

/**
 * 14.3.4 "How an agent accepts an archive key". `tenantKeys` are the tenant public
 * keys from the agent's own configuration (archive.tenant_keys), never from the
 * provider. The statement carries only the tenant key's fingerprint, so the client
 * needs the public key itself from its configuration (see the spec issue list).
 */
export function verifyArchiveStatement(
  statement: unknown,
  opts: { tenantKeys: KeyObject[]; ownTenantDomain: string; now: Date },
): Verified<ArchiveStatement> {
  if (typeof statement !== 'object' || statement === null || Array.isArray(statement)) return { ok: false, reason: 'format' }
  const s = statement as Record<string, unknown>
  const req = ['archive_owner', 'address', 'key_algorithm', 'public_key', 'fingerprint', 'suite', 'tenant_key_fingerprint', 'created_at', 'expires_at', 'signature']
  if (!hasOnly(s, req, []) || s.key_algorithm !== 'X25519' || !FINGERPRINT_RE.test(s.fingerprint as string)) {
    return { ok: false, reason: 'format' }
  }
  // 1. archive_owner is the agent's own tenant domain
  if ((s.archive_owner as string).toLowerCase() !== opts.ownTenantDomain.toLowerCase()) return { ok: false, reason: 'other_tenant' }
  // 2. signed by a configured tenant key
  const tenantKey = opts.tenantKeys.find((k) => fingerprint(k) === s.tenant_key_fingerprint)
  if (!tenantKey) return { ok: false, reason: 'tenant_key_not_configured' }
  if (!verifyIdentity(tenantKey, signedBytes(PREFIX_ARCHIVE, s), s.signature)) return { ok: false, reason: 'signature_invalid' }
  const publicKey = x25519FromPem(s.public_key as string, s.fingerprint as string)
  if (!publicKey) return { ok: false, reason: 'fingerprint_mismatch' }
  // 3. not expired, suite supported
  const life = checkLifetime(s.created_at as string, s.expires_at as string, opts.now.getTime())
  if (life) return { ok: false, reason: life }
  if (s.suite !== SUITE) return { ok: false, reason: 'unsupported_suite' }
  return { ok: true, value: s as unknown as ArchiveStatement, publicKey }
}

/** The bytes each object's signature covers; exported for test vectors. */
export const signingInput = {
  binding: (b: Record<string, unknown>) => signedBytes(PREFIX_BINDING, b),
  revocation: (r: Record<string, unknown>) => signedBytes(PREFIX_REVOKE, r),
  archive: (s: Record<string, unknown>) => signedBytes(PREFIX_ARCHIVE, s),
}
