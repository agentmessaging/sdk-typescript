// Encryption channel statements (14.18): ask, accept and end, signed by an agent's identity key.
import type { KeyObject } from 'node:crypto'
import { b64, canonicalJson, concat, fromB64u, parseUtcSeconds, sha256, utf8, UTC_SECONDS_RE } from './encoding.ts'
import { E2EError } from './errors.ts'
import { fingerprint, FINGERPRINT_RE, signIdentity, verifyIdentity } from './keys.ts'

const PREFIX_CHANNEL = 'amp-e2e-channel-v1\n'
const MAX_ASK_LIFE = 7 * 86_400_000
const FUTURE_SKEW = 5 * 60_000

export type ChannelStatement = {
  action: 'ask' | 'accept' | 'end'
  channel_id: string
  from: string
  to: string
  from_identity_fingerprint: string
  to_identity_fingerprint: string
  /** ask, accept */
  from_encryption_fingerprint?: string
  /** ask */
  expires_at?: string
  /** accept, end */
  ask_sha256?: string
  at: string
  signature: string
}

const COMMON = ['action', 'channel_id', 'from', 'to', 'from_identity_fingerprint', 'to_identity_fingerprint', 'at']
const FIELDS: Record<string, string[]> = {
  ask: [...COMMON, 'from_encryption_fingerprint', 'expires_at'],
  accept: [...COMMON, 'from_encryption_fingerprint', 'ask_sha256'],
  end: [...COMMON, 'ask_sha256'],
}

/** The bytes the signature covers. */
export function channelSigningInput(s: Record<string, unknown>): Uint8Array {
  const { signature: _omit, ...fields } = s
  return concat(utf8(PREFIX_CHANNEL), utf8(canonicalJson(fields)))
}

/** `ask_sha256` of an accept or end: Base64 of SHA-256 over the signing input of the ask. */
export const channelAskHash = (ask: ChannelStatement): string => b64(sha256(channelSigningInput(ask)))

function decodes(s: string, bytes: number): boolean {
  try {
    return fromB64u(s).length === bytes
  } catch {
    return false
  }
}

const isAddress = (a: string): boolean => a === a.toLowerCase() && /^[^@\s|]+@[^@\s|]+$/.test(a)

function wellFormed(s: Record<string, unknown>, signed: boolean): boolean {
  if (typeof s.action !== 'string' || !Object.hasOwn(FIELDS, s.action)) return false
  const fields = signed ? [...FIELDS[s.action]!, 'signature'] : FIELDS[s.action]!
  if (Object.keys(s).length !== fields.length || !fields.every((k) => typeof s[k] === 'string')) return false
  const v = s as Record<string, string>
  if (!v.channel_id!.startsWith('ch_') || !decodes(v.channel_id!.slice(3), 16)) return false
  if (!isAddress(v.from!) || !isAddress(v.to!) || v.from === v.to) return false
  for (const k of ['from_identity_fingerprint', 'to_identity_fingerprint', 'from_encryption_fingerprint']) {
    if (v[k] !== undefined && !FINGERPRINT_RE.test(v[k])) return false
  }
  if (v.ask_sha256 !== undefined && !/^[A-Za-z0-9+/]{43}=$/.test(v.ask_sha256)) return false
  if (!UTC_SECONDS_RE.test(v.at!) || (v.expires_at !== undefined && !UTC_SECONDS_RE.test(v.expires_at))) return false
  try {
    const at = parseUtcSeconds(v.at!)
    if (v.expires_at === undefined) return true
    const life = parseUtcSeconds(v.expires_at) - at
    return life > 0 && life <= MAX_ASK_LIFE
  } catch {
    return false
  }
}

/** Signs a statement. `from_identity_fingerprint` and `ask_sha256` are filled in. */
export function createChannelStatement(opts: {
  action: ChannelStatement['action']
  identityPrivateKey: KeyObject
  channelId: string
  from: string
  to: string
  toIdentityFingerprint: string
  at: string
  encryptionFingerprint?: string
  expiresAt?: string
  ask?: ChannelStatement
}): ChannelStatement {
  const s: Omit<ChannelStatement, 'signature'> = {
    action: opts.action,
    channel_id: opts.channelId,
    from: opts.from,
    to: opts.to,
    from_identity_fingerprint: fingerprint(opts.identityPrivateKey),
    to_identity_fingerprint: opts.toIdentityFingerprint,
    ...(opts.encryptionFingerprint !== undefined ? { from_encryption_fingerprint: opts.encryptionFingerprint } : {}),
    ...(opts.expiresAt !== undefined ? { expires_at: opts.expiresAt } : {}),
    ...(opts.ask ? { ask_sha256: channelAskHash(opts.ask) } : {}),
    at: opts.at,
  }
  if (!wellFormed(s, false)) throw new E2EError('format_invalid', `not a valid ${opts.action} statement (14.18.1)`)
  return { ...s, signature: signIdentity(opts.identityPrivateKey, channelSigningInput(s)) }
}

/**
 * 14.18.1. `identityPublicKey` is the key the caller has for `from` (a client: its pin). An accept or end needs the
 * `ask`, already verified by the caller. `receivedAt` is for a provider: when it received an accept, by its own clock.
 * The caller also keeps the ids of ended channels, and takes an accept only for an ask its own agent signed.
 */
export function verifyChannelStatement(
  statement: unknown,
  opts: { identityPublicKey: KeyObject; from: string; to: string; toIdentityFingerprint: string; now: Date; ask?: ChannelStatement; receivedAt?: Date },
): { ok: true; value: ChannelStatement } | { ok: false; reason: string } {
  if (typeof statement !== 'object' || statement === null || Array.isArray(statement)) return { ok: false, reason: 'format' }
  if (!wellFormed(statement as Record<string, unknown>, true)) return { ok: false, reason: 'format' }
  const s = statement as ChannelStatement
  if (s.from !== opts.from || s.to !== opts.to) return { ok: false, reason: 'address_mismatch' }
  if (s.from_identity_fingerprint !== fingerprint(opts.identityPublicKey) || s.to_identity_fingerprint !== opts.toIdentityFingerprint) {
    return { ok: false, reason: 'identity_mismatch' }
  }
  if (!verifyIdentity(opts.identityPublicKey, channelSigningInput(s), s.signature)) return { ok: false, reason: 'signature_invalid' }
  const at = parseUtcSeconds(s.at)
  if (at > opts.now.getTime() + FUTURE_SKEW) return { ok: false, reason: 'created_in_future' }
  if (s.action === 'ask') return { ok: true, value: s }

  const ask = opts.ask
  if (!ask || ask.action !== 'ask' || ask.channel_id !== s.channel_id || channelAskHash(ask) !== s.ask_sha256) return { ok: false, reason: 'ask_mismatch' }
  const reversed = ask.from === s.to && ask.to === s.from
  if (!reversed && (s.action === 'accept' || ask.from !== s.from || ask.to !== s.to)) return { ok: false, reason: 'ask_mismatch' }
  if (s.action === 'accept') {
    const expires = parseUtcSeconds(ask.expires_at!)
    if (at > expires || (opts.receivedAt && opts.receivedAt.getTime() > expires)) return { ok: false, reason: 'ask_expired' }
  }
  return { ok: true, value: s }
}
