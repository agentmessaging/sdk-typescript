// 14.6 Receiving an encrypted message. Steps 1 to 11 in order; the first failure
// stops processing, and the content is never returned for a failed message.
import { timingSafeEqual, type KeyObject } from 'node:crypto'
import { b64, canonicalJson, fromB64, fromB64u, fromUtf8, parseUtcSeconds, payloadHash, sha256, utcSeconds, utf8, UTC_SECONDS_RE } from './encoding.ts'
import type { OpenFailure } from './errors.ts'
import { decryptContent, keySchedule, unwrapKey, wrapInfo } from './crypto.ts'
import { fingerprint, FINGERPRINT_RE, SUITE, verifyIdentity } from './keys.ts'
import { unpad } from './padding.ts'
import { ENCRYPTED_MESSAGE_TEXT, innerCanonical, MAX_RECIPIENTS, PRIORITIES, providerAttachmentIds, type EncryptedPayload, type SealedContent } from './seal.ts'

const MIN = 60_000
/** Relay TTL (7 days, 05 - Routing) plus 5 minutes: the step 9b window and the step 10 cache life. */
export const REPLAY_WINDOW_MS = 7 * 24 * 60 * MIN + 5 * MIN
const ID_TTL_MS = 24 * 60 * MIN

/**
 * Replay cache. Persist it across restarts in production (07 - Replay Protection).
 * `addIfAbsent` MUST be atomic: if any key is present it adds nothing and returns false,
 * else it adds every key and returns true. Two intakes of one message at the same time
 * then cannot both be accepted. A store shared between processes needs a lock or a
 * unique-insert transaction for it.
 */
export interface ReplayStore {
  has(key: string): boolean | Promise<boolean>
  addIfAbsent(entries: Array<{ key: string; expiresAtMs: number }>): boolean | Promise<boolean>
}

export class MemoryReplayStore implements ReplayStore {
  #m = new Map<string, number>()
  #now: () => number
  constructor(now: () => number = Date.now) {
    this.#now = now
  }
  has(key: string): boolean {
    const exp = this.#m.get(key)
    if (exp === undefined) return false
    if (exp > this.#now()) return true
    this.#m.delete(key)
    return false
  }
  // Synchronous, so atomic within one JavaScript process.
  addIfAbsent(entries: Array<{ key: string; expiresAtMs: number }>): boolean {
    if (entries.some((e) => this.has(e.key))) return false
    for (const e of entries) this.#m.set(e.key, e.expiresAtMs)
    return true
  }
}

export interface E2ERecord {
  encrypted: true
  suite?: string
  recipient_key?: string
  archive_keys?: string[]
  unknown_keys?: string[]
  sent_at?: string
  /** The sealed nonce, needed with sent_at to verify the inner signature again (not in the 14.6.1 table: spec issue). */
  nonce?: string
  key_id?: string
  outer_signature?: string
  outer_payload_hash?: string
  ciphertext_sha256?: string
  inner_signature_sha256?: string
  decrypted_at?: string
  history?: boolean
  error?: OpenFailure
}

export interface OpenInput {
  /** The message as received: { envelope, payload }. */
  message: unknown
  /** The sender's identity key (for a person sender, the device key named by envelope.key_id), resolved and pinned by the caller. */
  senderPublicKey: KeyObject
  ownAddress: string
  /** Own encryption private keys (an archive passes its archive key). */
  ownKeys: KeyObject[]
  /** When the agent's own runtime first received the message (local.received_at). Never a remote provider's time. */
  receivedAt: Date
  replay: ReplayStore
  /** Retrieved from a relay queue: the v1 5-minute timestamp window of step 11 does not apply. */
  fromRelay?: boolean
  /** The reader is a person; a message from its own address is its sent copy (step 8a exception). */
  ownIsPerson?: boolean
  /** Open as a tenant archive: skips steps 8a, 9, 10 and 11 (14.3.4). */
  asArchive?: boolean
  /** Keep a message older than the step 9b window, marked history (shown, never acted on). */
  allowHistory?: boolean
  /** Other keys the reader knows: its person's other devices, the sender's devices, its accepted archive key. */
  knownKeys?: string[]
  now?: Date
}

export interface StoredMessage {
  envelope: Record<string, unknown>
  payload: Record<string, unknown>
  security: { payload_hash: string; verified_at: string; e2e: E2ERecord }
}

export type OpenResult =
  | { ok: true; stored: StoredMessage; e2e: E2ERecord }
  | { ok: false; error: OpenFailure; step: number; e2e: E2ERecord }

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
/** 04: IDs are opaque; only reject what is unsafe in a file path. */
const safeId = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 128 && !/[\/\\\0|]|\.\./.test(v)
const onlyKeys = (o: Record<string, unknown>, allowed: string[]) => Object.keys(o).every((k) => allowed.includes(k))

class Fail extends Error {
  readonly reason: OpenFailure
  readonly step: number
  constructor(reason: OpenFailure, step: number) {
    super(reason)
    this.reason = reason
    this.step = step
  }
}

/** "amp/0.2 or later" that this implementation knows (14.15). */
function versionOk(v: unknown): boolean {
  const m = typeof v === 'string' ? /^amp\/(\d+)\.(\d+)$/.exec(v) : null
  if (!m) return false
  // shortcut: only amp/0.2 is implemented; a later version is rejected until it is.
  return Number(m[1]) === 0 && Number(m[2]) === 2
}

function decodeExact(s: unknown, len?: number): Uint8Array {
  const b = fromB64u(s as string)
  if (len !== undefined && b.length !== len) throw new Error('length')
  return b
}

/** Step 2: the envelope rules of 14.4 and the object of 14.5.3. */
function checkFormat(env: Record<string, unknown>, payload: unknown): EncryptedPayload {
  const F = () => new Fail('format_invalid', 2)
  if (!versionOk(env.version)) throw F()
  // No NUL or |: they separate fields in info, aad and the signed strings.
  for (const a of [env.from, env.to]) if (typeof a !== 'string' || !a || a !== a.toLowerCase() || /[\0|]/.test(a)) throw F()
  // 14.4: visible subject is the fixed string, in_reply_to is omitted (see spec issue list)
  if (env.subject !== 'encrypted' || env.in_reply_to !== undefined) throw F()
  if (!isObj(payload) || !onlyKeys(payload, ['type', 'message', 'encrypted'])) throw F()
  if (payload.type !== 'encrypted' || payload.message !== ENCRYPTED_MESSAGE_TEXT || !isObj(payload.encrypted)) throw F()
  const e = payload.encrypted
  if (!onlyKeys(e, ['suite', 'recipients', 'key_commitment', 'ciphertext', 'attachment_ids', 'sent_at', 'nonce'])) throw F()
  if (e.suite !== SUITE || !Array.isArray(e.recipients) || e.recipients.length < 1 || e.recipients.length > MAX_RECIPIENTS) throw F()
  const seen = new Set<string>()
  for (const r of e.recipients) {
    if (!isObj(r) || !onlyKeys(r, ['fingerprint', 'enc', 'wrapped_key', 'role'])) throw F()
    if (typeof r.fingerprint !== 'string' || !FINGERPRINT_RE.test(r.fingerprint) || seen.has(r.fingerprint)) throw F()
    seen.add(r.fingerprint)
    if (r.role !== undefined && r.role !== 'archive') throw F()
    try {
      decodeExact(r.enc, 32)
      decodeExact(r.wrapped_key, 48)
    } catch {
      throw F()
    }
  }
  try {
    decodeExact(e.key_commitment, 32)
    decodeExact(e.ciphertext)
  } catch {
    throw F()
  }
  if (e.attachment_ids !== undefined) {
    const ids = e.attachment_ids
    if (!Array.isArray(ids) || ids.length > 10 || new Set(ids).size !== ids.length) throw F()
    if (!ids.every(safeId)) throw F()
  }
  if ((e.sent_at === undefined) !== (e.nonce === undefined)) throw F()
  // 14.5.3: REQUIRED for a person sender (envelope.key_id), omitted by others
  if ((env.key_id !== undefined) !== (e.sent_at !== undefined)) throw F()
  if (e.sent_at !== undefined && (typeof e.sent_at !== 'string' || !UTC_SECONDS_RE.test(e.sent_at))) throw F()
  if (e.nonce !== undefined && (typeof e.nonce !== 'string' || e.nonce.length < 22)) throw F()
  return payload as unknown as EncryptedPayload
}

/** Step 6: canonical JSON, no duplicate keys, and the sealed content shape. */
function parseSealed(plain: Uint8Array): SealedContent {
  const F = () => new Fail('format_invalid', 6)
  let text: string, obj: unknown
  try {
    text = fromUtf8(plain)
    obj = JSON.parse(text)
  } catch {
    throw F()
  }
  // A duplicate key, extra whitespace, escaped non-ASCII or any other non-canonical
  // byte makes the re-serialized bytes differ.
  let again: string
  try {
    again = canonicalJson(obj)
  } catch {
    throw F()
  }
  if (again !== text || !isObj(obj)) throw F()
  const s = obj
  if (!onlyKeys(s, ['subject', 'priority', 'in_reply_to', 'sent_at', 'nonce', 'payload', 'key_id', 'signature'])) throw F()
  if (typeof s.subject !== 'string' || s.subject.length < 1 || [...s.subject].length > 256) throw F()
  if (!PRIORITIES.includes(s.priority as never)) throw F()
  if (s.in_reply_to !== undefined && (typeof s.in_reply_to !== 'string' || !/^msg_[0-9]+_[a-zA-Z0-9]+$/.test(s.in_reply_to))) throw F()
  if (typeof s.sent_at !== 'string' || !UTC_SECONDS_RE.test(s.sent_at)) throw F()
  if (typeof s.nonce !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(s.nonce)) throw F()
  try {
    fromB64u(s.nonce)
  } catch {
    throw F()
  }
  if (!isObj(s.payload) || typeof s.payload.type !== 'string' || typeof s.payload.message !== 'string') throw F()
  if (s.key_id !== undefined && (typeof s.key_id !== 'string' || s.key_id.length < 1 || s.key_id.length > 128)) throw F()
  if (typeof s.signature !== 'string') throw F()
  return s as unknown as SealedContent
}

export async function open(input: OpenInput): Promise<OpenResult> {
  try {
    return await openSteps(input)
  } catch (err) {
    if (err instanceof Fail) return { ok: false, error: err.reason, step: err.step, e2e: { encrypted: true, error: err.reason } }
    throw err
  }
}

async function openSteps(input: OpenInput): Promise<OpenResult> {
  const msg = input.message
  if (!isObj(msg) || !isObj(msg.envelope)) throw new Fail('format_invalid', 2)
  const env = msg.envelope
  const recv = input.receivedAt.getTime()

  // 1. Outer signature, exactly as for v1
  let outerHash: string
  try {
    outerHash = payloadHash(msg.payload)
    const canon = [env.from, env.to, env.subject, env.priority, env.in_reply_to ?? '', outerHash]
    if (!canon.every((f) => typeof f === 'string')) throw new Error()
    if (!verifyIdentity(input.senderPublicKey, utf8(canon.join('|')), env.signature)) throw new Error()
  } catch {
    throw new Fail('signature_invalid', 1)
  }
  const from = env.from as string
  const to = env.to as string

  // 2. Format
  const p = checkFormat(env, msg.payload)
  const e = p.encrypted

  // 3. Unwrap the content key with an own key
  const own = input.ownKeys.map((k) => ({ key: k, fp: fingerprint(k) }))
  let contentKey: Uint8Array | undefined
  let recipientKey: string | undefined
  for (const r of e.recipients) {
    const mine = own.find((o) => o.fp === r.fingerprint)
    if (!mine) continue
    try {
      contentKey = await unwrapKey(mine.key, wrapInfo(from, to, r.fingerprint), fromB64u(r.enc), fromB64u(r.wrapped_key))
      if (contentKey.length !== 32) throw new Error()
      recipientKey = r.fingerprint
      break
    } catch {
      contentKey = undefined
    }
  }
  if (!contentKey || !recipientKey) throw new Fail('decryption_failed', 3)

  let sealedBytes: Uint8Array
  const ciphertext = fromB64u(e.ciphertext)
  try {
    // 4. Key commitment, constant time
    const { aeadKey, keyCommitment } = keySchedule(contentKey)
    if (!timingSafeEqual(keyCommitment, fromB64u(e.key_commitment))) throw new Fail('decryption_failed', 4)
    // 5. Decrypt and check the padding
    try {
      sealedBytes = unpad(decryptContent(aeadKey, from, to, ciphertext))
    } catch {
      throw new Fail('decryption_failed', 5)
    } finally {
      aeadKey.fill(0)
    }
  } finally {
    contentKey.fill(0)
  }

  // 6. Canonical sealed content
  const sealed = parseSealed(sealedBytes)

  // 7. Inner signature, over the envelope's from and to
  const innerHash = payloadHash(sealed.payload)
  const innerString = innerCanonical({ from, to, subject: sealed.subject, priority: sealed.priority, in_reply_to: sealed.in_reply_to, sent_at: sealed.sent_at, nonce: sealed.nonce, payloadHash: innerHash })
  if (!verifyIdentity(input.senderPublicKey, utf8(innerString), sealed.signature)) throw new Fail('signature_invalid', 7)

  // 8. Bindings
  const B = () => new Fail('binding_mismatch', 8)
  if (!input.asArchive && to !== input.ownAddress && !(input.ownIsPerson && from === input.ownAddress)) throw B()
  if (sealed.priority !== env.priority) throw B()
  if (sealed.key_id !== env.key_id) throw B()
  let sealedIds: string[]
  try {
    sealedIds = providerAttachmentIds(sealed.payload)
  } catch {
    throw B()
  }
  const visibleIds = new Set(e.attachment_ids ?? [])
  if (new Set(sealedIds).size !== sealedIds.length || sealedIds.length !== visibleIds.size || !sealedIds.every((id) => visibleIds.has(id))) throw B()

  const ctHash = b64(sha256(ciphertext))
  const sigHash = b64(sha256(fromB64(sealed.signature)))
  let history = false

  if (!input.asArchive) {
    // 9. sent_at against the provider's timestamp and the agent's own clock
    const R = () => new Fail('replay', 9)
    if (e.sent_at !== undefined && e.sent_at !== sealed.sent_at) throw R()
    let sent: number, ts: number
    try {
      sent = parseUtcSeconds(sealed.sent_at)
      ts = Date.parse(env.timestamp as string)
    } catch {
      throw R()
    }
    if (typeof env.timestamp !== 'string' || Number.isNaN(ts)) throw R()
    if (sent > ts + MIN || sent < ts - 5 * MIN) throw R()
    if (sent > recv + MIN) throw R()
    if (sent < recv - REPLAY_WINDOW_MS) {
      // History mode: kept after steps 1 to 8, never acted on.
      if (!input.allowHistory) throw R()
      history = true
    }

    if (!history) {
      // 10. Ciphertext and inner signature caches
      if ((await input.replay.has('ct:' + ctHash)) || (await input.replay.has('sig:' + sigHash))) throw new Fail('replay', 10)
      // 11. v1 replay rules on envelope.id and timestamp
      const id = env.id
      if (!safeId(id) || (await input.replay.has('id:' + id))) throw new Fail('replay', 11)
      if (!input.fromRelay && (ts < recv - 5 * MIN || ts > recv + MIN)) throw new Fail('replay', 11)
      // Record only once every check has passed, so a rejected message cannot block the real one.
      // Long enough that 9b rejects the message on its own before the entry expires.
      const until = Math.max(recv, sent) + REPLAY_WINDOW_MS + MIN
      // The checks above give the precise step; this atomic add closes the race between two intakes.
      const added = await input.replay.addIfAbsent([
        { key: 'ct:' + ctHash, expiresAtMs: until },
        { key: 'sig:' + sigHash, expiresAtMs: until },
        { key: 'id:' + id, expiresAtMs: recv + ID_TTL_MS },
      ])
      if (!added) throw new Fail('replay', 10)
    }
  }

  // Unknown entries: every listed key can read the message.
  const known = new Set([...own.map((o) => o.fp), ...(input.knownKeys ?? [])])
  const unknown = e.recipients.filter((r) => !known.has(r.fingerprint)).map((r) => r.fingerprint)
  const archive = e.recipients.filter((r) => r.role === 'archive').map((r) => r.fingerprint)

  const now = utcSeconds(input.now ?? new Date())
  const e2e: E2ERecord = {
    encrypted: true,
    suite: e.suite,
    recipient_key: recipientKey,
    ...(archive.length ? { archive_keys: archive } : {}),
    ...(unknown.length ? { unknown_keys: unknown } : {}),
    sent_at: sealed.sent_at,
    nonce: sealed.nonce,
    ...(sealed.key_id !== undefined ? { key_id: sealed.key_id } : {}),
    outer_signature: env.signature as string,
    outer_payload_hash: outerHash,
    ciphertext_sha256: ctHash,
    inner_signature_sha256: sigHash,
    decrypted_at: now,
    ...(history ? { history: true } : {}),
  }
  // 14.6.1 Stored form: what the inner signature signed.
  const { in_reply_to: _visible, ...rest } = env
  const envelope: Record<string, unknown> = { ...rest, subject: sealed.subject, signature: sealed.signature }
  if (sealed.in_reply_to !== undefined) envelope.in_reply_to = sealed.in_reply_to
  // trust_level is left to the caller: the Trust Level Algorithm on the inner signature and the sender's tenant.
  return { ok: true, stored: { envelope, payload: sealed.payload, security: { payload_hash: innerHash, verified_at: now, e2e } }, e2e }
}
