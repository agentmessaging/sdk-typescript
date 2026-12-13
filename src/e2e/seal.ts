// 14.5 Sending an encrypted message: sign, encrypt, sign.
import { randomBytes, type KeyObject } from 'node:crypto'
import { b64u, canonicalJson, payloadHash, utcSeconds, utf8, UTC_SECONDS_RE } from './encoding.ts'
import { E2EError } from './errors.ts'
import { encryptContent, keySchedule, wrapInfo, wrapKey } from './crypto.ts'
import { fingerprint, signIdentity, SUITE } from './keys.ts'
import { pad } from './padding.ts'

export const ENCRYPTED_MESSAGE_TEXT = 'This message is end-to-end encrypted (AMP Section 14).'
export const PRIORITIES = ['urgent', 'high', 'normal', 'low'] as const
export type Priority = (typeof PRIORITIES)[number]
export const MAX_RECIPIENTS = 16
const MAX_MESSAGE_BYTES = 512 * 1024

export interface SealedContent {
  subject: string
  priority: Priority
  in_reply_to?: string
  sent_at: string
  nonce: string
  payload: Record<string, unknown>
  key_id?: string
  signature: string
}

export interface RecipientEntry {
  fingerprint: string
  enc: string
  wrapped_key: string
  role?: 'archive'
}

export interface EncryptedPayload {
  type: 'encrypted'
  message: string
  encrypted: {
    suite: string
    recipients: RecipientEntry[]
    key_commitment: string
    ciphertext: string
    attachment_ids?: string[]
    sent_at?: string
    nonce?: string
  }
}

export interface SealInput {
  from: string
  to: string
  subject: string
  priority: Priority
  inReplyTo?: string
  /** A v1 payload (type, message, context, attachments). */
  payload: Record<string, unknown>
  /** The sender's Ed25519 identity key (for a person, the device key). */
  identityPrivateKey: KeyObject
  /** Recipient keys from verified bindings, newest first. */
  recipients: Array<{ publicKey: KeyObject; role?: 'archive' }>
  /** Person senders: the device key_id. Also turns on encrypted.sent_at and encrypted.nonce. */
  keyId?: string
  now?: Date
}

/** Fixed randomness, for test vectors only. Never pass this in production. */
export interface UnsafeDeterminism {
  sealedNonce: Uint8Array
  contentKey: Uint8Array
  ephemeralIkm: Uint8Array[]
  personNonce?: Uint8Array
}

export interface SealResult {
  /** Envelope fields the client sets; the provider adds id, timestamp, thread_id. */
  envelope: { version: 'amp/0.2'; from: string; to: string; subject: 'encrypted'; priority: Priority; signature: string; key_id?: string }
  payload: EncryptedPayload
  /** The sealed content, for the sender's own plaintext copy (14.5.6 step 8). */
  sealed: SealedContent
  outerPayloadHash: string
}

export const innerCanonical = (f: {
  from: string
  to: string
  subject: string
  priority: string
  in_reply_to?: string
  sent_at: string
  nonce: string
  payloadHash: string
}): string =>
  'amp-e2e-v1-inner\n' + [f.from, f.to, f.subject, f.priority, f.in_reply_to ?? '', f.sent_at, f.nonce, f.payloadHash].join('|')

export const outerCanonical = (from: string, to: string, priority: string, hash: string): string =>
  `${from}|${to}|encrypted|${priority}||${hash}`

/** IDs of `provider` attachments (storage absent or "provider") in a v1 payload. */
export function providerAttachmentIds(payload: Record<string, unknown>): string[] {
  const atts = payload.attachments
  if (atts === undefined) return []
  if (!Array.isArray(atts)) throw new Error('attachments is not an array')
  return atts
    .filter((a) => a?.storage === undefined || a?.storage === 'provider')
    .map((a) => {
      if (typeof a?.id !== 'string') throw new Error('provider attachment without id')
      return a.id as string
    })
}

function validate(i: SealInput): void {
  for (const [name, addr] of [['from', i.from], ['to', i.to]] as const) {
    if (typeof addr !== 'string' || !addr || addr !== addr.toLowerCase() || addr.includes('\0') || addr.includes('|')) {
      throw new E2EError('bad_address', `${name} must be a lowercase address`)
    }
  }
  if (i.from === '_provider' || i.to === '_provider') throw new E2EError('plaintext_only', 'messages to or from _provider are never encrypted')
  if (typeof i.subject !== 'string' || i.subject.length < 1 || [...i.subject].length > 256) throw new E2EError('bad_subject', 'subject must be 1 to 256 characters')
  if (!PRIORITIES.includes(i.priority)) throw new E2EError('bad_priority', 'unknown priority')
  if (typeof i.payload?.type !== 'string' || typeof i.payload?.message !== 'string') throw new E2EError('bad_payload', 'payload needs type and message')
  if (i.payload.type === 'encrypted') throw new E2EError('bad_payload', 'payload type "encrypted" is reserved')
  if (i.recipients.length < 1 || i.recipients.length > MAX_RECIPIENTS) throw new E2EError('bad_recipients', `1 to ${MAX_RECIPIENTS} recipient keys`)
  if (!i.recipients.every((r) => r.publicKey?.asymmetricKeyType === 'x25519')) throw new E2EError('bad_recipients', 'recipient keys must be X25519')
  if (i.recipients.filter((r) => r.role === 'archive').length > 1) throw new E2EError('bad_recipients', 'at most one archive entry')
  // 14.5.2 states no other field rule for in_reply_to; keep a v1 message id shape
  if (i.inReplyTo !== undefined && !/^msg_[0-9]+_[a-zA-Z0-9]+$/.test(i.inReplyTo)) throw new E2EError('bad_in_reply_to', 'in_reply_to is not a message id')
}

export function seal(input: SealInput): Promise<SealResult> {
  return sealWith(input)
}

/** Internal: seal with fixed randomness for test vectors. Not exported from the package index. */
export async function sealWith(input: SealInput, unsafe?: UnsafeDeterminism): Promise<SealResult> {
  validate(input)
  const { from, to, priority } = input
  const rand = (n: number, fixed?: Uint8Array) => (fixed ? Uint8Array.from(fixed) : new Uint8Array(randomBytes(n)))

  const fps = input.recipients.map((r) => fingerprint(r.publicKey))
  if (new Set(fps).size !== fps.length) throw new E2EError('bad_recipients', 'a recipient key is listed twice')
  if (unsafe && unsafe.ephemeralIkm.length !== fps.length) throw new E2EError('bad_test_input', 'one ephemeral ikm per recipient')

  // 1. Inner sign
  const sentAt = utcSeconds(input.now ?? new Date())
  if (!UTC_SECONDS_RE.test(sentAt)) throw new E2EError('bad_time', 'sent_at out of range')
  const nonce = b64u(rand(16, unsafe?.sealedNonce))
  const innerHash = payloadHash(input.payload)
  const unsigned = {
    subject: input.subject,
    priority,
    ...(input.inReplyTo !== undefined ? { in_reply_to: input.inReplyTo } : {}),
    sent_at: sentAt,
    nonce,
    payload: input.payload,
    ...(input.keyId !== undefined ? { key_id: input.keyId } : {}),
  }
  const innerSig = signIdentity(
    input.identityPrivateKey,
    utf8(innerCanonical({ from, to, subject: input.subject, priority, in_reply_to: input.inReplyTo, sent_at: sentAt, nonce, payloadHash: innerHash })),
  )
  const sealed: SealedContent = { ...unsigned, signature: innerSig }

  // 2. Pad, derive, encrypt, wrap
  const padded = pad(utf8(canonicalJson(sealed)))
  const contentKey = rand(32, unsafe?.contentKey)
  try {
    const { aeadKey, keyCommitment } = keySchedule(contentKey)
    const ciphertext = encryptContent(aeadKey, from, to, padded)
    aeadKey.fill(0)
    const recipients: RecipientEntry[] = []
    for (const [n, r] of input.recipients.entries()) {
      const fp = fps[n]!
      const { enc, wrappedKey } = await wrapKey(r.publicKey, wrapInfo(from, to, fp), contentKey, unsafe?.ephemeralIkm[n])
      recipients.push({ fingerprint: fp, enc: b64u(enc), wrapped_key: b64u(wrappedKey), ...(r.role ? { role: r.role } : {}) })
    }

    const attachmentIds = providerAttachmentIds(input.payload)
    const payload: EncryptedPayload = {
      type: 'encrypted',
      message: ENCRYPTED_MESSAGE_TEXT,
      encrypted: {
        suite: SUITE,
        recipients,
        key_commitment: b64u(keyCommitment),
        ciphertext: b64u(ciphertext),
        ...(attachmentIds.length ? { attachment_ids: attachmentIds } : {}),
        ...(input.keyId !== undefined ? { sent_at: sentAt, nonce: b64u(rand(16, unsafe?.personNonce)) } : {}),
      },
    }

    // 3. Outer sign: the v1 canonical string with subject "encrypted", no in_reply_to
    const outerPayloadHash = payloadHash(payload)
    const signature = signIdentity(input.identityPrivateKey, utf8(outerCanonical(from, to, priority, outerPayloadHash)))
    const envelope = { version: 'amp/0.2' as const, from, to, subject: 'encrypted' as const, priority, signature, ...(input.keyId !== undefined ? { key_id: input.keyId } : {}) }
    // 11 - "the sender MUST check the encrypted size before it sends"
    if (utf8(JSON.stringify({ envelope, payload })).length > MAX_MESSAGE_BYTES) throw new E2EError('message_too_large', 'encrypted message is over 512 KB')
    return { envelope, payload, sealed, outerPayloadHash }
  } finally {
    contentKey.fill(0) // 14.5.6 step 8
  }
}
