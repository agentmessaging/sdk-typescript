// Builds the amp-e2e-v1 test vectors (spec 14.16). Deterministic: fixed RFC test keys,
// and every "random" value is SHA-256 of a label. `craft` is a second, low-level sealing
// path that can break one rule at a time for the negative cases; the main vector checks
// that it gives the same bytes as seal().
import { createHmac, createPublicKey, type KeyObject } from 'node:crypto'
import { b64, b64u, canonicalJson, concat, payloadHash, sha256, utf8 } from '../src/e2e/encoding.ts'
import { encryptContent, keySchedule, wrapInfo, wrapKey } from '../src/e2e/crypto.ts'
import {
  createArchiveStatement,
  createKeyBinding,
  createKeyRevocation,
  ed25519PrivateFromSeed,
  fingerprint,
  rawPublicKey,
  signIdentity,
  signingInput,
  x25519PrivateFromRaw,
} from '../src/e2e/keys.ts'
import { pad, padme, paddedLength } from '../src/e2e/padding.ts'
import { ENCRYPTED_MESSAGE_TEXT, innerCanonical, outerCanonical, sealWith } from '../src/e2e/seal.ts'
import { chachaSeal } from '../src/e2e/crypto.ts'
import { classifyRecipient, nameCheck, type ClassifyInput } from '../src/e2e/policy.ts'
import { selectRecipientKey, type CardKeys, type KeyPin } from '../src/e2e/keyselect.ts'
import { channelSigningInput, createChannelStatement, verifyChannelStatement, type ChannelStatement } from '../src/e2e/channel.ts'
import type { EncryptionKeyBinding, KeyRevocation } from '../src/e2e/keys.ts'

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex')
const unhex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'))
/** Fixed "randomness": SHA-256("amp-e2e-v1 test vector " + label), truncated. */
const det = (label: string, n = 32) => sha256(utf8('amp-e2e-v1 test vector ' + label)).subarray(0, n)

export const SEEDS = {
  alice_identity: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', // RFC 8032 7.1 TEST 1
  bob_identity: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', // RFC 8032 7.1 TEST 2
  mallory_identity: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7', // RFC 8032 7.1 TEST 3
  alice_encryption: '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', // RFC 7748 6.1 Alice
  bob_encryption: '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb', // RFC 7748 6.1 Bob
  archive_encryption: hex(det('archive key')),
  alice_device2_encryption: hex(det('alice device 2 key')),
  carol_encryption: hex(det('carol key')),
}

const ALICE = 'alice@acme.example.com'
const BOB = 'bob@beta.example.net'
const MALLORY = 'mallory@evil.example.org'
const CAROL = 'carol@gamma.example.net'

const id = {
  alice: ed25519PrivateFromSeed(unhex(SEEDS.alice_identity)),
  bob: ed25519PrivateFromSeed(unhex(SEEDS.bob_identity)),
  mallory: ed25519PrivateFromSeed(unhex(SEEDS.mallory_identity)),
}
const enc = {
  alice: x25519PrivateFromRaw(unhex(SEEDS.alice_encryption)),
  bob: x25519PrivateFromRaw(unhex(SEEDS.bob_encryption)),
  archive: x25519PrivateFromRaw(unhex(SEEDS.archive_encryption)),
  alice2: x25519PrivateFromRaw(unhex(SEEDS.alice_device2_encryption)),
  carol: x25519PrivateFromRaw(unhex(SEEDS.carol_encryption)),
}

const T = { created: '2026-12-01T00:00:00Z', expires: '2027-03-01T00:00:00Z', sent: '2026-12-13T10:00:00Z', ts: '2026-12-13T10:00:01Z', recv: '2026-12-13T10:00:02Z' }
const MSG_ID = 'msg_1765620001_dd44ee'

const BASE_PAYLOAD = { type: 'request', message: 'Please review the attached draft by Friday.', context: { matter: 'acme-renewal' } }

/**
 * RFC 9180 base-mode Seal of `pt` as if DH(skE, pkR) were 32 zero bytes, with enc = 0^32.
 * Only an implementation that refuses the all-zero shared secret rejects the result;
 * one that skips the check would unwrap it.
 */
function zeroDhWrap(pkR: Uint8Array, info: Uint8Array, pt: Uint8Array): { enc: Uint8Array; wrapped: Uint8Array } {
  const I2OSP = (n: number, w: number) => { const b = new Uint8Array(w); for (let i = w - 1; i >= 0; i--, n >>= 8) b[i] = n & 0xff; return b }
  const hmac = (k: Uint8Array, d: Uint8Array) => new Uint8Array(createHmac('sha256', k.length ? k : new Uint8Array(32)).update(d).digest())
  const expand = (prk: Uint8Array, inf: Uint8Array, L: number) => { let t: Uint8Array = new Uint8Array(0), out: Uint8Array = new Uint8Array(0); for (let i = 1; out.length < L; i++) { t = hmac(prk, concat(t, inf, Uint8Array.of(i))); out = concat(out, t) } return out.subarray(0, L) }
  const v1 = utf8('HPKE-v1')
  const kem = concat(utf8('KEM'), I2OSP(0x20, 2))
  const hpke = concat(utf8('HPKE'), I2OSP(0x20, 2), I2OSP(1, 2), I2OSP(3, 2))
  const lx = (sid: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) => hmac(salt, concat(v1, sid, utf8(label), ikm))
  const le = (sid: Uint8Array, prk: Uint8Array, label: string, inf: Uint8Array, L: number) => expand(prk, concat(I2OSP(L, 2), v1, sid, utf8(label), inf), L)
  const enc = new Uint8Array(32)
  const ss = le(kem, lx(kem, new Uint8Array(0), 'eae_prk', new Uint8Array(32)), 'shared_secret', concat(enc, pkR), 32)
  const ctx = concat(Uint8Array.of(0), lx(hpke, new Uint8Array(0), 'psk_id_hash', new Uint8Array(0)), lx(hpke, new Uint8Array(0), 'info_hash', info))
  const secret = lx(hpke, ss, 'secret', new Uint8Array(0))
  return { enc, wrapped: chachaSeal(le(hpke, secret, 'key', ctx, 32), le(hpke, secret, 'base_nonce', ctx, 12), new Uint8Array(0), pt) }
}

interface CraftRecipient {
  pub: KeyObject
  role?: 'archive'
  /** Wrap this content key instead of the real one (commitment case). */
  contentKey?: Uint8Array
  /** Override the listed fingerprint, enc or wrapped key (raw bytes). */
  fingerprint?: string
  enc?: Uint8Array
  wrapped?: Uint8Array
}

interface Craft {
  label: string
  from?: string
  to?: string
  /** Signer of the outer signature and the from it claims (default: alice). */
  outerKey?: KeyObject
  version?: string
  priority?: string
  sealedPriority?: string
  subject?: string
  inReplyTo?: string
  payload?: Record<string, unknown>
  attachmentIds?: string[]
  sentAt?: string
  /** Inner signature: signer and the from/to it names (default: the envelope's). */
  innerKey?: KeyObject
  innerFrom?: string
  innerTo?: string
  /** Drop or add sealed fields before signing; return the object to sign and seal. */
  editSealed?: (s: Record<string, unknown>) => Record<string, unknown>
  /** Replace the canonical sealed bytes before padding. */
  rawSealed?: (canonical: string) => Uint8Array
  padFn?: (b: Uint8Array) => Uint8Array
  recipients?: CraftRecipient[]
  contentKeyLabel?: string
  nonceLabel?: string
  keyId?: string
  visibleSentAt?: string
  envelopeId?: string
  timestamp?: string
  /** Visible subject and in_reply_to, signed by the outer signature (default: "encrypted", absent). */
  envSubject?: string
  envInReplyTo?: string
  /** Person sender without the visible encrypted.sent_at and nonce. */
  noPersonFields?: boolean
  /** Change the envelope after the outer signature. */
  afterSign?: (env: Record<string, unknown>) => void
}

/** A low-level seal, step by step, so a case can break exactly one rule. */
async function craft(c: Craft) {
  const from = c.from ?? ALICE
  const to = c.to ?? BOB
  const priority = c.priority ?? 'normal'
  const subject = c.subject ?? 'Draft contract for review'
  const payload = c.payload ?? BASE_PAYLOAD
  const sentAt = c.sentAt ?? T.sent
  const nonce = b64u(det((c.nonceLabel ?? c.label) + ' nonce', 16))
  const sealedPriority = c.sealedPriority ?? priority
  let unsigned: Record<string, unknown> = {
    subject,
    priority: sealedPriority,
    ...(c.inReplyTo ? { in_reply_to: c.inReplyTo } : {}),
    sent_at: sentAt,
    nonce,
    payload,
    ...(c.keyId ? { key_id: c.keyId } : {}),
  }
  if (c.editSealed) unsigned = c.editSealed(unsigned)
  const innerString = innerCanonical({
    from: c.innerFrom ?? from,
    to: c.innerTo ?? to,
    subject: unsigned.subject as string,
    priority: unsigned.priority as string,
    in_reply_to: unsigned.in_reply_to as string | undefined,
    sent_at: unsigned.sent_at as string,
    nonce: unsigned.nonce as string,
    payloadHash: payloadHash(unsigned.payload),
  })
  const sealed = { ...unsigned, signature: signIdentity(c.innerKey ?? id.alice, utf8(innerString)) }
  const canonical = canonicalJson(sealed)
  const plain = c.rawSealed ? c.rawSealed(canonical) : utf8(canonical)
  const padded = (c.padFn ?? pad)(plain)
  const contentKey = det((c.contentKeyLabel ?? c.label) + ' content key')
  const { aeadKey, keyCommitment } = keySchedule(contentKey)
  const ciphertext = encryptContent(aeadKey, from, to, padded)
  const recipients = []
  for (const [n, r] of (c.recipients ?? [{ pub: enc.bob }]).entries()) {
    const fp = r.fingerprint ?? fingerprint(r.pub)
    const w = await wrapKey(r.pub, wrapInfo(from, to, fp), r.contentKey ?? contentKey, det(`${c.label} ikmE ${n}`))
    recipients.push({ fingerprint: fp, enc: b64u(r.enc ?? w.enc), wrapped_key: b64u(r.wrapped ?? w.wrappedKey), ...(r.role ? { role: r.role } : {}) })
  }
  const encryptedObj: Record<string, unknown> = {
    suite: 'amp-e2e-v1',
    recipients,
    key_commitment: b64u(keyCommitment),
    ciphertext: b64u(ciphertext),
    ...(c.attachmentIds ? { attachment_ids: c.attachmentIds } : {}),
    ...(c.keyId && !c.noPersonFields ? { sent_at: c.visibleSentAt ?? sentAt, nonce: b64u(det(c.label + ' person nonce', 16)) } : {}),
  }
  const wirePayload = { type: 'encrypted', message: ENCRYPTED_MESSAGE_TEXT, encrypted: encryptedObj }
  const outerHash = payloadHash(wirePayload)
  const outerString = c.envSubject !== undefined || c.envInReplyTo !== undefined
    ? [from, to, c.envSubject ?? 'encrypted', priority, c.envInReplyTo ?? '', outerHash].join('|')
    : outerCanonical(from, to, priority, outerHash)
  const envId = c.envelopeId ?? MSG_ID
  const envelope: Record<string, unknown> = {
    version: c.version ?? 'amp/0.2',
    id: envId,
    from,
    to,
    subject: c.envSubject ?? 'encrypted',
    ...(c.envInReplyTo !== undefined ? { in_reply_to: c.envInReplyTo } : {}),
    priority,
    timestamp: c.timestamp ?? T.ts,
    signature: signIdentity(c.outerKey ?? id.alice, utf8(outerString)),
    thread_id: envId,
    ...(c.keyId ? { key_id: c.keyId } : {}),
  }
  c.afterSign?.(envelope)
  return {
    message: { envelope, payload: wirePayload },
    sealed,
    detail: {
      inner_canonical: innerString,
      inner_payload_hash: payloadHash(unsigned.payload),
      sealed_canonical_json: canonical,
      padded_length: padded.length,
      content_key_hex: hex(contentKey),
      aead_key_hex: hex(aeadKey),
      key_commitment_hex: hex(keyCommitment),
      outer_payload_hash: outerHash,
      outer_canonical: outerString,
    },
  }
}

interface Receive {
  own_address: string
  own_keys: string[]
  sender_public_key_hex: string
  received_at: string
  from_relay?: boolean
  own_is_person?: boolean
  allow_history?: boolean
  known_keys?: string[]
}
const pubHex = (k: KeyObject) => hex(rawPublicKey(k))
const bobReceives = (extra: Partial<Receive> = {}): Receive => ({
  own_address: BOB,
  own_keys: [SEEDS.bob_encryption],
  sender_public_key_hex: pubHex(id.alice),
  received_at: T.recv,
  ...extra,
})

type Expected = { ok: true; history?: boolean; subject?: string; unknown_keys?: string[] } | { ok: false; error: string; step: number }
interface OpenCase {
  id: string
  description: string
  steps: Array<{ message: unknown; receive: Receive; expected: Expected }>
}
const one = async (id: string, description: string, c: Craft, expected: Expected, receive = bobReceives()): Promise<OpenCase> => ({
  id,
  description,
  steps: [{ message: (await craft(c)).message, receive, expected }],
})

async function openCases(): Promise<OpenCase[]> {
  const cases: OpenCase[] = []
  const add = (c: OpenCase) => cases.push(c)
  const fp = (k: KeyObject) => fingerprint(k)

  add(await one('e2e-open-001', 'Valid message: accepted', { label: 'open-001' }, { ok: true, subject: 'Draft contract for review' }))
  {
    // open-002: one ciphertext bit flipped after the outer signature
    const m = (await craft({ label: 'open-002' })).message
    const ct = Buffer.from(m.payload.encrypted.ciphertext as string, 'base64url')
    ct[0]! ^= 1
    m.payload.encrypted.ciphertext = ct.toString('base64url')
    add({ id: 'e2e-open-002', description: 'Outer signature broken (ciphertext changed after signing)', steps: [{ message: m, receive: bobReceives(), expected: { ok: false, error: 'signature_invalid', step: 1 } }] })
  }
  add(await one('e2e-open-003', 'Outer signature valid, inner signature by another key', { label: 'open-003', innerKey: id.mallory }, { ok: false, error: 'signature_invalid', step: 7 }))
  add(await one('e2e-open-004', 'Inner signature names another to (content re-encrypted to the recipient)', { label: 'open-004', innerTo: CAROL }, { ok: false, error: 'signature_invalid', step: 7 }))
  add(
    await one(
      'e2e-open-005',
      'Outer from differs from the inner signer: mallory re-encrypts content alice signed for alice -> bob',
      { label: 'open-005', from: MALLORY, outerKey: id.mallory, innerFrom: ALICE },
      { ok: false, error: 'signature_invalid', step: 7 },
      bobReceives({ sender_public_key_hex: pubHex(id.mallory) }),
    ),
  )
  add(
    await one(
      'e2e-open-006',
      'Two entries wrap different content keys for one ciphertext: the entry for bob fails the key commitment',
      { label: 'open-006', recipients: [{ pub: enc.archive, role: 'archive' }, { pub: enc.bob, contentKey: det('open-006 other content key') }] },
      { ok: false, error: 'decryption_failed', step: 4 },
    ),
  )
  add(await one('e2e-open-007', 'Sealed priority differs from the envelope', { label: 'open-007', priority: 'normal', sealedPriority: 'urgent' }, { ok: false, error: 'binding_mismatch', step: 8 }))
  add(
    await one(
      'e2e-open-008',
      'Sealed provider attachment IDs differ from encrypted.attachment_ids',
      {
        label: 'open-008',
        payload: { ...BASE_PAYLOAD, attachments: [{ id: 'att_1765620000_c0ffee', filename: 'a.pdf', content_type: 'application/pdf', size: 1, digest: 'sha256:' + '0'.repeat(64) }] },
        attachmentIds: ['att_1765620000_beef01'],
      },
      { ok: false, error: 'binding_mismatch', step: 8 },
    ),
  )
  add(
    await one('e2e-open-009', 'envelope.to changed by an intermediary (outer signature not remade): fails step 1 first', {
      label: 'open-009',
      afterSign: (e) => {
        e.to = CAROL
      },
    }, { ok: false, error: 'signature_invalid', step: 1 }, bobReceives({ own_address: CAROL })),
  )
  {
    // open-010: mallory takes alice's encrypted payload, puts her own from on the envelope and re-signs the outer layer.
    const orig = await craft({ label: 'open-010' })
    const p = orig.message.payload
    const env = { ...orig.message.envelope, from: MALLORY, signature: signIdentity(id.mallory, utf8(outerCanonical(MALLORY, BOB, 'normal', payloadHash(p)))) }
    add({
      id: 'e2e-open-010',
      description: 'envelope.from changed and the outer layer re-signed by another agent: the HPKE info binds from',
      steps: [{ message: { envelope: env, payload: p }, receive: bobReceives({ sender_public_key_hex: pubHex(id.mallory) }), expected: { ok: false, error: 'decryption_failed', step: 3 } }],
    })
  }
  add(await one('e2e-open-011', 'No recipients entry for any own key', { label: 'open-011', recipients: [{ pub: enc.carol }] }, { ok: false, error: 'decryption_failed', step: 3 }))
  add(
    await one('e2e-open-012', 'Padding without the 0x80 byte', { label: 'open-012', padFn: (b) => { const o = pad(b); o[b.length] = 0; return o } }, { ok: false, error: 'decryption_failed', step: 5 }),
  )
  add(
    await one(
      'e2e-open-013',
      'Padding not the Padmé length (256 bytes more)',
      { label: 'open-013', padFn: (b) => concat(pad(b), new Uint8Array(256)) },
      { ok: false, error: 'decryption_failed', step: 5 },
    ),
  )
  add(
    await one(
      'e2e-open-014',
      'All-zero X25519 shared secret: enc is the all-zero point and wrapped_key is a valid HPKE ciphertext under the zero DH result, so only the zero check rejects it',
      {
        label: 'open-014',
        recipients: [(() => {
          const z = zeroDhWrap(rawPublicKey(enc.bob), wrapInfo(ALICE, BOB, fingerprint(enc.bob)), det('open-014 content key'))
          return { pub: enc.bob, enc: z.enc, wrapped: z.wrapped }
        })()],
      },
      { ok: false, error: 'decryption_failed', step: 3 },
    ),
  )
  {
    const first = await craft({ label: 'open-015' })
    const again = structuredClone(first.message)
    again.envelope.id = 'msg_1765620002_dd44ef'
    again.envelope.thread_id = again.envelope.id
    add({
      id: 'e2e-open-015',
      description: 'Same ciphertext delivered again under a new id (one replay cache for both steps)',
      steps: [
        { message: first.message, receive: bobReceives(), expected: { ok: true } },
        { message: again, receive: bobReceives(), expected: { ok: false, error: 'replay', step: 10 } },
      ],
    })
  }
  add(await one('e2e-open-016', 'sent_at 10 minutes before envelope.timestamp', { label: 'open-016', sentAt: '2026-12-13T09:50:01Z' }, { ok: false, error: 'replay', step: 9 }))
  add(await one('e2e-open-017', 'encrypted payload under amp/0.1', { label: 'open-017', version: 'amp/0.1' }, { ok: false, error: 'format_invalid', step: 2 }))
  add(
    await one(
      'e2e-open-018',
      'Sealed content with a duplicate key',
      { label: 'open-018', rawSealed: (c) => utf8(c.replace('{"nonce":', '{"nonce":"AAAAAAAAAAAAAAAAAAAAAA","nonce":')) },
      { ok: false, error: 'format_invalid', step: 6 },
    ),
  )
  add(
    await one('e2e-open-019', 'Sealed content not canonical (a space after the first colon)', { label: 'open-019', rawSealed: (c) => utf8(c.replace('":', '": ')) }, { ok: false, error: 'format_invalid', step: 6 }),
  )
  {
    // open-020: the same sealed content (same inner signature) under a new content key.
    const first = await craft({ label: 'open-020' })
    const second = await craft({ label: 'open-020', contentKeyLabel: 'open-020 second', envelopeId: 'msg_1765620002_dd44ef' })
    add({
      id: 'e2e-open-020',
      description: 'Same inner signature under a new ciphertext',
      steps: [
        { message: first.message, receive: bobReceives(), expected: { ok: true } },
        { message: second.message, receive: bobReceives(), expected: { ok: false, error: 'replay', step: 10 } },
      ],
    })
  }
  {
    const c: Craft = { label: 'open-021', sentAt: '2026-12-05T10:00:00Z', timestamp: '2026-12-05T10:00:01Z' }
    const m = (await craft(c)).message
    const late = bobReceives({ received_at: '2026-12-13T10:00:02Z', from_relay: true })
    add({ id: 'e2e-open-021', description: 'sent_at 8 days older than the agent\'s own receive time at intake', steps: [{ message: m, receive: late, expected: { ok: false, error: 'replay', step: 9 } }] })
    add({ id: 'e2e-open-022', description: 'The same message with history mode on: kept, marked history (shown, never acted on); steps 10 and 11 record nothing, so a second intake is history again, not replay', steps: [{ message: m, receive: { ...late, allow_history: true }, expected: { ok: true, history: true } }, { message: m, receive: { ...late, allow_history: true }, expected: { ok: true, history: true } }] })
  }
  {
    const a = await craft({ label: 'open-023', nonceLabel: 'open-023 a', contentKeyLabel: 'open-023 a' })
    const b = await craft({ label: 'open-023', nonceLabel: 'open-023 b', contentKeyLabel: 'open-023 b', envelopeId: 'msg_1765620001_dd44ef' })
    add({
      id: 'e2e-open-023',
      description: 'Two identical messages in the same second: both accepted (different nonce)',
      steps: [
        { message: a.message, receive: bobReceives(), expected: { ok: true } },
        { message: b.message, receive: bobReceives(), expected: { ok: true } },
      ],
    })
  }
  add(
    await one('e2e-open-024', 'Sealed content without nonce', { label: 'open-024', editSealed: ({ nonce: _n, ...s }) => s }, { ok: false, error: 'format_invalid', step: 6 }),
  )
  add(
    await one(
      'e2e-open-025',
      "A person's other device reads the sent copy (from check instead of to)",
      { label: 'open-025', keyId: 'dev-1', recipients: [{ pub: enc.bob }, { pub: enc.alice2 }] },
      { ok: true, unknown_keys: [] },
      { own_address: ALICE, own_keys: [SEEDS.alice_device2_encryption], sender_public_key_hex: pubHex(id.alice), received_at: T.recv, own_is_person: true, known_keys: [fp(enc.bob)] },
    ),
  )
  add(
    await one(
      'e2e-open-026',
      'Two recipients entries with the same fingerprint',
      { label: 'open-026', recipients: [{ pub: enc.bob }, { pub: enc.carol, fingerprint: fp(enc.bob) }] },
      { ok: false, error: 'format_invalid', step: 2 },
    ),
  )
  add(
    await one(
      'e2e-open-027',
      'Upper-case letters in envelope.from (outer signature over the upper-case address, so step 1 passes)',
      { label: 'open-027', from: 'Alice@acme.example.com' },
      { ok: false, error: 'format_invalid', step: 2 },
    ),
  )
  add(
    await one(
      'e2e-open-028',
      'Person sender: encrypted.sent_at differs from the sealed sent_at',
      { label: 'open-028', keyId: 'dev-1', visibleSentAt: '2026-12-13T10:00:01Z' },
      { ok: false, error: 'replay', step: 9 },
    ),
  )
  {
    const m = (await craft({ label: 'open-030', keyId: 'dev-1' })).message
    delete (m.envelope as Record<string, unknown>).key_id
    // re-sign is not needed: key_id is not in the outer canonical string
    add({ id: 'e2e-open-030', description: 'encrypted.sent_at and nonce present without envelope.key_id (person-only fields from a non-person)', steps: [{ message: m, receive: bobReceives(), expected: { ok: false, error: 'format_invalid', step: 2 } }] })
  }
  add(
    await one(
      'e2e-open-031',
      'Two own-key entries, the first does not unwrap: accepted with the second',
      { label: 'open-031', recipients: [{ pub: enc.carol, wrapped: concat(det('open-031 junk a'), det('open-031 junk b')).subarray(0, 48) }, { pub: enc.bob }] },
      { ok: true },
      bobReceives({ own_keys: [SEEDS.carol_encryption, SEEDS.bob_encryption] }),
    ),
  )
  add(await one('e2e-open-032', 'Sealed in_reply_to with |', { label: 'open-032', inReplyTo: 'msg_1765620000_aa|bb' }, { ok: false, error: 'format_invalid', step: 6 }))
  add(await one('e2e-open-033', 'Sealed in_reply_to not a message ID', { label: 'open-033', inReplyTo: 'hello' }, { ok: false, error: 'format_invalid', step: 6 }))
  add(await one('e2e-open-034', 'envelope.subject not "encrypted" (outer signature over it, so step 1 passes)', { label: 'open-034', envSubject: 'Draft contract for review' }, { ok: false, error: 'format_invalid', step: 2 }))
  add(await one('e2e-open-035', 'envelope.in_reply_to present (outer signature over it)', { label: 'open-035', envInReplyTo: 'msg_1765620000_aa11bb' }, { ok: false, error: 'format_invalid', step: 2 }))
  add(await one('e2e-open-036', 'envelope.key_id present but encrypted.sent_at and nonce missing', { label: 'open-036', keyId: 'dev-1', noPersonFields: true }, { ok: false, error: 'format_invalid', step: 2 }))
  add(
    await one(
      'e2e-open-029',
      'An entry the recipient does not know is reported in unknown_keys',
      { label: 'open-029', recipients: [{ pub: enc.bob }, { pub: enc.carol }] },
      { ok: true, unknown_keys: [fp(enc.carol)] },
    ),
  )
  return cases
}

/** 14.18: alice asks bob, bob accepts, alice ends; then cases that break one rule each. */
function channelVectors() {
  const fpA = fingerprint(id.alice)
  const fpB = fingerprint(id.bob)
  const channelId = 'ch_' + b64u(det('channel id', 16))
  const now = '2026-12-14T00:00:00Z'
  const a2b = { identityPrivateKey: id.alice, channelId, from: ALICE, to: BOB, toIdentityFingerprint: fpB }
  const b2a = { identityPrivateKey: id.bob, channelId, from: BOB, to: ALICE, toIdentityFingerprint: fpA }
  const ask = createChannelStatement({ ...a2b, action: 'ask', encryptionFingerprint: fingerprint(enc.alice), at: '2026-12-13T10:00:00Z', expiresAt: '2026-12-20T10:00:00Z' })
  const mkAccept = (at: string, theAsk = ask) => createChannelStatement({ ...b2a, action: 'accept', encryptionFingerprint: fingerprint(enc.bob), at, ask: theAsk })
  const accept = mkAccept('2026-12-13T12:00:00Z')
  const end = createChannelStatement({ ...a2b, action: 'end', at: '2026-12-13T18:00:00Z', ask })
  const decline = createChannelStatement({ ...b2a, action: 'end', at: '2026-12-13T12:00:00Z', ask })
  /** Any fields, correctly signed: only the rule under test fails. */
  const craft = (base: ChannelStatement, change: Record<string, unknown>, key = base.from === ALICE ? id.alice : id.bob): any => {
    const { signature: _s, ...f } = { ...base, ...change } as Record<string, unknown>
    for (const k of Object.keys(f)) if (f[k] === undefined) delete f[k]
    return { ...f, signature: signIdentity(key, channelSigningInput(f)) }
  }
  const shown = (s: ChannelStatement) => {
    const { signature: _s, ...f } = s
    return { jcs: canonicalJson(f), sign_input: Buffer.from(channelSigningInput(f)).toString(), expected: s }
  }
  const otherAsk = craft(ask, { at: '2026-12-13T10:00:01Z' })
  const cases: any[] = []
  const add = (description: string, statement: any, reason: string | null, o: { ask?: any; now?: string; received_at?: string; toFp?: string; signer?: 'alice' | 'bob' } = {}) => {
    const fromAlice = (o.signer ?? (statement.from === BOB ? 'bob' : 'alice')) === 'alice'
    const c = {
      id: `e2e-channel-${String(cases.length + 1).padStart(3, '0')}`,
      description,
      statement,
      ...(o.ask !== undefined ? { ask: o.ask } : {}),
      from: fromAlice ? ALICE : BOB,
      to: fromAlice ? BOB : ALICE,
      from_identity_public_key_hex: hex(rawPublicKey(fromAlice ? id.alice : id.bob)),
      to_identity_fingerprint: o.toFp ?? (fromAlice ? fpB : fpA),
      now: o.now ?? now,
      ...(o.received_at ? { received_at: o.received_at } : {}),
      expected: reason === null ? 'valid' : 'invalid',
      ...(reason === null ? {} : { reason }),
    }
    const r = verifyChannelStatement(statement, {
      identityPublicKey: createPublicKey(fromAlice ? id.alice : id.bob), from: c.from, to: c.to, toIdentityFingerprint: c.to_identity_fingerprint,
      now: new Date(c.now), ask: o.ask, ...(o.received_at ? { receivedAt: new Date(o.received_at) } : {}),
    })
    if ((r.ok ? null : r.reason) !== reason) throw new Error(`${c.id} ${description}: ${r.ok ? 'valid' : r.reason}, wanted ${reason}`)
    cases.push(c)
  }
  add('A valid ask', ask, null)
  add('A valid accept, received in time', accept, null, { ask, received_at: '2026-12-13T12:00:01Z' })
  add('A valid end by the agent that asked', end, null, { ask })
  add('A valid end by the agent that was asked: before an accept it is a decline', decline, null, { ask })
  add('The ask and accept of an active channel, checked after the ask expired', accept, null, { ask, now: '2027-02-01T00:00:00Z' })
  add('Field changed after signing', { ...ask, expires_at: '2026-12-19T10:00:00Z' }, 'signature_invalid')
  add('Signed by mallory in the name of alice', craft(ask, {}, id.mallory), 'signature_invalid')
  add('Signed over the JCS without the domain separator', { ...ask, signature: signIdentity(id.alice, channelSigningInput(ask).subarray('amp-e2e-channel-v1\n'.length)) }, 'signature_invalid')
  add('Ask for another address of the same agent', craft(ask, { to: 'bob2@beta.example.net' }), 'address_mismatch')
  add('Ask that names another identity key for bob', craft(ask, { to_identity_fingerprint: fingerprint(id.mallory) }), 'identity_mismatch')
  add('at is more than 5 minutes in the future', craft(ask, { at: '2026-12-14T00:05:01Z' }), 'created_in_future')
  add('at is exactly 5 minutes in the future', craft(ask, { at: '2026-12-14T00:05:00Z' }), null)
  add('Ask that lives longer than 7 days', craft(ask, { expires_at: '2026-12-20T10:00:01Z' }), 'format')
  add('Ask with expires_at not after at', craft(ask, { expires_at: '2026-12-13T10:00:00Z' }), 'format')
  add('Ask with a field that belongs to an accept', craft(ask, { ask_sha256: accept.ask_sha256 }), 'format')
  add('Accept without from_encryption_fingerprint', craft(accept, { from_encryption_fingerprint: undefined }), 'format', { ask })
  add('Unknown action', craft(ask, { action: 'renew' }), 'format')
  add('Address not in lowercase', craft(ask, { to: 'Bob@beta.example.net' }), 'format')
  add('channel_id with 15 bytes', craft(ask, { channel_id: 'ch_' + b64u(det('channel id', 15)) }), 'format')
  add('Accept of another ask with the same channel_id', mkAccept('2026-12-13T12:00:00Z', otherAsk), 'ask_mismatch', { ask })
  add('Accept with another channel_id', craft(accept, { channel_id: 'ch_' + b64u(det('channel id 2', 16)) }), 'ask_mismatch', { ask })
  add('Accept signed by the agent that asked', createChannelStatement({ ...a2b, action: 'accept', encryptionFingerprint: fingerprint(enc.alice), at: '2026-12-13T12:00:00Z', ask }), 'ask_mismatch', { ask })
  add('Accept with at after expires_at of the ask', mkAccept('2026-12-20T10:00:01Z'), 'ask_expired', { ask, now: '2026-12-20T10:00:02Z' })
  add('Backdated accept: received after expires_at of the ask', accept, 'ask_expired', { ask, now: '2026-12-21T00:00:00Z', received_at: '2026-12-21T00:00:00Z' })
  add('Decline that names another ask', craft(decline, { ask_sha256: b64(sha256(channelSigningInput(otherAsk))) }), 'ask_mismatch', { ask })
  add('from and to are the same address', craft(ask, { to: ALICE }), 'format')
  add('to is not a valid address', craft(ask, { to: 'bob' }), 'format')
  return {
    _description: 'Channel statements (14.18.1). sign_input = "amp-e2e-channel-v1\\n" + JCS(all fields except signature). ask_sha256 = Base64(SHA-256(sign_input of the ask)). In a case, from, to, the public key and to_identity_fingerprint are what the verifier knows; received_at is the clock of a provider.',
    ask: shown(ask),
    accept: shown(accept),
    end: shown(end),
    cases,
  }
}

function bindingNegatives() {
  const now = '2026-12-13T10:00:00Z'
  const mk = (o: { created?: string; expires?: string; signer?: KeyObject }) =>
    createKeyBinding({ identityPrivateKey: o.signer ?? id.alice, encryptionPublicKey: enc.alice, createdAt: o.created ?? T.created, expiresAt: o.expires ?? T.expires })
  const tampered = { ...mk({}), expires_at: '2027-03-02T00:00:00Z' }
  // Built by hand: createKeyBinding refuses a lifetime over 180 days.
  const longUnsigned = { ...mk({}), expires_at: '2027-06-30T00:00:00Z' }
  const { signature: _s, ...lf } = longUnsigned
  const long = { ...lf, signature: signIdentity(id.alice, signingInput.binding(lf)) }
  return [
    { id: 'e2e-binding-neg-001', description: 'Expired binding', binding: mk({ created: '2026-09-01T00:00:00Z', expires: '2026-12-01T00:00:00Z' }), now, expected: 'not_used', reason: 'expired' },
    { id: 'e2e-binding-neg-002', description: 'Binding on the revocation list the party knows', binding: mk({}), now, revoked: [fingerprint(enc.alice)], expected: 'not_used', reason: 'revoked' },
    { id: 'e2e-binding-neg-003', description: 'Binding signed by another identity key (mallory signs, alice is pinned)', binding: mk({ signer: id.mallory }), now, expected: 'not_used', reason: 'identity_mismatch' },
    { id: 'e2e-binding-neg-003b', description: "Binding naming alice's identity_fingerprint but signed by mallory", binding: (() => { const { signature: _x, ...f } = mk({}); return { ...f, signature: signIdentity(id.mallory, signingInput.binding(f)) } })(), now, expected: 'not_used', reason: 'signature_invalid' },
    { id: 'e2e-binding-neg-004', description: 'Field changed after signing', binding: tampered, now, expected: 'not_used', reason: 'signature_invalid' },
    { id: 'e2e-binding-neg-005', description: 'created_at more than 5 minutes in the future', binding: mk({ created: '2026-12-13T10:06:00Z', expires: '2027-03-01T00:00:00Z' }), now, expected: 'not_used', reason: 'created_in_future' },
    { id: 'e2e-binding-neg-006', description: 'expires_at more than 180 days after created_at', binding: long, now, expected: 'not_used', reason: 'lifetime_over_180_days' },
  ].map((c) => ({ ...c, identity_public_key_hex: pubHex(id.alice) }))
}

function keySelectionCases() {
  const K = (name: string, created: string, expires = '2027-06-01T00:00:00Z') =>
    ({ fingerprint: `SHA256:${name.padEnd(43, 'A')}=`, created_at: created, expires_at: expires }) as unknown as EncryptionKeyBinding
  const OLD = K('old', '2026-11-01T00:00:00Z')
  const NEW = K('new', '2026-12-01T00:00:00Z')
  const NEWER = K('newer', '2026-12-10T00:00:00Z')
  const NEWEST = K('newest', '2026-12-12T00:00:00Z')
  const pinOn = (k: EncryptionKeyBinding, pinnedAt = '2026-12-02T00:00:00Z'): KeyPin => ({ fingerprint: k.fingerprint, created_at: k.created_at, expires_at: k.expires_at, pinned_at: pinnedAt })
  const rev = (k: EncryptionKeyBinding, sup?: EncryptionKeyBinding, at = '2026-12-11T00:00:00Z') => ({ fingerprint: k.fingerprint, revoked_at: at, superseded_by: sup?.fingerprint }) as unknown as KeyRevocation
  const now = '2026-12-13T10:00:00Z'
  const raw: Array<{ id: string; description: string; served: EncryptionKeyBinding[]; revocations?: KeyRevocation[]; pin?: KeyPin; card?: CardKeys; now?: string }> = [
    { id: 'e2e-keysel-001', description: 'No pin: the newest key by created_at', served: [OLD, NEW] },
    { id: 'e2e-keysel-002', description: 'Rotation: a newer key is served next to the pinned one', served: [NEW, NEWER], pin: pinOn(NEW) },
    { id: 'e2e-keysel-003', description: 'Newest key dropped from resolution (or removed by the unsigned provider revocation list), no signed statement', served: [OLD], pin: pinOn(NEW) },
    { id: 'e2e-keysel-004', description: 'Resolution drops every key of a pinned address', served: [], pin: pinOn(NEW) },
    { id: 'e2e-keysel-005', description: 'Signed key revocation of the newest key with superseded_by, which is served', served: [OLD, NEWER], revocations: [rev(NEW, NEWER)], pin: pinOn(NEW) },
    { id: 'e2e-keysel-006', description: 'Signed key revocation of the newest key; resolution serves only an older key', served: [OLD], revocations: [rev(NEW)], pin: pinOn(NEW) },
    { id: 'e2e-keysel-007', description: 'Signed key revocation names a superseded_by key that resolution does not serve, and no served key was made after the revocation', served: [OLD, NEWER], revocations: [rev(NEW, K('missing', '2026-12-11T00:00:00Z'))], pin: pinOn(NEW) },
    { id: 'e2e-keysel-008', description: 'Agent Card issued before the pin: ignored', served: [OLD], pin: pinOn(NEW), card: { issued_at: '2026-12-01T12:00:00Z', encryption_keys: [OLD.fingerprint] } },
    { id: 'e2e-keysel-009', description: 'Fresh Agent Card names an older key: the only signed way back', served: [OLD], pin: pinOn(NEW), card: { issued_at: '2026-12-12T00:00:00Z', encryption_keys: [OLD.fingerprint] } },
    { id: 'e2e-keysel-010', description: 'Fresh Agent Card with no encryption key: a deliberate stop', served: [], pin: pinOn(NEW), card: { issued_at: '2026-12-12T00:00:00Z', encryption_keys: [] } },
    { id: 'e2e-keysel-012', description: 'Signed revocation of the newest key names an older key as superseded_by: not followed', served: [OLD], revocations: [rev(NEW, OLD)], pin: pinOn(NEW) },
    { id: 'e2e-keysel-013', description: 'Replaced twice: the superseded_by key was revoked too, and a key made after the first revocation is served', served: [NEWEST], revocations: [rev(NEW, NEWER, '2026-12-10T00:00:00Z'), rev(NEWER, NEWEST, '2026-12-12T00:00:00Z')], pin: pinOn(NEW) },
    { id: 'e2e-keysel-014', description: 'The superseded_by key expired and is not served; a key made after the revocation is', served: [NEWEST], revocations: [rev(NEW, NEWER, '2026-12-10T00:00:00Z')], pin: pinOn(NEW) },
    { id: 'e2e-keysel-011', description: 'Pinned key expired; only an older key served', served: [OLD], pin: { ...pinOn(NEW), expires_at: '2026-12-12T00:00:00Z' } },
  ]
  return raw.map((c) => {
    const r = selectRecipientKey({ validKeys: c.served, revocations: c.revocations, pin: c.pin, card: c.card, now: new Date(c.now ?? now) })
    return {
      ...c,
      served: c.served.map((k) => ({ fingerprint: k.fingerprint, created_at: k.created_at, expires_at: k.expires_at })),
      revocations: c.revocations?.map((x) => ({ fingerprint: x.fingerprint, revoked_at: x.revoked_at, ...(x.superseded_by ? { superseded_by: x.superseded_by } : {}) })),
      now: c.now ?? now,
      expected: r.action === 'use' ? { action: 'use', fingerprint: r.binding.fingerprint } : { action: r.action },
    }
  }).map((c) => {
    // Hand-checked against 14.3.3 and 14.9.6; the generator refuses to write a different result.
    const want: Record<string, string> = {
      'e2e-keysel-001': 'use:new', 'e2e-keysel-002': 'use:newer', 'e2e-keysel-003': 'pin_conflict', 'e2e-keysel-004': 'pin_conflict',
      'e2e-keysel-005': 'use:newer', 'e2e-keysel-006': 'pin_conflict', 'e2e-keysel-007': 'pin_conflict', 'e2e-keysel-008': 'pin_conflict',
      'e2e-keysel-009': 'use:old', 'e2e-keysel-010': 'stopped', 'e2e-keysel-011': 'pin_conflict', 'e2e-keysel-012': 'pin_conflict',
      'e2e-keysel-013': 'use:newest', 'e2e-keysel-014': 'use:newest',
    }
    const got = c.expected.action === 'use' ? 'use:' + (c.expected as { fingerprint: string }).fingerprint.slice(7).replace(/A+=$/, '') : c.expected.action
    if (got !== want[c.id]) throw new Error(`${c.id}: got ${got}, want ${want[c.id]}`)
    return c
  })
}

function internalCases() {
  const P = 'example.com'
  const names = [
    { address: 'bob@team.example.com', provider_name: P, expected: true },
    { address: 'bob@example.com', provider_name: P, expected: true },
    { address: 'bob@TEAM.Example.COM', provider_name: P, expected: true },
    { address: 'bob@badexample.com', provider_name: P, expected: false },
    { address: 'bob@example.com.evil.net', provider_name: P, expected: false },
    { address: 'bob@other.net', provider_name: P, expected: false },
  ].map((c) => ({ ...c, computed: nameCheck(c.address, c.provider_name) }))
  const base: ClassifyInput = { operatorRun: true, providerName: P, address: 'bob@team.example.com', providerConfirmsInternal: true }
  const cls: Array<{ id: string; description: string; input: ClassifyInput }> = [
    { id: 'e2e-internal-001', description: 'Operator runs P, name check passes, P confirms: internal', input: base },
    { id: 'e2e-internal-002', description: 'Hosted provider (operator_run false), both addresses under it: external', input: { ...base, operatorRun: false } },
    { id: 'e2e-internal-003', description: 'Address under a sub-domain of P, served by another provider: P does not confirm, external', input: { ...base, address: 'bob@agents.example.com', providerConfirmsInternal: false } },
    { id: 'e2e-internal-004', description: 'internal_providers partner that does not list P: external', input: { ...base, address: 'bob@q.example.net', recipientProvider: 'q.example.net', pinnedInternalProviders: ['q.example.net'], partnerListsSender: false } },
    { id: 'e2e-internal-005', description: 'Mutual, pinned internal_providers partner, P confirms: internal', input: { ...base, address: 'bob@q.example.net', recipientProvider: 'q.example.net', pinnedInternalProviders: ['q.example.net'], partnerListsSender: true } },
    { id: 'e2e-internal-006', description: 'Internal answer passed on from a remote provider (P did not confirm): external', input: { ...base, address: 'bob@remote.example.org', providerConfirmsInternal: false } },
    { id: 'e2e-internal-007', description: 'A pinned external address later looks internal: conflict, sender stops', input: { ...base, pinnedClass: 'external' } },
  ]
  const want = ['internal', 'external', 'external', 'external', 'internal', 'external', 'conflict']
  const classify = cls.map((c, n) => {
    const expected = classifyRecipient(c.input)
    if (expected !== want[n]) throw new Error(`${c.id}: got ${expected}, want ${want[n]}`)
    return { ...c, expected }
  })
  for (const c of names) if (c.computed !== c.expected) throw new Error(`name check ${c.address}`)
  return { name_check: names.map(({ computed: _c, ...c }) => c), classify }
}

export async function buildVectors() {
  const aliceBinding = createKeyBinding({ identityPrivateKey: id.alice, encryptionPublicKey: enc.alice, createdAt: T.created, expiresAt: T.expires })
  const { signature: _b, ...bindingFields } = aliceBinding
  const revocation = createKeyRevocation({ identityPrivateKey: id.alice, fingerprint: fingerprint(enc.alice), revokedAt: '2026-12-20T08:00:00Z', reason: 'key_rotation', supersededBy: fingerprint(enc.alice2) })
  const { signature: _r, ...revFields } = revocation
  const archive = createArchiveStatement({ tenantPrivateKey: id.alice, archiveOwner: 'acme.example.com', address: 'archive@acme.example.com', archivePublicKey: enc.archive, createdAt: T.created, expiresAt: '2027-05-30T00:00:00Z' })
  const { signature: _a, ...archFields } = archive

  // The full message, by seal() and by craft(); both must give the same bytes.
  const sealInput = {
    from: ALICE,
    to: BOB,
    subject: 'Draft contract for review',
    priority: 'normal' as const,
    inReplyTo: 'msg_1765620000_aa11bb',
    payload: BASE_PAYLOAD,
    identityPrivateKey: id.alice,
    recipients: [{ publicKey: enc.bob }],
    now: new Date(T.sent),
  }
  const sealed = await sealWith(sealInput, { sealedNonce: det('message nonce', 16), contentKey: det('message content key'), ephemeralIkm: [det('message ikmE 0')] })
  const crafted = await craft({ label: 'message', inReplyTo: 'msg_1765620000_aa11bb' })
  const wire = { envelope: { ...sealed.envelope, id: MSG_ID, timestamp: T.ts, thread_id: MSG_ID }, payload: sealed.payload }
  if (canonicalJson(wire) !== canonicalJson(crafted.message)) throw new Error('seal() and craft() disagree')

  const hpkeContentKey = det('hpke content key')
  const fpBob = fingerprint(enc.bob)
  const info = wrapInfo(ALICE, BOB, fpBob)
  const w = await wrapKey(enc.bob, info, hpkeContentKey, det('hpke ikmE'))

  const contentKey = det('content content key')
  const ks = keySchedule(contentKey)
  const contentPlain = utf8('{"example":"sealed content"}')
  const contentPadded = pad(contentPlain)

  const innerCases = [
    { subject: 'Hello', in_reply_to: undefined, payload: { type: 'notification', message: 'Hi' } },
    { subject: 'Re: Hello', in_reply_to: 'msg_1765620000_aa11bb', payload: { type: 'response', message: 'Thanks' } },
    { subject: 'Café — 東京 🚀', in_reply_to: undefined, payload: { type: 'notification', message: 'naïve' } },
  ].map((c, n) => {
    const nonce = b64u(det(`inner ${n} nonce`, 16))
    const f = { from: ALICE, to: BOB, subject: c.subject, priority: 'normal', in_reply_to: c.in_reply_to, sent_at: T.sent, nonce, payloadHash: payloadHash(c.payload) }
    const s = innerCanonical(f)
    return { id: `e2e-inner-00${n + 1}`, input: { from: ALICE, to: BOB, subject: c.subject, priority: 'normal', ...(c.in_reply_to ? { in_reply_to: c.in_reply_to } : {}), sent_at: T.sent, nonce, payload: c.payload }, expected: { payload_hash: f.payloadHash, inner_canonical: s, signature_alice: signIdentity(id.alice, utf8(s)) } }
  })

  return {
    _comment:
      'DRAFT. Candidate test vectors for AMP section 14 (End-to-End Encryption, suite amp-e2e-v1). Produced by the TypeScript reference core in agentmessaging/sdk-typescript and cross-checked by an independent Python script (scripts/crosscheck.py). Not yet in tests/test-vectors.json: 14.16 asks for two independent implementations to agree first. All keys are public RFC test keys or SHA-256 of a label; never use them for real.',
    _spec: 'spec/14-end-to-end-encryption.md (Draft, 0.2.0-proposed)',
    keys: {
      _description: 'Ed25519 seeds are RFC 8032 7.1 tests 1, 2, 3. X25519 alice and bob are RFC 7748 6.1. det(label) = SHA-256("amp-e2e-v1 test vector " + label), truncated to the length needed.',
      ...Object.fromEntries(Object.entries(SEEDS).map(([k, v]) => [k + '_hex', v])),
      public: {
        alice_identity_hex: pubHex(id.alice),
        bob_identity_hex: pubHex(id.bob),
        mallory_identity_hex: pubHex(id.mallory),
        alice_encryption_hex: pubHex(enc.alice),
        bob_encryption_hex: pubHex(enc.bob),
        archive_encryption_hex: pubHex(enc.archive),
        alice_device2_encryption_hex: pubHex(enc.alice2),
        carol_encryption_hex: pubHex(enc.carol),
      },
      fingerprints: {
        alice_identity: fingerprint(id.alice),
        alice_encryption: fingerprint(enc.alice),
        bob_encryption: fpBob,
        archive_encryption: fingerprint(enc.archive),
        alice_device2_encryption: fingerprint(enc.alice2),
        carol_encryption: fingerprint(enc.carol),
      },
    },
    e2e_key_binding: {
      _description: 'sign_input = prefix + JCS(all fields except signature); Ed25519 is deterministic, so signatures are exact.',
      binding: { jcs: canonicalJson(bindingFields), sign_input: Buffer.from(signingInput.binding(bindingFields)).toString(), expected: aliceBinding },
      revocation: { jcs: canonicalJson(revFields), sign_input: Buffer.from(signingInput.revocation(revFields)).toString(), expected: revocation },
      archive_statement: { _note: 'Signed by the RFC 8032 test 1 key acting as a tenant key.', jcs: canonicalJson(archFields), sign_input: Buffer.from(signingInput.archive(archFields)).toString(), expected: archive },
      negative: bindingNegatives(),
    },
    e2e_inner_canonical: innerCases,
    e2e_padding: [0, 1, 2, 3, 255, 256, 257, 1000, 65536, 300000].map((L) => ({ L, padme: padme(L), padded_length: paddedLength(L) })),
    e2e_key_schedule: { content_key_hex: hex(contentKey), aead_key_hex: hex(ks.aeadKey), key_commitment_hex: hex(ks.keyCommitment) },
    e2e_hpke_wrap: {
      _description: 'HPKE base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305. Ephemeral key = DeriveKeyPair(ikmE). info = "amp-e2e-v1 wrap" || SHA-256(from || 0x00 || to || 0x00 || fpR), aad empty.',
      from: ALICE,
      to: BOB,
      recipient_fingerprint: fpBob,
      recipient_private_key_hex: SEEDS.bob_encryption,
      recipient_public_key_hex: pubHex(enc.bob),
      ikmE_hex: hex(det('hpke ikmE')),
      content_key_hex: hex(hpkeContentKey),
      info_hex: hex(info),
      expected: { enc: b64u(w.enc), wrapped_key: b64u(w.wrappedKey) },
    },
    e2e_content: {
      _description: 'aad = "amp-e2e-v1 content" || 0x00 || from || 0x00 || to; nonce = 12 zero bytes; key = aead_key from the content key.',
      from: ALICE,
      to: BOB,
      content_key_hex: hex(contentKey),
      plaintext_utf8: '{"example":"sealed content"}',
      padded_hex: hex(contentPadded),
      expected_ciphertext: b64u(encryptContent(ks.aeadKey, ALICE, BOB, contentPadded)),
    },
    e2e_message: {
      _description: 'A full encrypted message alice -> bob. Fixed: sealed nonce, content key, ikmE. Bob opens it with his X25519 key.',
      input: { ...sealInput, identityPrivateKey: undefined, recipients: [fpBob], now: T.sent, sealed_nonce_hex: hex(det('message nonce', 16)), content_key_hex: hex(det('message content key')), ikmE_hex: [hex(det('message ikmE 0'))] },
      expected: { message: wire, sealed_content: sealed.sealed, ...crafted.detail },
      receive: bobReceives(),
    },
    e2e_open: await openCases(),
    e2e_key_selection: keySelectionCases(),
    e2e_internal: internalCases(),
    e2e_channel: channelVectors(),
  }
}
