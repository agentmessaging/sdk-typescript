import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createPublicKey } from 'node:crypto'
import { buildVectors } from '../scripts/vectors.ts'
import {
  open,
  seal,
  MemoryReplayStore,
  generateEncryptionKey,
  createKeyBinding,
  verifyKeyBinding,
  createKeyRevocation,
  verifyKeyRevocation,
  createChannelStatement,
  verifyChannelStatement,
  createArchiveStatement,
  verifyArchiveStatement,
  fingerprint,
  innerCanonical,
  payloadHash,
  pad,
  unpad,
  padme,
  effectiveModes,
  publishedPolicy,
  recipientRequires,
  decideSend,
  checkPlaintextAtRecipient,
  encryptAttachment,
  buildArchiveRecord,
  E2EError,
  type OpenInput,
} from '../src/e2e/index.ts'
import { ed25519PrivateFromSeed, x25519PrivateFromRaw } from '../src/e2e/keys.ts'
import { verify } from 'node:crypto'

const V = JSON.parse(readFileSync(new URL('../test-vectors/e2e-v1.json', import.meta.url), 'utf8'))
const unhex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'))
const edPub = (hex: string) =>
  createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(hex, 'hex')]), format: 'der', type: 'spki' })

function openFromVector(message: unknown, r: Record<string, any>, replay: MemoryReplayStore): Promise<Awaited<ReturnType<typeof open>>> {
  const input: OpenInput = {
    message: structuredClone(message),
    senderPublicKey: edPub(r.sender_public_key_hex),
    ownAddress: r.own_address,
    ownKeys: r.own_keys.map((k: string) => x25519PrivateFromRaw(unhex(k))),
    receivedAt: new Date(r.received_at),
    replay,
    fromRelay: r.from_relay,
    ownIsPerson: r.own_is_person,
    allowHistory: r.allow_history,
    knownKeys: r.known_keys,
  }
  return open(input)
}

test('vectors file is exactly what the generator builds (deterministic)', async () => {
  assert.deepEqual(JSON.parse(JSON.stringify(await buildVectors())), V)
})

test('e2e_message: bob opens the full message and gets the sealed content back', async () => {
  const r = await openFromVector(V.e2e_message.expected.message, V.e2e_message.receive, new MemoryReplayStore())
  assert.equal(r.ok, true)
  if (!r.ok) return
  assert.deepEqual(r.stored.payload, V.e2e_message.expected.sealed_content.payload)
  assert.equal(r.stored.envelope.subject, 'Draft contract for review')
  assert.equal(r.stored.envelope.in_reply_to, 'msg_1765620000_aa11bb')
  assert.equal(r.stored.envelope.signature, V.e2e_message.expected.sealed_content.signature)
  assert.equal(r.e2e.outer_payload_hash, V.e2e_message.expected.outer_payload_hash)
  // A later reader re-verifies the stored message with the inner canonical string and e2e.sent_at.
  const s = r.stored
  const str = innerCanonical({
    from: s.envelope.from as string,
    to: s.envelope.to as string,
    subject: s.envelope.subject as string,
    priority: s.envelope.priority as string,
    in_reply_to: s.envelope.in_reply_to as string,
    sent_at: s.security.e2e.sent_at!,
    nonce: s.security.e2e.nonce!,
    payloadHash: payloadHash(s.payload),
  })
  assert.equal(str, V.e2e_message.expected.inner_canonical)
  assert.ok(verify(null, Buffer.from(str), edPub(V.keys.public.alice_identity_hex), Buffer.from(s.envelope.signature as string, 'base64')))
})

for (const c of V.e2e_open) {
  test(`${c.id}: ${c.description}`, async () => {
    const replay = new MemoryReplayStore(() => Date.parse('2026-12-13T10:00:02Z'))
    for (const step of c.steps) {
      const r = await openFromVector(step.message, step.receive, replay)
      if (step.expected.ok) {
        assert.equal(r.ok, true, r.ok ? '' : `failed with ${r.error} at step ${r.step}`)
        if (!r.ok) return
        if (step.expected.history) assert.equal(r.e2e.history, true)
        if (step.expected.subject) assert.equal(r.stored.envelope.subject, step.expected.subject)
        if (step.expected.unknown_keys) assert.deepEqual(r.e2e.unknown_keys ?? [], step.expected.unknown_keys)
      } else {
        assert.equal(r.ok, false, 'accepted a message that must fail')
        if (r.ok) return
        assert.deepEqual({ error: r.error, step: r.step }, { error: step.expected.error, step: step.expected.step })
        assert.equal((r as any).stored, undefined, 'content must not come back on failure')
      }
    }
  })
}

test('e2e_key_binding: the binding verifies; each negative case is not used', () => {
  const alice = edPub(V.keys.public.alice_identity_hex)
  const now = new Date('2026-12-13T10:00:00Z')
  assert.equal(verifyKeyBinding(V.e2e_key_binding.binding.expected, { identityPublicKey: alice, now }).ok, true)
  for (const n of V.e2e_key_binding.negative) {
    const r = verifyKeyBinding(n.binding, { identityPublicKey: edPub(n.identity_public_key_hex), now: new Date(n.now), isRevoked: (fp) => (n.revoked ?? []).includes(fp) })
    assert.deepEqual(r.ok ? 'ok' : r.reason, n.reason, n.id)
  }
  // the person form: key_id must match the device key the caller names
  const dev = ed25519PrivateFromSeed(unhex(V.keys.alice_identity_hex))
  const { publicKey } = generateEncryptionKey()
  const b = createKeyBinding({ identityPrivateKey: dev, encryptionPublicKey: publicKey, createdAt: '2026-12-01T00:00:00Z', expiresAt: '2027-01-01T00:00:00Z', keyId: 'dev-1' })
  assert.equal(verifyKeyBinding(b, { identityPublicKey: createPublicKey(dev), now, keyId: 'dev-1' }).ok, true)
  assert.equal(verifyKeyBinding(b, { identityPublicKey: createPublicKey(dev), now }).ok, false)
})

test('key revocation: verifies with the identity key; one signed by another identity key is ignored', () => {
  const alice = edPub(V.keys.public.alice_identity_hex)
  assert.equal(verifyKeyRevocation(V.e2e_key_binding.revocation.expected, { identityPublicKey: alice }).ok, true)
  const mallory = ed25519PrivateFromSeed(unhex(V.keys.mallory_identity_hex))
  const forged = createKeyRevocation({ identityPrivateKey: mallory, fingerprint: V.keys.fingerprints.alice_encryption, revokedAt: '2026-12-20T08:00:00Z', reason: 'key_loss' })
  assert.equal(verifyKeyRevocation(forged, { identityPublicKey: alice }).ok, false)
  assert.equal(verifyKeyRevocation({ ...forged, identity_fingerprint: V.keys.fingerprints.alice_identity }, { identityPublicKey: alice }).ok, false)
})

test('archive statement: only with a configured tenant key, only for the own tenant', () => {
  const tenant = edPub(V.keys.public.alice_identity_hex)
  const stmt = V.e2e_key_binding.archive_statement.expected
  const now = new Date('2026-12-13T10:00:00Z')
  assert.equal(verifyArchiveStatement(stmt, { tenantKeys: [tenant], ownTenantDomain: 'acme.example.com', now }).ok, true)
  assert.equal(verifyArchiveStatement(stmt, { tenantKeys: [], ownTenantDomain: 'acme.example.com', now }).ok, false)
  assert.equal(verifyArchiveStatement(stmt, { tenantKeys: [edPub(V.keys.public.bob_identity_hex)], ownTenantDomain: 'acme.example.com', now }).ok, false)
  assert.equal(verifyArchiveStatement(stmt, { tenantKeys: [tenant], ownTenantDomain: 'beta.example.net', now }).ok, false)
  const bob = ed25519PrivateFromSeed(unhex(V.keys.bob_identity_hex))
  const other = createArchiveStatement({ tenantPrivateKey: bob, archiveOwner: 'acme.example.com', address: 'archive@acme.example.com', archivePublicKey: generateEncryptionKey().publicKey, createdAt: '2026-12-01T00:00:00Z', expiresAt: '2027-01-01T00:00:00Z' })
  assert.equal(verifyArchiveStatement(other, { tenantKeys: [tenant], ownTenantDomain: 'acme.example.com', now }).ok, false)
})

test('padding: Padmé values, round trip, and the one valid form', () => {
  for (const p of V.e2e_padding) assert.equal(padme(p.L), p.padme)
  for (const L of [0, 1, 255, 256, 1000, 70000]) {
    const d = new Uint8Array(L).fill(7)
    assert.deepEqual(unpad(pad(d)), d)
  }
  const p = pad(new Uint8Array([1, 2, 3]))
  assert.throws(() => unpad(p.subarray(0, p.length - 1)))
  assert.throws(() => unpad(new Uint8Array(256)))
})

test('round trip with fresh randomness: agent with two keys, archive entry, attachment IDs', async () => {
  const alice = ed25519PrivateFromSeed(unhex(V.keys.alice_identity_hex))
  const bobNew = generateEncryptionKey()
  const archive = generateEncryptionKey()
  const payload = {
    type: 'request',
    message: 'files',
    attachments: [
      { id: 'att_1765620000_c0ffee', filename: 'a.pdf', content_type: 'application/pdf', size: 1, digest: 'sha256:' + '0'.repeat(64) },
      { storage: 'afp', filename: 'b.pdf', content_type: 'application/pdf', size: 1, digest: 'sha256:' + '1'.repeat(64), ref: 'afp://s/b.pdf' },
    ],
  }
  const now = new Date()
  const s = await seal({
    from: 'alice@acme.example.com',
    to: 'bob@beta.example.net',
    subject: 'hi',
    priority: 'high',
    payload,
    identityPrivateKey: alice,
    recipients: [{ publicKey: bobNew.publicKey }, { publicKey: archive.publicKey, role: 'archive' }],
    now,
  })
  assert.deepEqual(s.payload.encrypted.attachment_ids, ['att_1765620000_c0ffee'])
  const message = { envelope: { ...s.envelope, id: 'msg_1765620001_abc', timestamp: now.toISOString() }, payload: s.payload }
  const replay = new MemoryReplayStore()
  const base = { senderPublicKey: createPublicKey(alice), ownAddress: 'bob@beta.example.net', receivedAt: now, replay }
  const r = await open({ ...base, message, ownKeys: [bobNew.privateKey] })
  assert.equal(r.ok, true)
  if (r.ok) {
    assert.deepEqual(r.stored.payload, payload)
    assert.deepEqual(r.e2e.archive_keys, [fingerprint(archive.publicKey)])
    assert.deepEqual(r.e2e.unknown_keys, [fingerprint(archive.publicKey)])
  }
  // The archive opens the same message: it skips the to check and the replay steps.
  const a = await open({ ...base, message, ownAddress: 'archive@acme.example.com', ownKeys: [archive.privateKey], asArchive: true })
  assert.equal(a.ok, true)
  // Opened again by bob: replay.
  const again = await open({ ...base, message, ownKeys: [bobNew.privateKey] })
  assert.deepEqual(again.ok ? 'ok' : again.error, 'replay')
})

test('seal refuses bad input', async () => {
  const alice = ed25519PrivateFromSeed(unhex(V.keys.alice_identity_hex))
  const k = generateEncryptionKey().publicKey
  const base = { from: 'alice@acme.example.com', to: 'bob@beta.example.net', subject: 's', priority: 'normal' as const, payload: { type: 'notification', message: 'm' }, identityPrivateKey: alice, recipients: [{ publicKey: k }] }
  await assert.rejects(seal({ ...base, to: 'Bob@beta.example.net' }), E2EError)
  await assert.rejects(seal({ ...base, to: '_provider' }), E2EError)
  await assert.rejects(seal({ ...base, recipients: [] }), E2EError)
  await assert.rejects(seal({ ...base, recipients: [{ publicKey: createPublicKey(alice) }] }), E2EError)
  assert.equal(seal.length, 1, 'no test hook on the public seal')
  await assert.rejects(seal({ ...base, recipients: Array.from({ length: 17 }, () => ({ publicKey: generateEncryptionKey().publicKey })) }), E2EError)
  await assert.rejects(seal({ ...base, recipients: [{ publicKey: k }, { publicKey: k }] }), E2EError)
  await assert.rejects(seal({ ...base, payload: { type: 'encrypted', message: 'm' } }), E2EError)
  await assert.rejects(seal({ ...base, payload: { type: 'notification', message: 'x'.repeat(600_000) } }), E2EError)
})

test('policy: the 14.9.3 examples table', () => {
  const none = undefined
  assert.deepEqual(effectiveModes({ mode: 'optional', scope: 'external' }, none), { internal: 'none', external: 'optional' })
  assert.deepEqual(effectiveModes({ mode: 'optional', scope: 'always' }), { internal: 'optional', external: 'optional' })
  assert.deepEqual(effectiveModes({ mode: 'optional', scope: 'external' }, [{ mode: 'required', scope: 'external' }]), { internal: 'none', external: 'required' })
  assert.deepEqual(effectiveModes({ mode: 'none', scope: 'external' }, [{ mode: 'required', scope: 'always' }]), { internal: 'required', external: 'required' })
  assert.deepEqual(publishedPolicy({ internal: 'none', external: 'required' }), { mode: 'required', scope: 'external' })
  assert.deepEqual(publishedPolicy({ internal: 'required', external: 'required' }), { mode: 'required', scope: 'always' })
  assert.equal(recipientRequires({ mode: 'required', scope: 'external' }, 'internal'), false)
  assert.equal(recipientRequires({ mode: 'required', scope: 'always' }, 'internal'), true)
})

test('policy: the 14.9.4 decision table, row by row', () => {
  const K = { capabilityOnRoute: true, validKey: true }
  const noKey = { capabilityOnRoute: true, validKey: false }
  const noCap = { capabilityOnRoute: false, validKey: true }
  const ext = 'external' as const
  assert.deepEqual(decideSend({ class: ext, senderMode: 'optional', recipientRequired: false, ...K }), { action: 'encrypt' })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'required', recipientRequired: false, ...K }), { action: 'encrypt' })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'none', recipientRequired: true, ...K }), { action: 'encrypt' })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'none', recipientRequired: false, ...K }), { action: 'plaintext', internalOnly: false })
  assert.deepEqual(decideSend({ class: 'internal', senderMode: 'none', recipientRequired: false, ...K }), { action: 'plaintext', internalOnly: true })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'required', recipientRequired: false, ...noCap }), { action: 'refuse', code: 'encryption_not_supported' })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'required', recipientRequired: false, ...noKey }), { action: 'refuse', code: 'encryption_key_invalid' })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'optional', recipientRequired: true, ...noKey }), { action: 'refuse', code: 'encryption_key_invalid' })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'optional', recipientRequired: false, ...noKey }), { action: 'plaintext', internalOnly: false })
  // pin rule with K=yes: a rewritten, weaker published policy must not give plaintext
  assert.deepEqual(decideSend({ class: ext, senderMode: 'none', recipientRequired: false, ...K, pin: { encryptionCapable: true, pinnedRequired: true } }), { action: 'pin_conflict' })
  // pin rule: resolution dropped the keys of a pinned encryption-capable address
  assert.deepEqual(decideSend({ class: ext, senderMode: 'optional', recipientRequired: false, ...noKey, pin: { encryptionCapable: true, pinnedRequired: false } }), { action: 'pin_conflict' })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'none', recipientRequired: false, ...noKey, pin: { encryptionCapable: true, pinnedRequired: true } }), { action: 'pin_conflict' })
  assert.deepEqual(decideSend({ class: ext, senderMode: 'none', recipientRequired: false, ...noKey, pin: { encryptionCapable: true, pinnedRequired: false } }), { action: 'plaintext', internalOnly: false })
})

test('policy: plaintext at the recipient (14.9.5, 14.16 cases)', () => {
  const reqExt = effectiveModes({ mode: 'required', scope: 'external' })
  const reqAll = effectiveModes({ mode: 'required', scope: 'always' })
  assert.deepEqual(checkPlaintextAtRecipient({ from: 'a@x.example', class: 'external', effective: reqExt }), { ok: false, error: 'encryption_required' })
  assert.deepEqual(checkPlaintextAtRecipient({ from: 'a@x.example', class: 'internal', effective: reqExt }), { ok: true })
  assert.deepEqual(checkPlaintextAtRecipient({ from: 'a@x.example', class: 'internal', effective: reqAll }), { ok: false, error: 'encryption_required' })
  assert.deepEqual(checkPlaintextAtRecipient({ from: '_provider', class: 'external', effective: reqAll }), { ok: true })
})

test('not in v1: attachments and archive records fail loudly', () => {
  assert.throws(() => encryptAttachment(new Uint8Array(1)), (e: unknown) => e instanceof E2EError && e.code === 'not_in_v1')
  assert.throws(() => buildArchiveRecord(), (e: unknown) => e instanceof E2EError && e.code === 'not_in_v1')
})

test('replay: two intakes of one message at the same time, exactly one is accepted', async () => {
  const m = V.e2e_message
  const replay = new MemoryReplayStore(() => Date.parse('2026-12-13T10:00:02Z'))
  const rs = await Promise.all([openFromVector(m.expected.message, m.receive, replay), openFromVector(m.expected.message, m.receive, replay)])
  assert.deepEqual(rs.map((r) => (r.ok ? 'ok' : r.error)).sort(), ['ok', 'replay'])
})

test('e2e_channel: every statement case gives the expected result (14.18)', () => {
  assert.ok(V.e2e_channel.cases.length >= 27)
  for (const c of V.e2e_channel.cases) {
    const r = verifyChannelStatement(c.statement, {
      identityPublicKey: edPub(c.from_identity_public_key_hex), from: c.from, to: c.to, toIdentityFingerprint: c.to_identity_fingerprint,
      now: new Date(c.now), ask: c.ask, ...(c.received_at ? { receivedAt: new Date(c.received_at) } : {}),
    })
    assert.equal(r.ok ? 'valid' : r.reason, c.expected === 'valid' ? 'valid' : c.reason, `${c.id} ${c.description}`)
  }
})

test('createChannelStatement refuses fields that do not belong to the action', () => {
  const k = ed25519PrivateFromSeed(new Uint8Array(32).fill(7))
  assert.throws(() => createChannelStatement({ action: 'end', identityPrivateKey: k, channelId: 'ch_x', from: 'a@b.example', to: 'c@d.example', toIdentityFingerprint: 'x', at: '2026-12-13T10:00:00Z' }))
})
