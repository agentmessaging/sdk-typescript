// The HPKE layer (panva/hpke + the node:crypto AEAD) against RFC 9180 A.2.1:
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, Base mode.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { hpkeSuite } from '../src/e2e/crypto.ts'

const h = (s: string) => new Uint8Array(Buffer.from(s, 'hex'))
const V = {
  info: '4f6465206f6e2061204772656369616e2055726e',
  ikmE: '909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b',
  pkRm: '4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a',
  skRm: '8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb',
  enc: '1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a',
  pt: '4265617574792069732074727574682c20747275746820626561757479',
  aad: '436f756e742d30',
  ct: '1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28',
}

test('RFC 9180 A.2.1 sequence 0: seal with fixed ikmE, then open', async () => {
  const s = hpkeSuite(h(V.ikmE))
  const pkR = await s.DeserializePublicKey(h(V.pkRm))
  const { encapsulatedSecret, ciphertext } = await s.Seal(pkR, h(V.pt), { info: h(V.info), aad: h(V.aad) })
  assert.equal(Buffer.from(encapsulatedSecret).toString('hex'), V.enc)
  assert.equal(Buffer.from(ciphertext).toString('hex'), V.ct)

  const r = hpkeSuite()
  const keyPair = { privateKey: await r.DeserializePrivateKey(h(V.skRm), false), publicKey: await r.DeserializePublicKey(h(V.pkRm)) }
  const pt = await r.Open(keyPair, h(V.enc), h(V.ct), { info: h(V.info), aad: h(V.aad) })
  assert.equal(Buffer.from(pt).toString('hex'), V.pt)
})
