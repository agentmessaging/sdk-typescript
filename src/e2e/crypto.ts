// The amp-e2e-v1 primitives (14.5.1, 14.5.3): HPKE key wrap, content key schedule,
// content encryption. HPKE is panva/hpke; X25519 runs in WebCrypto (OpenSSL), and
// ChaCha20-Poly1305 runs in node:crypto (OpenSSL) for both HPKE and the content.
import { createCipheriv, createDecipheriv, hkdfSync, type KeyObject } from 'node:crypto'
import * as HPKE from 'hpke'
import { concat, sha256, utf8 } from './encoding.ts'
import { rawPrivateKey, rawPublicKey } from './keys.ts'

const ZERO_NONCE = new Uint8Array(12)
const TAG = 16

export function chachaSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array): Uint8Array {
  const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG })
  c.setAAD(aad, { plaintextLength: pt.length })
  return concat(c.update(pt), c.final(), c.getAuthTag())
}

export function chachaOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array {
  if (ct.length < TAG) throw new Error('ciphertext too short')
  const d = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG })
  d.setAuthTag(ct.subarray(ct.length - TAG))
  d.setAAD(aad, { plaintextLength: ct.length - TAG })
  return concat(d.update(ct.subarray(0, ct.length - TAG)), d.final())
}

// RFC 9180 AEAD 0x0003 on node:crypto. Node's WebCrypto ChaCha20-Poly1305 is still
// experimental, so it is not used.
const AEAD_ChaCha20Poly1305: HPKE.AEADFactory = () => ({
  id: 0x0003,
  type: 'AEAD',
  name: 'ChaCha20Poly1305',
  Nk: 32,
  Nn: 12,
  Nt: TAG,
  async Seal(key, nonce, aad, pt) {
    return chachaSeal(key, nonce, aad, pt)
  },
  async Open(key, nonce, aad, ct) {
    return chachaOpen(key, nonce, aad, ct)
  },
})

/** Test hook: a KEM whose ephemeral key comes from DeriveKeyPair(ikmE), as in RFC 9180 Appendix A. */
const fixedEphemeralKem =
  (ikmE: Uint8Array): HPKE.KEMFactory =>
  () => {
    const kem = HPKE.KEM_DHKEM_X25519_HKDF_SHA256()
    // Encap takes its ephemeral key from this.GenerateKeyPair.
    return { ...kem, GenerateKeyPair: () => kem.DeriveKeyPair(ikmE, false) }
  }

export const hpkeSuite = (ikmE?: Uint8Array): HPKE.CipherSuite =>
  new HPKE.CipherSuite(ikmE ? fixedEphemeralKem(ikmE) : HPKE.KEM_DHKEM_X25519_HKDF_SHA256, HPKE.KDF_HKDF_SHA256, AEAD_ChaCha20Poly1305)

const suite = hpkeSuite()

/** info = "amp-e2e-v1 wrap" || SHA-256(from || 0x00 || to || 0x00 || fpR); 47 bytes. */
export const wrapInfo = (from: string, to: string, fpR: string): Uint8Array =>
  concat(utf8('amp-e2e-v1 wrap'), sha256(concat(utf8(from), Uint8Array.of(0), utf8(to), Uint8Array.of(0), utf8(fpR))))

/** aad = "amp-e2e-v1 content" || 0x00 || from || 0x00 || to */
export const contentAad = (from: string, to: string): Uint8Array =>
  concat(utf8('amp-e2e-v1 content'), Uint8Array.of(0), utf8(from), Uint8Array.of(0), utf8(to))

export function keySchedule(contentKey: Uint8Array): { aeadKey: Uint8Array; keyCommitment: Uint8Array } {
  const expand = (info: string) => new Uint8Array(hkdfSync('sha256', contentKey, 'amp-e2e-v1', info, 32))
  return { aeadKey: expand('amp-e2e-v1 aead key'), keyCommitment: expand('amp-e2e-v1 key commitment') }
}

export const encryptContent = (aeadKey: Uint8Array, from: string, to: string, padded: Uint8Array): Uint8Array =>
  chachaSeal(aeadKey, ZERO_NONCE, contentAad(from, to), padded)

export const decryptContent = (aeadKey: Uint8Array, from: string, to: string, ct: Uint8Array): Uint8Array =>
  chachaOpen(aeadKey, ZERO_NONCE, contentAad(from, to), ct)

/** HPKE.SealBase(pkR, info, aad = "", pt = content_key). */
export async function wrapKey(
  recipientPublicKey: KeyObject,
  info: Uint8Array,
  contentKey: Uint8Array,
  ikmE?: Uint8Array,
): Promise<{ enc: Uint8Array; wrappedKey: Uint8Array }> {
  const s = ikmE ? hpkeSuite(ikmE) : suite
  const pkR = await s.DeserializePublicKey(rawPublicKey(recipientPublicKey))
  const { encapsulatedSecret, ciphertext } = await s.Seal(pkR, contentKey, { info })
  return { enc: encapsulatedSecret, wrappedKey: ciphertext }
}

/** HPKE.OpenBase. Throws on any failure, including an all-zero DH result (OpenSSL refuses it). */
export async function unwrapKey(
  recipientPrivateKey: KeyObject,
  info: Uint8Array,
  enc: Uint8Array,
  wrappedKey: Uint8Array,
): Promise<Uint8Array> {
  const privateKey = await suite.DeserializePrivateKey(rawPrivateKey(recipientPrivateKey), false)
  const publicKey = await suite.DeserializePublicKey(rawPublicKey(recipientPrivateKey))
  return suite.Open({ privateKey, publicKey }, enc, wrappedKey, { info })
}
