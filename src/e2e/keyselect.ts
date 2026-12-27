// 14.3.3 and 14.9.6 rule 7: which recipient key a sender may use, given what it pinned.
import { parseUtcSeconds, utcSeconds } from './encoding.ts'
import type { EncryptionKeyBinding, KeyRevocation } from './keys.ts'

/** What a sender remembers per address: the newest key it has used, and when it pinned the address. */
export interface KeyPin {
  fingerprint: string
  created_at: string
  expires_at: string
  pinned_at: string
}

/** A signed Agent Card the caller has already verified (02 - Identity), reduced to what freshness needs. */
export interface CardKeys {
  issued_at: string
  encryption_keys: string[]
}

export type KeySelection =
  | { action: 'use'; binding: EncryptionKeyBinding; pin: KeyPin }
  | { action: 'none' }
  | { action: 'stopped' }
  | { action: 'pin_conflict'; reason: string }

const t = parseUtcSeconds
// Ties on created_at break by fingerprint, not by the provider-controlled list order.
const newest = (keys: EncryptionKeyBinding[]) =>
  keys.reduce<EncryptionKeyBinding | undefined>((a, k) => (!a || t(k.created_at) > t(a.created_at) || (t(k.created_at) === t(a.created_at) && k.fingerprint > a.fingerprint) ? k : a), undefined)

/**
 * `validKeys`: bindings that passed verifyKeyBinding (an unsigned provider revocation
 * list may already have removed some; that is how it becomes a pin conflict).
 * `revocations`: signed key revocations that passed verifyKeyRevocation.
 * "none": no key and no pin (K is no). "stopped": a fresh card lists no key, a deliberate
 * stop. "pin_conflict": stop and ask the operator; never fall back to an older key or plaintext.
 */
export function selectRecipientKey(i: {
  validKeys: EncryptionKeyBinding[]
  revocations?: KeyRevocation[]
  pin?: KeyPin
  card?: CardKeys
  now: Date
}): KeySelection {
  const revoked = new Map((i.revocations ?? []).map((r) => [r.fingerprint, r]))
  const live = i.validKeys.filter((k) => !revoked.has(k.fingerprint))
  const use = (b: EncryptionKeyBinding | undefined, why: string): KeySelection =>
    b
      ? { action: 'use', binding: b, pin: { fingerprint: b.fingerprint, created_at: b.created_at, expires_at: b.expires_at, pinned_at: i.pin?.pinned_at ?? utcSeconds(i.now) } }
      : { action: 'pin_conflict', reason: why }

  if (!i.pin) {
    const n = newest(live)
    return n ? use(n, '') : { action: 'none' }
  }
  const pin = i.pin
  const pinCreated = t(pin.created_at)
  const later = live.filter((k) => t(k.created_at) > pinCreated)

  // 3. A fresh card: issued after the newest key's created_at and after the pin.
  if (i.card && t(i.card.issued_at) > pinCreated && t(i.card.issued_at) > t(pin.pinned_at)) {
    if (i.card.encryption_keys.length === 0) return { action: 'stopped' }
    return use(newest(live.filter((k) => i.card!.encryption_keys.includes(k.fingerprint))), 'fresh card names no served key')
  }
  // 2. A signed revocation of the pinned key: superseded_by. When that key is gone (replaced again, expired), a key made
  // after the revocation. With no superseded_by: the newest later key.
  const rev = revoked.get(pin.fingerprint)
  if (rev) {
    if (rev.superseded_by !== undefined) {
      const after = later.filter((k) => t(k.created_at) >= t(rev.revoked_at))
      return use(later.find((k) => k.fingerprint === rev.superseded_by) ?? newest(after), 'superseded_by key not served or not later than the revoked key, and no key made after the revocation')
    }
    return use(newest(later), 'revoked, and no later key served')
  }
  // 1. Expired: never back to an earlier key.
  if (t(pin.expires_at) <= i.now.getTime()) return use(newest(later), 'expired, and no later key served')
  // Still current by every signed statement: it must still be served.
  if (!live.some((k) => k.fingerprint === pin.fingerprint)) return { action: 'pin_conflict', reason: 'newest key dropped without a signed statement' }
  return use(newest([...later, ...live.filter((k) => k.fingerprint === pin.fingerprint)]), '')
}
