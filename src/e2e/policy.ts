// 14.9 Policy, internal traffic and downgrade protection, as pure functions.
import type { RefusalCode } from './errors.ts'

export type Mode = 'none' | 'optional' | 'required'
export type Scope = 'external' | 'always'
export type TrafficClass = 'internal' | 'external'
export interface EncryptionPolicy {
  mode: Mode
  scope: Scope
}

const RANK: Record<Mode, number> = { none: 0, optional: 1, required: 2 }
const stricter = (a: Mode, b: Mode): Mode => (RANK[a] >= RANK[b] ? a : b)

/** "Mode for a message" (14.9.3). */
export const modeFor = (p: EncryptionPolicy, c: TrafficClass): Mode => (c === 'external' || p.scope === 'always' ? p.mode : 'none')

/** Effective mode: the strictest of the agent's own policy and its tenant and provider floors. */
export function effectiveModes(own: EncryptionPolicy, floors: EncryptionPolicy[] = []): Record<TrafficClass, Mode> {
  const m = (c: TrafficClass) => floors.reduce((acc, f) => stricter(acc, modeFor(f, c)), modeFor(own, c))
  return { internal: m('internal'), external: m('external') }
}

/** The one policy object resolution publishes. */
export const publishedPolicy = (eff: Record<TrafficClass, Mode>): EncryptionPolicy => ({
  mode: eff.external,
  scope: eff.internal === eff.external ? 'always' : 'external',
})

/** R of the decision table: does the recipient's published policy require encryption for this class? */
export const recipientRequires = (published: EncryptionPolicy | undefined, c: TrafficClass): boolean =>
  published?.mode === 'required' && (c === 'external' || published.scope === 'always')

/** Default operator_run: true only for a .local mesh provider (14.9.2). */
export const defaultOperatorRun = (providerName: string): boolean => /(^|\.)local$/i.test(providerName)

/** Check 2, first half: the address's domain is P's name or ends with "." + P's name, at a label boundary. */
export function nameCheck(address: string, providerName: string): boolean {
  const at = address.lastIndexOf('@')
  if (at < 0) return false
  const domain = address.slice(at + 1).toLowerCase()
  const p = providerName.toLowerCase()
  return p.length > 0 && (domain === p || domain.endsWith('.' + p))
}

export interface ClassifyInput {
  /** The sender's own configuration for its provider P. Never taken from P or anyone else. */
  operatorRun: boolean
  /** P's provider name (provider.name from the registration response, or the local mesh name). */
  providerName: string
  address: string
  /** P answered "internal": true, on the sender's own authenticated connection, within the cache TTL. */
  providerConfirmsInternal: boolean
  /** The recipient's provider as found by discovery, if not P. */
  recipientProvider?: string
  /** P's internal_providers as pinned by the sender (additions count only once the operator confirmed them). */
  pinnedInternalProviders?: string[]
  /** The recipient's provider lists P in its own internal_providers. */
  partnerListsSender?: boolean
  /** The class the sender pinned for this address earlier, if any. */
  pinnedClass?: TrafficClass
}

/**
 * 14.9.2 "How a sender knows a recipient is internal", checks 1 to 4, and 14.9.6 rule 2.
 * Check 5 (the internal_only route option) is the caller's send step.
 * Returns "conflict" when an address pinned as external now looks internal: stop and ask.
 */
export function classifyRecipient(i: ClassifyInput): TrafficClass | 'conflict' {
  const names =
    nameCheck(i.address, i.providerName) ||
    (i.recipientProvider !== undefined &&
      (i.pinnedInternalProviders ?? []).some((q) => q.toLowerCase() === i.recipientProvider!.toLowerCase()) &&
      i.partnerListsSender === true)
  const internal = i.operatorRun && names && i.providerConfirmsInternal
  if (internal && i.pinnedClass === 'external') return 'conflict'
  return internal ? 'internal' : 'external'
}

export interface DecideInput {
  class: TrafficClass
  /** S: the sender's effective mode for the class. */
  senderMode: Mode
  /** R: recipientRequires(published, class). */
  recipientRequired: boolean
  /** The sender's provider advertises e2ee:v1 (and, for an external recipient, the recipient's provider too). */
  capabilityOnRoute: boolean
  /** The recipient has at least one valid binding (after key selection). */
  validKey: boolean
  /** The address was pinned encryption-capable, and the pinned policy required encryption for this class. */
  pin?: { encryptionCapable: boolean; pinnedRequired: boolean }
}

export type Decision =
  | { action: 'encrypt' }
  | { action: 'plaintext'; internalOnly: boolean }
  | { action: 'refuse'; code: Extract<RefusalCode, 'encryption_not_supported' | 'encryption_key_invalid'> }
  | { action: 'pin_conflict' }

/** 14.9.4 Sender decision table. */
export function decideSend(i: DecideInput): Decision {
  const K = i.capabilityOnRoute && i.validKey
  if (K) {
    if (i.senderMode !== 'none' || i.recipientRequired) return { action: 'encrypt' }
    // 14.9.6 rule 1: an unsigned, weaker published policy must not turn a pinned "required" into plaintext
    if (i.pin?.encryptionCapable && i.pin.pinnedRequired) return { action: 'pin_conflict' }
    return { action: 'plaintext', internalOnly: i.class === 'internal' }
  }
  if (i.senderMode === 'required' || i.recipientRequired) {
    return { action: 'refuse', code: i.capabilityOnRoute ? 'encryption_key_invalid' : 'encryption_not_supported' }
  }
  // 14.9.6 rule 1: pinned encryption-capable, and S would encrypt or the pinned policy required it
  if (i.pin?.encryptionCapable && (i.senderMode !== 'none' || i.pin.pinnedRequired)) return { action: 'pin_conflict' }
  return { action: 'plaintext', internalOnly: i.class === 'internal' }
}

/**
 * 14.9.5 The recipient's own check of a plaintext message. `class` comes from the
 * same test as a sender's (checks 1 to 4 of 14.9.2, with the recipient's own configuration).
 */
export function checkPlaintextAtRecipient(i: { from: string; class: TrafficClass; effective: Record<TrafficClass, Mode> }):
  | { ok: true }
  | { ok: false; error: 'encryption_required' } {
  if (i.from === '_provider') return { ok: true }
  return i.effective[i.class] === 'required' ? { ok: false, error: 'encryption_required' } : { ok: true }
}
