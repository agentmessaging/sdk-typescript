/** Recipient-side failure reasons (14.6, 14.9.5). Recorded in security.e2e.error. */
export type OpenFailure =
  | 'signature_invalid'
  | 'format_invalid'
  | 'decryption_failed'
  | 'binding_mismatch'
  | 'replay'
  | 'encryption_required'

/** Provider and sender refusal codes (14.9.7). */
export type RefusalCode =
  | 'encryption_required'
  | 'encryption_not_allowed'
  | 'encryption_not_supported'
  | 'encryption_key_invalid'
  | 'recipient_not_internal'

/** Thrown by sender-side calls (seal, key creation) on bad input, and by the v1 stubs. */
export class E2EError extends Error {
  readonly code: string
  constructor(code: string, message: string) {
    super(message)
    this.name = 'E2EError'
    this.code = code
  }
}

export const NOT_IN_V1 = 'not_in_v1'
