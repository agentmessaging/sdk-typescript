// Parts of section 14 that this first version does not implement. Each fails loudly.
import { E2EError, NOT_IN_V1 } from './errors.ts'

const notYet = (what: string): never => {
  throw new E2EError(NOT_IN_V1, `${what} is not in this first version of the e2e core`)
}

/** 14.7.1: age v1 payload (STREAM, 64 KiB chunks) for attachments. */
export const encryptAttachment = (_file: Uint8Array): never => notYet('attachment encryption (14.7)')
/** 14.7.3 */
export const decryptAttachment = (_ciphertext: Uint8Array, _fileKey: string): never => notYet('attachment decryption (14.7)')
/** 14.3.4 recipient-side archive record (build and send). */
export const buildArchiveRecord = (..._args: unknown[]): never => notYet('archive records (14.3.4)')
/** 14.3.4 step 4: the archive's intake of a record. open({ asArchive: true }) covers the message checks. */
export const openArchiveRecord = (..._args: unknown[]): never => notYet('archive record intake (14.3.4)')
