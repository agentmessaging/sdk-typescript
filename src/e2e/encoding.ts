// Byte, base64 and canonical JSON helpers for AMP section 14.
import { createHash } from 'node:crypto'

const enc = new TextEncoder()
// fatal: invalid UTF-8 is an error; ignoreBOM: a BOM stays in the text, so the
// canonical byte compare rejects it.
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

export const utf8 = (s: string): Uint8Array => enc.encode(s)
export const fromUtf8 = (b: Uint8Array): string => dec.decode(b)

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

export const sha256 = (b: Uint8Array): Uint8Array => new Uint8Array(createHash('sha256').update(b).digest())

export const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64')
export const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url')

/** Strict base64url (RFC 4648 section 5, no padding). Throws on anything not in canonical form. */
export function fromB64u(s: string): Uint8Array {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) {
    throw new Error('invalid base64url')
  }
  const b = Buffer.from(s, 'base64url')
  if (b.toString('base64url') !== s) throw new Error('non-canonical base64url')
  return new Uint8Array(b)
}

/** Strict standard base64 with padding. */
export function fromB64(s: string): Uint8Array {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) {
    throw new Error('invalid base64')
  }
  const b = Buffer.from(s, 'base64')
  if (b.toString('base64') !== s) throw new Error('non-canonical base64')
  return new Uint8Array(b)
}

/**
 * Canonical JSON of 04 - Messages ("Canonical Payload JSON"). For the values AMP
 * signs (strings, safe integers, booleans, null, arrays, objects) this is also
 * RFC 8785 (JCS): keys sorted by UTF-16 code units, no whitespace, strings and
 * numbers as JSON.stringify writes them. Written key by key, because a plain
 * object puts integer-like keys first.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null'
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false'
    case 'number':
      if (!Number.isFinite(value)) throw new Error('non-finite number')
      if (Number.isInteger(value) && !Number.isSafeInteger(value)) throw new Error('integer out of range')
      return JSON.stringify(value)
    case 'string':
      // A lone surrogate cannot be written as UTF-8.
      if (!value.isWellFormed()) throw new Error('lone surrogate in string')
      return JSON.stringify(value)
    case 'object': {
      if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']'
      const obj = value as Record<string, unknown>
      const keys = Object.keys(obj)
        .filter((k) => obj[k] !== undefined)
        .sort()
      return '{' + keys.map((k) => canonicalJson(k) + ':' + canonicalJson(obj[k])).join(',') + '}'
    }
    default:
      throw new Error(`cannot canonicalize ${typeof value}`)
  }
}

export const payloadHash = (payload: unknown): string => b64(sha256(utf8(canonicalJson(payload))))

/** UTC time in exactly YYYY-MM-DDTHH:MM:SSZ. */
export const utcSeconds = (d: Date): string => d.toISOString().replace(/\.\d{3}Z$/, 'Z')

export const UTC_SECONDS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/

/** Parses a YYYY-MM-DDTHH:MM:SSZ string to epoch ms, or throws. */
export function parseUtcSeconds(s: unknown): number {
  if (typeof s !== 'string' || !UTC_SECONDS_RE.test(s)) throw new Error('bad timestamp format')
  const t = Date.parse(s)
  if (Number.isNaN(t) || utcSeconds(new Date(t)) !== s) throw new Error('bad timestamp')
  return t
}
