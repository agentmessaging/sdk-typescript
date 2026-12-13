// 14.5.4 Padding: Padmé length, then ISO/IEC 7816-4 (0x80, then zeros).

/** Padmé (Nikitin et al., PETS 2019). Exact for integers below 2^53. */
export function padme(L: number): number {
  if (!Number.isSafeInteger(L) || L < 0) throw new RangeError('bad length')
  if (L <= 2) return L
  const E = L.toString(2).length - 1
  const S = E.toString(2).length
  const step = 2 ** (E - S)
  return Math.ceil(L / step) * step
}

export const paddedLength = (L: number): number => Math.max(256, padme(L + 1))

export function pad(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(paddedLength(data.length))
  out.set(data)
  out[data.length] = 0x80
  return out
}

/** Removes padding. Throws unless it is exactly the one valid padded form. */
export function unpad(padded: Uint8Array): Uint8Array {
  let i = padded.length - 1
  while (i >= 0 && padded[i] === 0) i--
  if (i < 0 || padded[i] !== 0x80) throw new Error('padding: no 0x80 marker')
  if (padded.length !== paddedLength(i)) throw new Error('padding: not the Padmé length')
  return padded.subarray(0, i)
}
