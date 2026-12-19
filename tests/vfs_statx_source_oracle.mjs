// SPDX-License-Identifier: GPL-2.0-only
// Pure source-data oracle. No HIA evaluation, syscall, I/O, or project import.
const U32 = (1n << 32n) - 1n;
const U64 = (1n << 64n) - 1n;
function need(ok, label) { if (!ok) throw new Error(label); }
function input64(value, label) {
  need(typeof value === 'bigint' && value >= 0n && value <= U64, label);
  return value;
}
function putLE(out, offset, width, value) {
  need(Number.isInteger(offset) && Number.isInteger(width) &&
    offset >= 0 && width > 0 && offset + width <= out.length, 'field interval');
  need(value >= 0n && value < (1n << BigInt(width * 8)), 'field width');
  for (let i = 0; i < width; i++) {
    out[offset + i] = Number(value % 256n);
    value /= 256n;
  }
}
export function commonRequestError(flagsBits, requestBits) {
  const flags = input64(flagsBits, 'flags bits') & U32;
  const request = input64(requestBits, 'request bits') & U32;
  // The reserved request bit takes precedence over the invalid sync pair.
  if (request >= (1n << 31n)) return -22n;
  const force = (flags / 8192n) % 2n;
  const dont = (flags / 16384n) % 2n;
  return force === 1n && dont === 1n ? -22n : 0n;
}
export function normalPathFlagsAllowed(flagsBits) {
  const flags = input64(flagsBits, 'flags bits') & U32;
  const allowedBitNumbers = new Set([8, 11, 12, 13, 14]);
  for (let bit = 0; bit < 32; bit++) {
    if (((flags >> BigInt(bit)) & 1n) !== 0n && !allowedBitNumbers.has(bit)) return false;
  }
  return true;
}
export function metadataBytes(inode, size) {
  input64(inode, 'inode'); input64(size, 'size');
  need((inode === 1n || inode === 2n) && size <= 4096n, 'resident metadata domain');
  const out = new Uint8Array(256);
  // Separate UAPI field writes intentionally differ from the HIA packed qwords.
  const reported = [0, 1, 2, 3, 4, 8, 9, 10].reduce((m, bit) => m + (1n << BigInt(bit)), 0n);
  putLE(out, 0, 4, reported);
  putLE(out, 4, 4, 4096n);
  putLE(out, 16, 4, 1n);
  putLE(out, 20, 4, 0n);
  putLE(out, 24, 4, 0n);
  putLE(out, 28, 2, 0o100600n);
  putLE(out, 32, 8, inode);
  putLE(out, 40, 8, size);
  putLE(out, 48, 8, 8n);
  putLE(out, 136, 4, 0n);
  putLE(out, 140, 4, 1n);
  return out;
}
export function outputInterval(addressBits) {
  const address = input64(addressBits, 'output address');
  const base = 0x600000n;
  if (address < base || address > base + 4096n - 256n) return { error: -14n, offset: null };
  return { error: 0n, offset: Number(address - base) };
}
export const SCOPE = Object.freeze({
  schema: 'heptakernel.resident-statx-source-oracle.v1',
  metadata_bytes: 256,
  reported_mask: 0x71f,
  all_times_and_mount_alignment_atomic_masks_clear: true,
  supports_full_path_or_state_validation: false,
  HIA_evaluations: 0, old_project_imports: 0, target_calls: 0
});
