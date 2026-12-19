// SPDX-License-Identifier: MIT
// Independent finite arithmetic/byte projection review. This is not a HIA interpreter.
import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const pins = [
  ['linux_ns_time_pair.hepta.in', 3657, 'eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969', 'e43b9d61a39a7d3c27772270493eeedefb920d49'],
  ['upstream/kernel/time/time.c', 27895, 'ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e', '079ab34f61db66f9c71eb1ac59c7ee54f40d2839'],
  ['upstream/include/linux/time64.h', 4793, '4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1', '9934331c7b86b7fb981c7aec0494ac2f5e72977e'],
  ['upstream/include/vdso/time64.h', 426, '7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834', 'b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb'],
  ['upstream/include/uapi/linux/time_types.h', 1292, '45f5bd4a2412fe6c1f1415a1e00e8521ad45f37117ab7dd1e9fafd7f922b224a', '03a0d8aaadca59152e84f4b461759846423b898a'],
];
function need(condition, message) { if (!condition) throw Error(message); }
function identity(bytes) {
  return { bytes: bytes.length,
    sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
    git_blob: crypto.createHash('sha1').update(Buffer.from('blob ' + bytes.length + '\0')).update(bytes).digest('hex') };
}
const identities = [];
for (const [relative, count, sha256, git_blob] of pins) {
  const actual = identity(fs.readFileSync(path.join(root, relative)));
  need(actual.bytes === count && actual.sha256 === sha256 && actual.git_blob === git_blob, 'input identity: ' + relative);
  identities.push({ path: relative, ...actual });
}
const source = fs.readFileSync(path.join(root, pins[0][0]), 'utf8');
function decimalConstant(name) {
  const matches = [...source.matchAll(new RegExp('^  ' + name + ':u64 = const\\(\\) \\{"value":([0-9]+)\\}$', 'gm'))];
  need(matches.length === 1, 'exact decimal constant ' + name);
  return BigInt(matches[0][1]);
}
const sign = decimalConstant('sign_mask');
const allBits = decimalConstant('all_bits');
const divisor = decimalConstant('negative_units');
const lastNanosecond = decimalConstant('last_nanosecond');
need(sign === (1n << 63n) && allBits === ((1n << 64n) - 1n), 'u64 constants without Number conversion');
need(divisor === 1000000000n && lastNanosecond === divisor - 1n, 'normalization constants');
const lower = -(1n << 63n), upper = (1n << 63n) - 1n;
function floorDiv(x, y) {
  const quotient = x / y, remainder = x % y;
  return remainder < 0n ? quotient - 1n : quotient;
}
function reference(n, scale) {
  // The timeval reference first floors the complete signed input to microseconds.
  const total = floorDiv(n, scale), units = 1000000000n / scale;
  const seconds = floorDiv(total, units);
  return [seconds, total - seconds * units];
}
function sourceProjection(n, scale) {
  const bits = BigInt.asUintN(64, n);
  if ((bits & sign) === 0n) return [bits / divisor, (bits % divisor) / scale];
  const lessOne = bits ^ allBits;
  const secondsBits = BigInt.asUintN(64, allBits - lessOne / divisor);
  const normalized = lastNanosecond - lessOne % divisor;
  return [BigInt.asIntN(64, secondsBits), normalized / scale];
}
function referenceBytes(n, scale) {
  const [seconds, subseconds] = reference(n, scale);
  const bytes = new Uint8Array(16);
  const view = new DataView(bytes.buffer);
  view.setBigInt64(0, seconds, true);
  view.setBigUint64(8, subseconds, true);
  return bytes;
}
function projectedWrite(backing, start, length, n, scale) {
  if (length < 16) return { status: 2, writes: [] };
  const values = sourceProjection(n, scale).map(v => BigInt.asUintN(64, v));
  const writes = [];
  for (let at = 0; at < 8; at++) {
    for (let field = 0; field < 2; field++) {
      const relative = at + field * 8;
      need(relative < length, 'projection write bounds');
      backing[start + relative] = Number(values[field] & 255n);
      writes.push(relative);
      values[field] >>= 8n;
    }
  }
  return { status: 0, writes };
}
const signedValues = new Set();
function add(n) { if (n >= lower && n <= upper) signedValues.add(n.toString()); }
for (let d = 0n; d <= 32n; d++) { add(lower + d); add(upper - d); }
for (let n = -1025n; n <= 1025n; n++) add(n);
for (const q of [-9223372037n, -9223372036n, -2147483648n, -2n, -1n, 0n, 1n, 2n, 2147483647n, 9223372035n, 9223372036n]) {
  for (const r of [-1001n, -1000n, -999n, -1n, 0n, 1n, 999n, 1000n, 1001n]) add(q * 1000000000n + r);
}
for (let bit = 0n; bit < 63n; bit++) for (const d of [-1n, 0n, 1n]) {
  add((1n << bit) + d); add(-(1n << bit) + d);
}
let random = 0x8180e43b9d61a39an;
for (let i = 0; i < 256; i++) {
  random = BigInt.asUintN(64, random ^ (random << 13n));
  random = BigInt.asUintN(64, random ^ (random >> 7n));
  random = BigInt.asUintN(64, random ^ (random << 17n));
  add(BigInt.asIntN(64, random));
}
const capacities = [...Array.from({ length: 18 }, (_, i) => i), 31, 32, 63];
const starts = [0, 7];
let arithmeticPairs = 0, wholeBuffers = 0, shortViews = 0, fullViews = 0;
const transcript = crypto.createHash('sha256');
const examples = [];
for (const text of signedValues) {
  const n = BigInt(text);
  for (const scale of [1n, 1000n]) {
    const expected = reference(n, scale), projected = sourceProjection(n, scale);
    need(expected[0] === projected[0] && expected[1] === projected[1], 'signed arithmetic mismatch ' + text);
    need(expected[1] >= 0n && expected[1] < 1000000000n / scale, 'normalized subsecond');
    const raw = referenceBytes(n, scale);
    transcript.update(text + ':' + scale.toString() + ':').update(raw);
    arithmeticPairs++;
    if ([lower, upper, -1000000001n, -1000000000n, -1001n, -1000n, -999n, -1n, 0n, 1n].includes(n)) {
      examples.push({ nanoseconds: text, scale: scale.toString(), seconds: expected[0].toString(), subseconds: expected[1].toString(), little_endian_hex: Buffer.from(raw).toString('hex') });
    }
    for (const length of capacities) for (const start of starts) {
      const backing = Uint8Array.from({ length: start + length + 23 }, (_, i) => (i * 137 + 93) & 255);
      const before = backing.slice(), expectedWhole = backing.slice();
      if (length >= 16) expectedWhole.set(raw, start);
      const outcome = projectedWrite(backing, start, length, n, scale);
      need(outcome.status === (length < 16 ? 2 : 0), 'status');
      need(backing.every((value, index) => value === expectedWhole[index]), 'whole backing bytes');
      if (length < 16) {
        need(outcome.writes.length === 0 && backing.every((v, i) => v === before[i]), 'short view made write');
        shortViews++;
      } else {
        need(outcome.writes.length === 16 && new Set(outcome.writes).size === 16 && outcome.writes.every(v => v >= 0 && v < 16), 'exact unique sixteen byte writes');
        fullViews++;
      }
      wholeBuffers++;
    }
  }
}
const result = {
  schema: 'heptakernel.linux-ns-time-pair-independent-arithmetic.v1',
  status: 'PASS_FINITE_MATHEMATICAL_AND_BYTE_PROJECTION',
  inputs: identities,
  signed_values: signedValues.size,
  arithmetic_pairs: arithmeticPairs,
  whole_buffer_comparisons: wholeBuffers,
  short_views: shortViews,
  full_views: fullViews,
  capacities, view_starts: starts, trailing_bytes: 23,
  transcript_sha256: transcript.digest('hex'),
  final_seed_hex: random.toString(16).padStart(16, '0'),
  examples,
  scope: { JavaScript_BigInt_and_Uint8Array: true, HIA_instruction_interpretation: false, HIA_compilation: false, native_execution: false, Python_execution: false, existing_caller_adoption: false, full_s64_exhaustive_execution: false },
};
fs.writeFileSync(path.join(root, 'independent-data-result.json'), JSON.stringify(result, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
console.log(JSON.stringify({ status: result.status, signed_values: result.signed_values, arithmetic_pairs: arithmeticPairs, whole_buffer_comparisons: wholeBuffers, short_views: shortViews, full_views: fullViews, transcript_sha256: result.transcript_sha256 }));
