// SPDX-License-Identifier: GPL-2.0-only
"use strict";
/*
 * Data-only full readback of a newly created tar.gz.base64 archive.
 * No archive extraction, subject execution or saved-method execution occurs.
 */
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const zlib = require("node:zlib");
const assert = require("node:assert/strict");

const original = process.argv[2], publication = process.argv[3];
assert.equal(process.argv.length, 4);
assert.equal(original, "/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-unit-01");
assert.equal(publication, "/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-unit-publication-k-01");

function identity(raw) {
  return {
    bytes: raw.length,
    sha256: crypto.createHash("sha256").update(raw).digest("hex"),
    git_blob: crypto.createHash("sha1")
      .update(Buffer.from("blob " + raw.length + "\0", "ascii"))
      .update(raw).digest("hex")
  };
}
function pickedIdentity(value) {
  return {bytes: value.bytes, sha256: value.sha256, git_blob: value.git_blob};
}
function statIdentity(st) {
  return {
    dev: st.dev.toString(), ino: st.ino.toString(), size: st.size.toString(),
    mode: st.mode.toString(), mtime_ns: st.mtimeNs.toString(),
    ctime_ns: st.ctimeNs.toString()
  };
}
function readOriginal(row) {
  const filename = path.join(original, row.path);
  const before = fs.lstatSync(filename, {bigint: true});
  assert(before.isFile());
  assert.deepEqual(statIdentity(before), row.original_stat);
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    assert.deepEqual(statIdentity(fs.fstatSync(fd, {bigint: true})),
                     row.original_stat);
    const raw = fs.readFileSync(fd);
    assert.deepEqual(identity(raw), pickedIdentity(row));
    assert.deepEqual(statIdentity(fs.fstatSync(fd, {bigint: true})),
                     row.original_stat);
    assert.deepEqual(statIdentity(fs.lstatSync(filename, {bigint: true})),
                     row.original_stat);
    return raw;
  } finally {
    fs.closeSync(fd);
  }
}
const manifestRaw = fs.readFileSync(path.join(publication, "original-files-manifest.json"));
assert.deepEqual(identity(manifestRaw), {
  bytes: 11276,
  sha256: "dc629bbd9e713c59c6fee842c320c6cda99274cc83605527fdb5f42315fb3df3",
  git_blob: "04b8774af3d18f671f5e5c83217e51185b15a926"
});
const manifest = JSON.parse(manifestRaw);
assert.equal(manifest.file_count, 22);
assert.equal(manifest.total_file_bytes, 88145);
const expectedNames = manifest.files.map(row => row.path);
assert.deepEqual(expectedNames, [...expectedNames].sort());
assert.equal(new Set(expectedNames).size, 22);
assert.deepEqual(fs.readdirSync(original).sort(), expectedNames);
const originalBytes = new Map();
for (const row of manifest.files) {
  assert(/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(row.path));
  originalBytes.set(row.path, readOriginal(row));
}
const rawTar = fs.readFileSync(path.join(publication, "original-files.tar"));
const gzip = fs.readFileSync(path.join(publication, "original-files.tar.gz"));
assert(rawTar.length <= 2097152 && rawTar.length % 512 === 0);
assert(gzip.length >= 18 && gzip.length <= 1048576);
assert.equal(gzip[0], 31);
assert.equal(gzip[1], 139);
assert.equal(gzip[2], 8);
assert.equal(gzip[3], 0);
assert.equal(gzip.readUInt32LE(4), 0);

const base64Name = "original-files.tar.gz.base64.txt";
const encoded = Buffer.from(gzip.toString("base64") + "\n", "ascii");
fs.writeFileSync(path.join(publication, base64Name), encoded,
                 {flag: "wx", mode: 0o600});
const readback = fs.readFileSync(path.join(publication, base64Name));
assert(readback.equals(encoded));
const text = readback.toString("ascii");
assert(Buffer.from(text, "ascii").equals(readback));
assert(text.endsWith("\n") && !text.endsWith("\n\n"));
const base64 = text.slice(0, -1);
assert(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(base64));
const decoded = Buffer.from(base64, "base64");
assert.equal(decoded.toString("base64"), base64);
assert(decoded.equals(gzip));
const tar = zlib.gunzipSync(decoded, {maxOutputLength: 2097152});
assert(tar.equals(rawTar));
assert.equal(gzip.readUInt32LE(gzip.length - 4), tar.length >>> 0);

function zero(raw) {
  for (const value of raw) if (value !== 0) return false;
  return true;
}
function field(raw, start, length) {
  const data = raw.subarray(start, start + length);
  const firstZero = data.indexOf(0);
  const body = firstZero < 0 ? data : data.subarray(0, firstZero);
  if (firstZero >= 0) assert(zero(data.subarray(firstZero)));
  const result = body.toString("ascii");
  assert(Buffer.from(result, "ascii").equals(body));
  return result;
}
function octal(raw, start, length) {
  const data = raw.subarray(start, start + length);
  assert((data[0] & 128) === 0, "base-256 fields are not in this ustar profile");
  const text = data.toString("ascii").replace(/[\0 ]+$/g, "").replace(/^ +/g, "");
  assert(/^[0-7]+$/.test(text));
  const value = Number.parseInt(text, 8);
  assert(Number.isSafeInteger(value) && value >= 0);
  return value;
}
let offset = 0, payloadBytes = 0;
const recovered = [];
while (offset + 512 <= tar.length) {
  const header = tar.subarray(offset, offset + 512);
  if (zero(header)) {
    assert(offset + 1024 <= tar.length);
    assert(zero(tar.subarray(offset)), "nonzero bytes after tar EOF");
    break;
  }
  assert(recovered.length < manifest.files.length);
  const row = manifest.files[recovered.length];
  assert.equal(field(header, 0, 100), row.path);
  assert.equal(field(header, 345, 155), "");
  assert.equal(field(header, 157, 100), "");
  assert(header.subarray(257, 263).equals(Buffer.from("ustar\0", "ascii")));
  assert.equal(header.subarray(263, 265).toString("ascii"), "00");
  assert(header[156] === 48 || header[156] === 0);
  const mode = octal(header, 100, 8);
  assert.equal(mode, Number.parseInt(row.original_mode_octal, 8));
  assert.equal(octal(header, 108, 8), 0);
  assert.equal(octal(header, 116, 8), 0);
  assert.equal(octal(header, 136, 12), 0);
  assert.equal(field(header, 265, 32), "");
  assert.equal(field(header, 297, 32), "");
  const size = octal(header, 124, 12);
  assert.equal(size, row.bytes);
  let checksum = 0;
  for (let i = 0; i < 512; ++i)
    checksum += i >= 148 && i < 156 ? 32 : header[i];
  assert.equal(octal(header, 148, 8), checksum);
  const bodyStart = offset + 512, bodyEnd = bodyStart + size;
  const next = bodyStart + Math.ceil(size / 512) * 512;
  assert(next <= tar.length && bodyEnd <= next);
  const body = tar.subarray(bodyStart, bodyEnd);
  assert(body.equals(originalBytes.get(row.path)));
  assert.deepEqual(identity(body), pickedIdentity(row));
  assert(zero(tar.subarray(bodyEnd, next)));
  recovered.push({
    path: row.path, ...identity(body),
    archive_mode_octal: mode.toString(8).padStart(4, "0"),
    data_equals_original: true
  });
  payloadBytes += size;
  offset = next;
}
assert.equal(recovered.length, 22);
assert.equal(payloadBytes, manifest.total_file_bytes);
assert(offset + 1024 <= tar.length);
assert(zero(tar.subarray(offset)));
assert.deepEqual(recovered.map(row => row.path), expectedNames);
assert.deepEqual(fs.readdirSync(original).sort(), expectedNames);
for (const row of manifest.files) {
  assert(readOriginal(row).equals(originalBytes.get(row.path)));
  if (row.kind === "utf8-text")
    assert(fs.readFileSync(path.join(publication, row.path))
      .equals(originalBytes.get(row.path)));
}
assert(fs.readFileSync(path.join(publication, "original-files.tar")).equals(tar));
assert(fs.readFileSync(path.join(publication, "original-files.tar.gz")).equals(gzip));
assert(fs.readFileSync(path.join(publication, base64Name)).equals(readback));

const result = {
  schema: "heptakernel.ready-unit-archive-complete-readback.v1",
  status: "PASS_ALL_22_ORIGINAL_FILES_IN_COMPLETE_BASE64_GZIP_USTAR",
  original_files_manifest: identity(manifestRaw),
  archive: {
    published_text_path: base64Name,
    canonical_base64_text: identity(readback),
    decoded_gzip: identity(decoded),
    decoded_tar: identity(tar),
    gzip_crc_and_size_validated_by_standard_zlib: true,
    canonical_base64_roundtrip_equal: true,
    gzip_mtime_zero: true,
    ustar_owner_and_group_zero: true,
    ustar_mtime_zero: true,
    original_file_modes_preserved: true,
    original_file_stats_retained_separately_in_manifest: true,
    archive_extracted_to_filesystem: false
  },
  file_count: recovered.length,
  original_payload_bytes: payloadBytes,
  complete_archive_original_byte_equalities: recovered,
  original_files_still_unchanged: true,
  standalone_nineteen_text_copies_still_equal: true,
  reviewer_execution: {
    data_only_node_method: true,
    original_python_methods_executed: 0,
    compiler_invocations: 0, fixture_invocations: 0,
    target_calls: 0, old_loader_or_owner_invocations: 0, guest_boots: 0
  }
};
const resultRaw = Buffer.from(JSON.stringify(result, null, 2) + "\n");
fs.writeFileSync(path.join(publication, "archive-verification.json"), resultRaw,
                 {flag: "wx", mode: 0o600});
assert(fs.readFileSync(path.join(publication, "archive-verification.json"))
  .equals(resultRaw));
console.log(JSON.stringify({
  status: result.status, files: recovered.length, original_bytes: payloadBytes,
  base64_text: identity(readback), gzip: identity(gzip), tar: identity(tar),
  verification: identity(resultRaw), subjects_executed: 0
}));
