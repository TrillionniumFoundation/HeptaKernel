// SPDX-License-Identifier: GPL-2.0-only
"use strict";
// Local data reproduction only: no compiler, linker, child subject or native object.
const fs = require("node:fs"), path = require("node:path"), crypto = require("node:crypto"), vm = require("node:vm");
if (process.argv.length !== 4) throw Error("usage: node check_linux_ns_time_pair_source_data.cjs REPOSITORY_ROOT FRESH_OUTPUT");
const root = fs.realpathSync(process.argv[2]), output = path.resolve(process.argv[3]);
const prefix = "validation/linux-ns-time-pair-source-8180/";
const fixedChecker = {bytes: 39816, sha256: "e07eeea96ad92f4b75456bb20eb55e029567b5d608fe002142e699f259fd240f",
  git_blob: "49116ae80d09b3099676af508f8fa8e1c4194b03"};
const identity = raw => {
  raw = Buffer.from(raw);
  return {bytes: raw.length, sha256: crypto.createHash("sha256").update(raw).digest("hex"),
    git_blob: crypto.createHash("sha1").update(Buffer.from("blob " + raw.length + "\0")).update(raw).digest("hex")};
};
const equalID = (a, b) => a.bytes === b.bytes && a.sha256 === b.sha256 && a.git_blob === b.git_blob;
const checkerPath = path.join(root, "tools/verify_linux_ns_time_pair_source.js"), checkerRaw = fs.readFileSync(checkerPath);
if (!equalID(identity(checkerRaw), fixedChecker)) throw Error("whole fixed checker");
const driverPath = fs.realpathSync(__filename), driverRaw = fs.readFileSync(driverPath);
const names = {
  hia: "src/linux_ns_time_pair.hepta.in", linux_time_c: prefix + "reference/linux-time.c.txt",
  linux_time64_h: prefix + "reference/linux-time64.h.txt", linux_vdso_time64_h: prefix + "reference/linux-vdso-time64.h.txt",
  linux_time_types_h: prefix + "reference/linux-time-types.h.txt"
};
const raws = Object.fromEntries(Object.entries(names).map(([role, name]) => [role, fs.readFileSync(path.join(root, name))]));
const inputs = Object.fromEntries(Object.entries(raws).map(([role, raw]) => [role, raw.toString("utf8")]));
const identities = Object.fromEntries(Object.entries(raws).map(([role, raw]) => [role, identity(raw)]));
// The verified JS checker is trusted code. HIA and Linux inputs remain data, never eval arguments.
const factory = vm.runInThisContext(checkerRaw.toString("utf8"), {filename: checkerPath, timeout: 5000});
if (typeof factory !== "function") throw Error("checker factory");
const result = factory().verify(inputs);
for (const [role, name] of Object.entries(names)) {
  if (!fs.readFileSync(path.join(root, name)).equals(raws[role])) throw Error("input changed");
  if (!equalID(result.inputs[role], identities[role])) throw Error("independent Node hash mismatch");
}
if (!fs.readFileSync(checkerPath).equals(checkerRaw) || !fs.readFileSync(driverPath).equals(driverRaw))
  throw Error("executing source changed");
const expected = Buffer.from(result.expected_metadata.hex, "hex");
if (!equalID(identity(expected), result.expected_metadata.identity)) throw Error("independent expected metadata hash mismatch");
const record = {
  schema: "heptakernel.linux-ns-time-pair-local-source-data-run.v1",
  status: "PURE_JAVASCRIPT_SOURCE_DATA_PASS", node: process.version, V8: process.versions.v8,
  checker: fixedChecker, driver: identity(driverRaw), inputs: identities,
  complete_input_checker_and_driver_reread: true, node_crypto_independently_matches_embedded_hashes: true,
  compiler_invocations: 0, native_subject_invocations: 0, guest_invocations: 0, result
};
fs.mkdirSync(output, {recursive: false, mode: 0o700});
const reportRaw = Buffer.from(JSON.stringify(record, null, 2) + "\n");
fs.writeFileSync(path.join(output, "source-data-result.json"), reportRaw, {flag: "wx", mode: 0o600});
const hexRaw = Buffer.from(result.expected_metadata.hex.match(/.{1,64}/g).join("\n") + "\n");
fs.writeFileSync(path.join(output, "expected-metadata.hex"), hexRaw, {flag: "wx", mode: 0o600});
if (!fs.readFileSync(path.join(output, "source-data-result.json")).equals(reportRaw) ||
    !fs.readFileSync(path.join(output, "expected-metadata.hex")).equals(hexRaw)) throw Error("complete saved output readback");
console.log(JSON.stringify({status: record.status, checker: fixedChecker, driver: record.driver,
  report: identity(reportRaw), cases: result.data_cases.cases,
  allocation_bytes_compared: result.data_cases.whole_allocation_bytes_compared,
  expected_metadata: result.expected_metadata.identity, negative_controls: result.negative_controls.length,
  native_subject_invocations: 0, successful_process_exit_still_required: true}));
