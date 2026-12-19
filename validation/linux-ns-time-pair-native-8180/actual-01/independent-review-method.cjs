// SPDX-License-Identifier: GPL-2.0-only
"use strict";
/*
 * Independent DATA-ONLY review of one completed ns-time unit's saved files.
 * This method does not import or execute any saved method, executable, HIA,
 * compiler or guest. It reads ELF bytes and saved JSON and writes fresh
 * publication evidence only. No child-process or dynamic-loader API is used.
 */
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const assert = require("node:assert/strict");
const {isDeepStrictEqual} = require("node:util");

const original = process.argv[2];
const publication = process.argv[3];
assert.equal(process.argv.length, 4);
assert.equal(original, "/workspace/scratch/8180d1087e74/source-review-02/ns-time-unit-01");
assert.equal(publication, "/workspace/scratch/8180d1087e74/source-review-02/ns-time-unit-publication-k-01");
assert.equal(fs.realpathSync(original), original);
assert.equal(fs.realpathSync(publication), publication);
const names = [
  "actual-result.json", "candidate.o", "compile.stderr", "compile.stdout",
  "expected-recipe.json", "fixture.c", "linked-byte-review-method.py",
  "linked-byte-review.json", "ns-time-unit", "postcheck-method.py",
  "postcheck-terminal.json", "preparation-method.py", "preparation.json",
  "source.hepta.in", "terminal-records.json", "unit.stderr", "unit.stdout"
].sort();
const binaries = new Set(["candidate.o", "ns-time-unit"]);
assert.deepEqual(fs.readdirSync(original).sort(), names);

function identity(bytes) {
  return {
    bytes: bytes.length,
    sha256: crypto.createHash("sha256").update(bytes).digest("hex"),
    git_blob: crypto.createHash("sha1")
      .update(Buffer.from("blob " + bytes.length + "\0", "ascii"))
      .update(bytes).digest("hex")
  };
}
function pickedIdentity(value) {
  return {bytes: value.bytes, sha256: value.sha256, git_blob: value.git_blob};
}
function statIdentity(value) {
  return {
    dev: value.dev.toString(), ino: value.ino.toString(),
    size: value.size.toString(), mode: value.mode.toString(),
    mtime_ns: value.mtimeNs.toString(), ctime_ns: value.ctimeNs.toString()
  };
}
function readStable(filename, maximum) {
  const beforePath = fs.lstatSync(filename, {bigint: true});
  assert(beforePath.isFile(), "not a regular file: " + filename);
  assert(beforePath.size >= 0n && beforePath.size <= BigInt(maximum));
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const before = fs.fstatSync(fd, {bigint: true});
    assert.deepEqual(statIdentity(before), statIdentity(beforePath));
    const raw = fs.readFileSync(fd);
    const after = fs.fstatSync(fd, {bigint: true});
    assert.equal(BigInt(raw.length), before.size);
    assert.deepEqual(statIdentity(after), statIdentity(before));
    assert.deepEqual(statIdentity(fs.lstatSync(filename, {bigint: true})),
                     statIdentity(before));
    return {raw, stat: statIdentity(before),
            mode: Number(before.mode & 0o7777n)};
  } finally {
    fs.closeSync(fd);
  }
}
function json(raw) {
  const text = raw.toString("utf8");
  assert(Buffer.from(text, "utf8").equals(raw), "noncanonical UTF-8 input");
  return JSON.parse(text);
}
function sameIdentity(raw, expected) {
  assert.deepEqual(identity(raw), pickedIdentity(expected));
}
const inputs = new Map();
const manifestRows = [];
let totalBytes = 0;
for (const name of names) {
  const item = readStable(path.join(original, name), 262144);
  inputs.set(name, item);
  totalBytes += item.raw.length;
  manifestRows.push({
    path: name, ...identity(item.raw),
    original_mode_octal: item.mode.toString(8).padStart(4, "0"),
    original_stat: item.stat,
    kind: binaries.has(name) ? "binary-data" : "utf8-text"
  });
}
assert(totalBytes < 1048576);
const bytes = name => {
  assert(inputs.has(name), "unlisted original input");
  return inputs.get(name).raw;
};
const prep = json(bytes("preparation.json"));
const terminals = json(bytes("terminal-records.json"));
const linked = json(bytes("linked-byte-review.json"));
const actual = json(bytes("actual-result.json"));
const postcheckTerminal = json(bytes("postcheck-terminal.json"));
const recipe = json(bytes("expected-recipe.json"));
sameIdentity(bytes("actual-result.json"), {
  bytes: 4236,
  sha256: "19de17f16739c3e2a98b91581514ae825dca9ac24cdb5310cd47cfb75b499b91",
  git_blob: "3e2cbac17238defde49c0ba6d88a838451579d7a"
});
const fixedInputPins = {
  "fixture.c": "f9c53de67352dc1f6d81c7c006ed740656727ac7",
  "candidate.o": "e34be1f63e9d662bcd92c354c760db0689ce061f",
  "source.hepta.in": "e43b9d61a39a7d3c27772270493eeedefb920d49",
  "expected-recipe.json": "8a0a57d38364d6da7357a6bcc52b8c88fe3e392b"
};
assert.equal(prep.schema, "heptakernel.ns-time-ordinary-unit-preparation.v1");
assert.equal(prep.status, "INPUTS_STAGED_NO_COMPILER_OR_UNIT_LAUNCH");
assert.equal(prep.source_commit, "2986e5842356aeec4dde4548e385fafed55e46ea");
assert.equal(prep.inputs.length, 4);
assert.deepEqual(prep.inputs.map(x => x.path), Object.keys(fixedInputPins));
for (const pin of prep.inputs) {
  assert.equal(pin.git_blob, fixedInputPins[pin.path]);
  sameIdentity(bytes(pin.path), pin);
}
assert.equal(prep.compiler.path, "/usr/bin/x86_64-linux-gnu-gcc-14");
const currentCompiler = readStable(prep.compiler.path, 2097152);
sameIdentity(currentCompiler.raw, prep.compiler);
assert.deepEqual(actual.compiler, prep.compiler);
assert.equal(prep.HIA_compiler_calls, 0);
assert.equal(prep.C_build_calls, 0);
assert.equal(prep.unit_processes, 0);
assert.equal(prep.old_native_path_resumed, false);

const expectedCompileArguments = [
  prep.compiler.path, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
  "-pedantic-errors", "-fno-lto", "-fno-pie", "-no-pie",
  "-Wl,--build-id=none", "-Wl,-z,noexecstack",
  path.join(original, "fixture.c"), path.join(original, "candidate.o"),
  "-o", path.join(original, "ns-time-unit")
];
assert.deepEqual(prep.compiler_argv, expectedCompileArguments);
assert.deepEqual(prep.compiler_environment, {
  PATH: "/usr/bin:/bin", LANG: "C", LC_ALL: "C", TMPDIR: original
});
assert.equal(prep.compile_timeout_seconds, 30);
assert.equal(prep.unit_timeout_seconds, 20);
assert.deepEqual(prep.unit_argv, [path.join(original, "ns-time-unit")]);
const compilePrefix = [
  "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C",
  "TMPDIR=" + original, "/usr/bin/timeout", "--signal=KILL", "30s"
];
const unitPrefix = [
  "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C",
  "/usr/bin/timeout", "--signal=KILL", "20s"
];
const quote = text => "'" + text.replace(/'/g, "'\\''") + "'";
function checkLaunch(stage, prefix, command, outName, errName, chunk) {
  assert.equal(stage.launch.cwd, original);
  assert.deepEqual(stage.launch.argv, prefix.concat(command));
  const exact = stage.launch.argv.map(quote).join(" ") +
    " > " + quote(path.join(original, outName)) +
    " 2> " + quote(path.join(original, errName));
  assert.equal(stage.launch.cmd, exact);
  assert.equal(stage.terminal.chunk_id, chunk);
  assert.equal(stage.terminal.exit_code, 0);
  assert.equal(stage.terminal.output, "");
  assert.equal(stage.terminal.original_token_count, 0);
  assert.equal(Object.hasOwn(stage.terminal, "session_id"), false);
}
checkLaunch(terminals.compile, compilePrefix, expectedCompileArguments,
            "compile.stdout", "compile.stderr", "96060b");
checkLaunch(terminals.unit, unitPrefix, prep.unit_argv,
            "unit.stdout", "unit.stderr", "81878c");
assert.equal(terminals.schema,
             "heptakernel.ns-time-ordinary-unit-original-terminal-records.v1");
assert.equal(terminals.preparation.exit_code, 0);
const initialTerminal = JSON.parse(terminals.preparation.output);
sameIdentity(bytes("preparation.json"), initialTerminal.preparation);
assert.equal(initialTerminal.output, original);
assert.equal(initialTerminal.inputs, 4);
assert.equal(initialTerminal.C_build_calls, 0);
assert.equal(initialTerminal.unit_processes, 0);
assert.equal(terminals.linked_byte_review.exit_code, 0);
assert.deepEqual(JSON.parse(terminals.linked_byte_review.output), linked);
assert.equal(postcheckTerminal.chunk_id, "01537f");
assert.equal(postcheckTerminal.exit_code, 0);
assert.equal(Object.hasOwn(postcheckTerminal, "session_id"), false);
const postcheck = JSON.parse(postcheckTerminal.output);
sameIdentity(bytes("actual-result.json"), postcheck.report);
assert.equal(postcheck.input_rechecks, true);

const expectedSummary = {
  status: "PASS_FINITE_NS_TIME_PAIR", vectors: 2607, calls: 312840,
  short_calls: 250272, success_calls: 62568,
  calls_per_export: [156420, 156420], oracle_sanity_cases: 12,
  exports: 2, alignments: 3, oracle: "signed_i128_floor_division",
  full_s64_exhaustive: false
};
const expectedStdout = JSON.stringify(expectedSummary) + "\n";
assert.equal(recipe.status, "SOURCE_ONLY_NOT_RUN");
assert.equal(recipe.future_recipe.executed, false);
assert.equal(recipe.future_recipe.expected_if_future_test_succeeds.stdout_utf8,
             expectedStdout);
assert.deepEqual(
  recipe.future_recipe.expected_if_future_test_succeeds.parsed_summary,
  expectedSummary
);
assert.equal(prep.expected_stdout, expectedStdout);
assert(bytes("unit.stdout").equals(Buffer.from(expectedStdout, "utf8")));
assert.deepEqual(json(bytes("unit.stdout")), expectedSummary);
for (const name of ["compile.stdout", "compile.stderr", "unit.stderr"])
  assert.equal(bytes(name).length, 0);
for (const name of ["compile.stdout", "compile.stderr", "unit.stdout", "unit.stderr"])
  sameIdentity(bytes(name), actual.streams[name]);
assert.equal(32 + 13 * 11 + 2 * 64 + 4 * 64 + 2048, 2607);
assert.equal(2607 * 2 * 20 * 3, 312840);
assert.equal(2607 * 2 * 16 * 3, 250272);
assert.equal(2607 * 2 * 4 * 3, 62568);
assert.equal(312840 * 135, 42233400);
assert.deepEqual(actual.unit_summary, expectedSummary);
assert.deepEqual(postcheck.summary, expectedSummary);
assert.equal(actual.whole_allocation_bytes_compared, 42233400);
assert.equal(postcheck.whole_allocation_bytes_compared, 42233400);
assert.equal(actual.schema, "heptakernel.ns-time-ordinary-unit-actual.v1");
assert.equal(actual.status,
             "PASS_FINITE_ORDINARY_C_ARITHMETIC_UNIT_AND_LINKED_BYTES");
assert.equal(postcheck.status, actual.status);
assert.equal(actual.source_commit, prep.source_commit);
sameIdentity(bytes("preparation.json"), actual.preparation);
sameIdentity(bytes("terminal-records.json"), actual.terminal_records);
sameIdentity(bytes("linked-byte-review.json"), actual.linked_byte_review);
sameIdentity(bytes("source.hepta.in"), actual.source);
sameIdentity(bytes("fixture.c"), actual.fixture);
sameIdentity(bytes("candidate.o"), actual.object);
sameIdentity(bytes("ns-time-unit"), actual.executable);
sameIdentity(bytes("ns-time-unit"), postcheck.executable);
assert.deepEqual(actual.actual_execution, {
  new_HIA_compiler_invocations: 0,
  C_compile_and_link_driver_invocations: 1,
  compile_returncode: 0,
  unit_process_invocations: 1,
  unit_returncode: 0,
  unit_timeout_seconds: 20,
  target_calls: 312840,
  new_guest_calls: 0,
  old_native_path_resumed: false
});
assert.equal(actual.typed_u32_results_checked, true);
assert.equal(actual.allocation_canaries_and_unused_capacity_checked, true);
assert.equal(actual.all_inputs_compiler_and_executable_unchanged_after_run, true);
assert.deepEqual(actual.qualification, {
  finite_component_native_behavior: true,
  complete_static_linked_text_and_metadata: true,
  runtime_memory_snapshot: false,
  full_s64_exhaustive: false,
  actual_kernel_caller_adoption: false,
  whole_time_subsystem: false,
  whole_system_gate_closed: false,
  full_linux: false
});

function parseElf(raw, expectedType) {
  assert(raw.length >= 64 && raw.length < 1048576);
  assert(raw.subarray(0, 7).equals(Buffer.from([127,69,76,70,2,1,1])));
  const u16 = at => raw.readUInt16LE(at);
  const u32 = at => raw.readUInt32LE(at);
  const u64 = at => {
    const value = raw.readBigUInt64LE(at);
    assert(value <= BigInt(Number.MAX_SAFE_INTEGER));
    return Number(value);
  };
  assert.equal(u16(16), expectedType);
  assert.equal(u16(18), 62);
  assert.equal(u32(20), 1);
  assert.equal(u16(52), 64);
  assert.equal(u16(58), 64);
  const sectionOffset = u64(40), sectionCount = u16(60), namesIndex = u16(62);
  assert(sectionCount > 0 && sectionCount <= 128 && namesIndex < sectionCount);
  assert(sectionOffset + sectionCount * 64 <= raw.length);
  const sections = [];
  for (let index = 0; index < sectionCount; ++index) {
    const at = sectionOffset + index * 64;
    const row = {
      index, nameIndex: u32(at), type: u32(at+4), flags: u64(at+8),
      address: u64(at+16), offset: u64(at+24), size: u64(at+32),
      link: u32(at+40), info: u32(at+44), alignment: u64(at+48),
      entrySize: u64(at+56)
    };
    if (row.type !== 8)
      assert(row.offset + row.size <= raw.length);
    sections.push(row);
  }
  function data(row) {
    assert.notEqual(row.type, 8);
    return raw.subarray(row.offset, row.offset + row.size);
  }
  function string(table, at) {
    assert(at >= 0 && at < table.length);
    const end = table.indexOf(0, at);
    assert(end >= at);
    const result = table.subarray(at, end).toString("ascii");
    assert(Buffer.from(result, "ascii").equals(table.subarray(at, end)));
    assert(/^[\x20-\x7e]*$/.test(result));
    return result;
  }
  assert.equal(sections[namesIndex].type, 3);
  const namesBytes = data(sections[namesIndex]);
  const byName = new Map();
  for (const row of sections) {
    row.name = string(namesBytes, row.nameIndex);
    assert.equal(byName.has(row.name), false);
    byName.set(row.name, row);
  }
  const symtab = byName.get(".symtab");
  assert(symtab && symtab.type === 2 && symtab.entrySize === 24);
  assert.equal(symtab.size % 24, 0);
  assert(symtab.link < sectionCount);
  assert.equal(sections[symtab.link].type, 3);
  const symbolBytes = data(symtab), stringBytes = data(sections[symtab.link]);
  const symbols = [];
  for (let at = 0; at < symbolBytes.length; at += 24) {
    const value = symbolBytes.readBigUInt64LE(at + 8);
    const size = symbolBytes.readBigUInt64LE(at + 16);
    assert(value <= BigInt(Number.MAX_SAFE_INTEGER));
    assert(size <= BigInt(Number.MAX_SAFE_INTEGER));
    symbols.push({
      name: string(stringBytes, symbolBytes.readUInt32LE(at)),
      info: symbolBytes[at+4], other: symbolBytes[at+5],
      section: symbolBytes.readUInt16LE(at+6),
      value: Number(value), size: Number(size)
    });
  }
  const phOffset = u64(32), phSize = u16(54), phCount = u16(56);
  const programs = [];
  if (phCount > 0) {
    assert.equal(phSize, 56);
    assert(phCount <= 64 && phOffset + phSize * phCount <= raw.length);
    for (let i = 0; i < phCount; ++i) {
      const at = phOffset + i * phSize;
      const row = {
        type: u32(at), flags: u32(at+4), offset: u64(at+8),
        address: u64(at+16), fileBytes: u64(at+32),
        memoryBytes: u64(at+40), alignment: u64(at+48)
      };
      assert(row.offset + row.fileBytes <= raw.length);
      if (row.type === 1) assert(row.fileBytes <= row.memoryBytes);
      programs.push(row);
    }
  } else {
    assert.equal(phOffset, 0);
  }
  return {sections, byName, data, symbols, programs};
}

const object = parseElf(bytes("candidate.o"), 1);
const image = parseElf(bytes("ns-time-unit"), 2);
const objectTextRow = object.byName.get(".text");
const objectMetaRow = object.byName.get(".hia.abi");
const imageTextRow = image.byName.get(".text");
const imageMetaRow = image.byName.get(".hia.abi");
for (const row of [objectTextRow, objectMetaRow, imageTextRow, imageMetaRow])
  assert(row && row.type === 1);
assert.equal(objectTextRow.flags & 7, 6);
assert.equal(imageTextRow.flags & 7, 6);
const objectText = object.data(objectTextRow);
const objectMeta = object.data(objectMetaRow);
const imageText = image.data(imageTextRow);
const imageMeta = image.data(imageMetaRow);
const expectedText = {
  bytes: 2476,
  sha256: "49ffb7525f1b868cfa55a814bc6882aad95e69f07a6c1f356609cdffed545179",
  git_blob: "2646b2b85334c05bc1540c38b26e1ac86781d3ee"
};
const expectedMeta = {
  bytes: 672,
  sha256: "579bef0c7ba4cb7b20b2b9fc07ec8d7e24ab7597e41cfa2c304de95464f90d22",
  git_blob: "a66b14c3c955e3ccc75d9468ba04e13068a8fb63"
};
sameIdentity(objectText, expectedText);
sameIdentity(objectMeta, expectedMeta);
assert(imageMeta.equals(objectMeta));
const occurrence = imageText.indexOf(objectText);
assert(occurrence >= 0);
assert.equal(imageText.indexOf(objectText, occurrence + 1), -1);
assert(imageText.subarray(occurrence, occurrence+objectText.length).equals(objectText));
const baseAddress = imageTextRow.address + occurrence;
const imageFileOffset = imageTextRow.offset + occurrence;
const anchors = [];
for (const [name, offset] of [
  ["native_linux_ns_to_timespec64", 2334],
  ["native_linux_ns_to_kernel_old_timeval64", 2405]
]) {
  const originalSymbols = object.symbols.filter(x => x.name === name);
  const linkedSymbols = image.symbols.filter(x => x.name === name);
  assert.equal(originalSymbols.length, 1);
  assert.equal(linkedSymbols.length, 1);
  const originalSymbol = originalSymbols[0], linkedSymbol = linkedSymbols[0];
  assert.deepEqual(originalSymbol, {
    name, info: 18, other: 0, section: objectTextRow.index, value: offset, size: 71
  });
  assert.deepEqual(linkedSymbol, {
    name, info: 18, other: 0, section: imageTextRow.index,
    value: baseAddress + offset, size: 71
  });
  assert(imageText.subarray(occurrence+offset, occurrence+offset+71)
    .equals(objectText.subarray(offset, offset+71)));
  anchors.push(linkedSymbol);
}
const objectRelocations = object.sections
  .filter(row => row.type === 4 || row.type === 9)
  .reduce((sum, row) => {
    if (row.size === 0) return sum;
    assert(row.entrySize > 0 && row.size % row.entrySize === 0);
    return sum + row.size / row.entrySize;
  }, 0);
assert.equal(objectRelocations, 0);
const matchingTextLoads = image.programs.filter(row =>
  row.type === 1 && (row.flags & 7) === 5 &&
  imageFileOffset >= row.offset &&
  imageFileOffset + objectText.length <= row.offset + row.fileBytes &&
  row.address + imageFileOffset - row.offset === baseAddress);
assert.equal(matchingTextLoads.length, 1);
const stackPrograms = image.programs.filter(row => row.type === 0x6474e551);
assert.equal(stackPrograms.length, 1);
assert.equal(stackPrograms[0].flags & 1, 0);
sameIdentity(bytes("candidate.o"), linked.object);
sameIdentity(bytes("ns-time-unit"), linked.executable);
assert.deepEqual(linked.complete_HIA_text, expectedText);
assert.deepEqual(linked.complete_HIA_metadata, expectedMeta);
assert.equal(linked.whole_text_occurrences_in_executable_text, 1);
assert.equal(linked.HIA_text_executable_section_offset, occurrence);
assert.equal(linked.HIA_text_virtual_address, baseAddress);
assert.deepEqual(linked.exports, anchors);
assert.equal(linked.all_four_staged_inputs_unchanged, true);
assert.equal(linked.gcc_driver_unchanged, true);
assert.equal(linked.compiler_stdout_bytes, 0);
assert.equal(linked.compiler_stderr_bytes, 0);
assert.equal(linked.object_external_relocations, 0);
assert.equal(linked.native_unit_runs_at_this_review, 0);
assert.equal(linked.runtime_memory_inspection, false);
assert.equal(linked.old_native_path_resumed, false);
assert.deepEqual(actual.whole_HIA_text_checked_in_linked_image, expectedText);
assert.deepEqual(actual.whole_HIA_metadata_checked_in_linked_image, expectedMeta);

assert.deepEqual(fs.readdirSync(original).sort(), names);
for (const name of names) {
  const now = readStable(path.join(original, name), 262144);
  assert.deepEqual(now.stat, inputs.get(name).stat);
  assert(now.raw.equals(bytes(name)));
}
const manifest = {
  schema: "heptakernel.ns-time-unit-original-files-manifest.v1",
  status: "ALL_17_ORIGINAL_FILES_READ_AS_DATA",
  file_count: names.length,
  total_file_bytes: totalBytes,
  binary_file_count: binaries.size,
  standalone_utf8_text_file_count: names.length - binaries.size,
  files: manifestRows,
  filesystem_stat_integers_preserved_as_decimal_strings: true,
  original_files_unchanged_across_review: true
};
function writeNew(name, raw) {
  const filename = path.join(publication, name);
  fs.writeFileSync(filename, raw, {flag: "wx", mode: 0o600});
  assert(fs.readFileSync(filename).equals(raw));
  return identity(raw);
}
for (const name of names) {
  if (!binaries.has(name)) {
    const raw = bytes(name);
    assert(Buffer.from(raw.toString("utf8"), "utf8").equals(raw));
    writeNew(name, raw);
  }
}
const manifestRaw = Buffer.from(JSON.stringify(manifest, null, 2) + "\n");
const manifestId = writeNew("original-files-manifest.json", manifestRaw);
const review = {
  schema: "heptakernel.ns-time-unit-independent-readonly-review.v1",
  status: "PASS_SAVED_ORIGINAL_RESULT_AND_COMPLETE_LINKED_BYTES",
  original_actual_result: identity(bytes("actual-result.json")),
  original_files_manifest: manifestId,
  original_file_count: names.length,
  original_total_file_bytes: totalBytes,
  original_terminal_chunks: {
    compile: terminals.compile.terminal.chunk_id,
    unit: terminals.unit.terminal.chunk_id,
    postcheck: postcheckTerminal.chunk_id
  },
  original_terminal_exit_codes: {compile: 0, unit: 0, postcheck: 0},
  terminal_argv_and_redirects_exactly_match_preparation: true,
  source_fixture_recipe_and_object_match_reviewed_pins: true,
  stdout_exactly_equals_frozen_future_expectation: true,
  compiler_stdout_and_stderr_and_unit_stderr_empty: true,
  saved_summary: expectedSummary,
  arithmetic_whole_allocation_bytes_compared: 42233400,
  complete_linked_byte_recalculation: {
    object: identity(bytes("candidate.o")),
    executable: identity(bytes("ns-time-unit")),
    whole_text: identity(objectText), whole_metadata: identity(objectMeta),
    text_occurrences: 1, text_executable_section_offset: occurrence,
    text_executable_file_offset: imageFileOffset,
    text_virtual_address: baseAddress,
    metadata_section_flags: imageMetaRow.flags,
    original_object_relocations: objectRelocations,
    target_text_in_one_read_execute_file_mapping: true,
    nonexecutable_stack_program_header: true,
    exports: anchors
  },
  current_compiler_data_identity_matches_saved_identity: true,
  original_files_unchanged_across_review: true,
  fifteen_standalone_text_copies_complete_readback_equal: true,
  second_agent_metadata_review: {
    agent: "/root/ordinary32_prepare",
    observed_message: "Independent full read and identity joins of actual-result, preparation, terminal-records, postcheck-terminal and stdout found no inconsistency.",
    independently_reran_original_methods: false
  },
  qualification_limits: {
    reviewed_persisted_original_terminal_evidence: true,
    independently_reexecuted_compile_or_unit: false,
    runtime_memory_snapshot: false,
    full_signed64_exhaustive: false,
    actual_kernel_caller_adoption: false,
    whole_time_subsystem: false,
    whole_system_gate_closed: false,
    full_linux: false
  },
  reviewer_execution: {
    data_only_node_method: true,
    original_python_methods_executed: 0,
    compiler_invocations: 0,
    fixture_invocations: 0,
    target_calls: 0,
    old_loader_or_owner_invocations: 0,
    guest_boots: 0
  }
};
const reviewRaw = Buffer.from(JSON.stringify(review, null, 2) + "\n");
const reviewId = writeNew("independent-review.json", reviewRaw);
console.log(JSON.stringify({
  status: review.status, original_files: names.length, original_bytes: totalBytes,
  manifest: manifestId, review: reviewId,
  whole_text: identity(objectText), whole_metadata: identity(objectMeta),
  original_stdout_bytes: bytes("unit.stdout").length,
  compiler_or_unit_reexecuted: false
}));
