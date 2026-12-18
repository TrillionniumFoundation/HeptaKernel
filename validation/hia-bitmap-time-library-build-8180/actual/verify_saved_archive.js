function parseExactObservation(text) {
  return JSON.parse(text.replace(/("(?:mtime_ns|ctime_ns|inode|device)"\s*:\s*)([0-9]+)/g, '$1"$2"'));
}
function verifyBitmapTimeEightActualArchive(base64Text, custody, preflight, oldInventory, lightInventory, fixturePlan, H) {
  const need = (ok, message) => { if (!ok) throw Error(message); };
  const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const fullIdentity = (bytes, wanted, label) => {
    const got = H.identityData(bytes);
    for (const key of ["bytes", "sha256", "git_blob"]) need(got[key] === wanted[key], label + ":" + key);
    return got;
  };
  const ascii = bytes => {
    need(bytes.every(v => v < 128), "non-ASCII field");
    let s = "";
    for (let i = 0; i < bytes.length; i += 4096) s += String.fromCharCode(...bytes.slice(i, i + 4096));
    return s;
  };
  need(base64Text.endsWith("\n") && !base64Text.slice(0, -1).includes("\n"), "canonical Base64 framing");
  fullIdentity(H.utf8Data(base64Text), custody.archive.base64, "Base64");
  const gz = H.decode64Data(base64Text.slice(0, -1));
  need(H.encode64Data(gz) + "\n" === base64Text, "complete Base64 canonical round trip");
  fullIdentity(gz, custody.archive.gzip, "gzip");
  const decoded = H.gunzipData(gz);
  const tar = decoded.data;
  fullIdentity(tar, custody.archive.tar, "tar");
  need(tar.length % 10240 === 0, "tar record alignment");

  const expectedFiles = new Map(custody.before.files.map(r => [r.relative_path, r]));
  const expectedDirs = new Map(custody.before.directories.filter(r => r.relative_path !== ".").map(r => [r.relative_path, r]));
  need(expectedFiles.size === 88 && expectedDirs.size === 18, "frozen archive cardinality");
  need(JSON.stringify(custody.before) === JSON.stringify(custody.after), "physical before/after inventory changed");
  const old = new Map(oldInventory.files.map(r => [r.relative_path, r]));
  const light = new Map(lightInventory.map(r => [r.relative_path, r]));
  need(old.size === 36 && light.size === 88, "original/light inventory cardinality");
  for (const [name, row] of expectedFiles) {
    const comparison = light.get(name);
    need(comparison, "light file missing");
    for (const key of ["bytes", "sha256", "git_blob", "mode", "allocated_bytes"])
      need(row[key] === comparison[key], "light identity mismatch:" + name + ":" + key);
    if (old.has(name)) for (const key of ["bytes", "sha256", "git_blob", "mode", "allocated_bytes"])
      need(row[key] === old.get(name)[key], "original input changed:" + name + ":" + key);
  }
  for (const name of old.keys()) need(expectedFiles.has(name), "missing old input");

  const saved = new Map(), seenDirs = new Set();
  const zero = b => b.every(v => v === 0);
  const field = (header, a, b) => {
    const raw = header.slice(a, b), z = raw.indexOf(0);
    if (z < 0) return ascii(raw);
    need(zero(raw.slice(z)), "nonzero string field padding");
    return ascii(raw.slice(0, z));
  };
  const octal = (header, a, b) => {
    const raw = ascii(header.slice(a, b));
    need(/^[0-7]+[\0 ]*$/.test(raw), "invalid octal field");
    const value = parseInt(raw.replace(/[\0 ]+$/, ""), 8);
    need(Number.isSafeInteger(value) && value >= 0, "unsafe octal field");
    return value;
  };
  let offset = 0, archiveMembers = 0, ended = false;
  while (offset + 512 <= tar.length) {
    const header = tar.slice(offset, offset + 512);
    if (zero(header)) {
      need(offset + 1024 <= tar.length && zero(tar.slice(offset)), "complete tar zero trailer");
      ended = true;
      break;
    }
    let checksum = 0;
    for (let i = 0; i < 512; i++) checksum += i >= 148 && i < 156 ? 32 : header[i];
    need(checksum === octal(header, 148, 156), "tar checksum");
    need(ascii(header.slice(257, 263)) === "ustar\0" && ascii(header.slice(263, 265)) === "00", "USTAR format");
    need(field(header, 345, 500) === "" && field(header, 157, 257) === "", "unexpected prefix/link");
    need(field(header, 265, 297) === "" && field(header, 297, 329) === "", "unexpected owner names");
    need(octal(header, 108, 116) === 0 && octal(header, 116, 124) === 0, "transport uid/gid");
    need(zero(header.slice(500)), "USTAR reserved padding");
    const rawName = field(header, 0, 100), type = header[156], directory = type === 53;
    need(directory || type === 48, "only regular files/directories");
    const name = directory && rawName.endsWith("/") ? rawName.slice(0, -1) : rawName;
    need(name.length > 0 && !name.startsWith("/") && !name.split("/").some(x => x === "." || x === ".." || x === ""), "safe archive name");
    const size = octal(header, 124, 136), mode = octal(header, 100, 108), mtime = octal(header, 136, 148);
    const row = directory ? expectedDirs.get(name) : expectedFiles.get(name);
    need(row && mode === row.mode && typeof row.mtime_ns === "string" && /^[0-9]+$/.test(row.mtime_ns) &&
         BigInt(mtime) === BigInt(row.mtime_ns) / 1000000000n, "archive metadata mismatch:" + name);
    const end = offset + 512 + size, padded = offset + 512 + Math.ceil(size / 512) * 512;
    need(end <= tar.length && padded <= tar.length && zero(tar.slice(end, padded)), "archive data padding/bounds");
    if (directory) {
      need(size === 0 && !seenDirs.has(name), "directory size/duplicate");
      seenDirs.add(name);
    } else {
      need(size === row.bytes && !saved.has(name), "regular size/duplicate");
      const bytes = tar.slice(offset + 512, end);
      fullIdentity(bytes, row, "archive file:" + name);
      saved.set(name, bytes);
    }
    archiveMembers++;
    offset = padded;
  }
  need(ended && saved.size === 88 && seenDirs.size === 18 && archiveMembers === 106, "complete archive membership");
  const fixture = JSON.parse(ascii(saved.get("fixture-output-01/report.json")));
  const build = JSON.parse(ascii(saved.get("ordinary-output-01/report.json")));
  need(H.identityData(saved.get("fixture-output-01/report.json")).git_blob === "6d220af47222a689c0c68018f71c64fd2cec268a", "original fixture report");
  need(H.identityData(saved.get("ordinary-output-01/report.json")).git_blob === "517e8f597e9911f858b061ca0101f12bfc68867a", "original build report");
  need(fixture.status === "PASS" && fixture.actual_cases === 51 && fixture.accepted === 17 &&
       fixture.rejected === 34 && fixture.Popen_attempts === 0 && fixture.actual_subprocess_calls === 0 &&
       fixture.all_inputs_unchanged === true, "actual fixture result");
  need(fixturePlan.length === 51 && fixture.cases.length === 51, "frozen fixture case count");
  need(fixture.entry_counters.intercepted_or_listing_CLI_entries === 2 &&
       fixture.entry_counters.intercepted_build_calls === 1, "fixture listing/interception counters");
  fixture.cases.forEach((r, i) => need(r.name === fixturePlan[i].name && r.result === fixturePlan[i].result, "frozen case mismatch"));
  need(build.status === "PASS" && build.compiler_calls === 16 && build.compiler_attempts === 16 &&
       build.compiler_processes_completed === 16 && build.commands.length === 16, "actual compiler counters");
  need(JSON.stringify(build.requested_components) === "[\"bitmap-initialize\",\"bitmap-empty-full\",\"bitmap-range-packed\",\"bitmap-copy-complement-packed\",\"bitmap-shift-inplace-packed\",\"bitmap-logic-inplace-words\",\"time-predicates\"]" &&
       JSON.stringify(build.resolved_components) === "[\"bitmap-initialize\",\"find-bit\",\"bitmap-empty-full\",\"bitmap-range-packed\",\"bitmap-copy-complement-packed\",\"bitmap-shift-inplace-packed\",\"bitmap-logic-inplace-words\",\"time-predicates\"]", "requested/resolved order");
  need(build.GCC_calls === 0 && build.native_entries === 0 && build.guest_entries === 0 &&
       build.all_original_inputs_unchanged && build.all_retained_outputs_unchanged, "scope/input retention");
  const originalObjects = ["bitmap-initialize","find-bit","bitmap-empty-full","bitmap-range-packed","bitmap-copy-complement-packed","bitmap-shift-inplace-packed","bitmap-logic-inplace-words","time-predicates"].map(id =>
    ({id, base64:ascii(saved.get("saved-objects/" + id + ".o.b64"))}));
  const objectRows = [], checkedCommands = new Set();
  let objectBytes = 0, textBytes = 0, metadataBytes = 0, exports = 0, imports = 0, relocations = 0;
  for (const component of build.components) {
    const actual = saved.get("ordinary-output-01/objects/" + component.id + ".o");
    fullIdentity(actual, component.object, "actual object:" + component.id);
    const original = originalObjects.find(x => x.id === component.id);
    need(original && same(actual, H.decode64Data(original.base64.trim())), "full original-object equality");
    const sourceRel = component.source.path.slice(custody.task_root.length + 1);
    const source = saved.get(sourceRel);
    const stdin = saved.get("ordinary-output-01/" + component.id + "/source.hepta.in");
    need(source && stdin && same(source, stdin), "retained exact stdin");
    fullIdentity(source, component.source, "source");
    for (const label of ["compile-1", "compile-2"]) {
      const key = component.id + "/" + label, stdout = saved.get("ordinary-output-01/" + key + ".stdout");
      const stderr = saved.get("ordinary-output-01/" + key + ".stderr");
      need(same(stdout, actual) && stderr.length === 0, "whole stdout/empty stderr");
      const matches = build.commands.filter(c => c.component === component.id && c.label === label);
      need(matches.length === 1 && !checkedCommands.has(key), "command cardinality");
      const command = matches[0];
      need(command.launched === true && Number.isInteger(command.pid) && command.pid > 0 && command.exit_code === 0, "genuine successful command");
      fullIdentity(stdout, command.stdout, "command stdout");
      fullIdentity(stderr, command.stderr, "command stderr");
      fullIdentity(stdin, command.stdin, "command stdin");
      checkedCommands.add(key);
    }
    objectBytes += actual.length;
    textBytes += component.canonical.text.bytes;
    metadataBytes += component.canonical.metadata.bytes;
    exports += Object.keys(component.metadata.exports).length;
    imports += Object.keys(component.metadata.imports).length;
    relocations += component.canonical.relocations.length;
    objectRows.push({id: component.id, object: H.identityData(actual), text: component.canonical.text,
      metadata: component.canonical.metadata, complete_original_bytes_equal: true});
  }
  need(checkedCommands.size === 16 && objectRows.length === 8 && objectBytes === 50016 &&
       textBytes === 32945 && metadataBytes === 9856 && exports === 28 && imports === 2 && relocations === 2, "actual totals");
  need(custody.tools_before.length === 5 && custody.tools_after.length === 5 &&
       JSON.stringify(custody.tools_before) === JSON.stringify(custody.tools_after), "tool custody equality");
  for (const wanted of preflight.tools_after) {
    const rows = custody.tools_after.filter(r => r.role === wanted.role);
    need(rows.length === 1, "tool role cardinality");
    for (const key of ["path", "requested_path", "bytes", "sha256", "git_blob", "mode", "allocated_bytes"])
      need(rows[0][key] === wanted[key], "original primary tool mismatch:" + wanted.role + ":" + key);
  }
  return {schema:"hia-bitmap-time-eight-actual-archive-data-review-v1",status:"PASS",
    gzip:H.identityData(gz),tar:H.identityData(tar),archive_members:106,regular_files:88,directories:18,
    old_inputs_unchanged:36,new_task_files:52,whole_archive_file_bytes_and_modes_verified:true,
    complete_tool_identities_match:5,fixture_cases:51,accepted:17,rejected:34,Popen_attempts:0,
    fixture_CLI_entries:2,fixture_intercepted_build_calls:1,
    HIA_compiler_calls_observed_in_original_report:16,complete_stdout_streams:16,empty_stderr_streams:16,
    requested:["bitmap-initialize","bitmap-empty-full","bitmap-range-packed","bitmap-copy-complement-packed","bitmap-shift-inplace-packed","bitmap-logic-inplace-words","time-predicates"],resolved:["bitmap-initialize","find-bit","bitmap-empty-full","bitmap-range-packed","bitmap-copy-complement-packed","bitmap-shift-inplace-packed","bitmap-logic-inplace-words","time-predicates"],objects:objectRows,
    total_object_bytes:objectBytes,total_text_bytes:textBytes,total_metadata_bytes:metadataBytes,
    exports,imports,relocations,verification_candidate_calls:0,subject_replays:0,
    scope:"Checks complete saved transport and source/report/stream/object identities. Canonical object semantics are bound to the existing independently reviewed original objects; no candidate, linker, native or guest is executed."};
}
