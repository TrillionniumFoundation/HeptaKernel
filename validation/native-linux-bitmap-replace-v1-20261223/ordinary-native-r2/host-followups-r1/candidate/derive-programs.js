function deriveReplaceHostFollowups(parentMath, parentGzip, frozen, I) {
  const need = (ok, message) => { if (!ok) throw new Error(message); };
  need(I.gitBlob(I.utf8(parentMath)) === "a9f0d3f39bce6f6c881d60791e18bdaf570d54ab", "actual qualified Binary math parent");
  need(I.gitBlob(I.utf8(parentGzip)) === "99c168c2e48956ff127d4c42d68da2a5bca258dd", "actual qualified Binary archive parent");
  const exact = (source, oldText, newText, label, edits) => {
    const offset = source.indexOf(oldText);
    need(oldText.length > 0 && offset >= 0 && source.indexOf(oldText, offset + 1) === -1, label + " unique whole span");
    const next = source.slice(0, offset) + newText + source.slice(offset + oldText.length);
    edits.push({label, offset, old: oldText, new: newText, state_before: I.identity(source), state_after: I.identity(next)});
    return next;
  };
  const functionText = (source, name) => {
    const start = source.indexOf("def " + name + "(");
    need(start >= 0 && (start === 0 || source[start - 1] === "\n"), "whole function " + name);
    const boundary = /\n(?:def |if __name__ ==)/g;
    boundary.lastIndex = start + 1;
    const next = boundary.exec(source);
    return source.slice(start, next ? next.index + 1 : source.length);
  };
  const applyReverse = (candidate, edits) => {
    let text = candidate;
    for (const e of [...edits].reverse()) {
      need(I.gitBlob(I.utf8(text)) === e.state_after.git_blob, "reverse full intermediate " + e.label);
      need(text.slice(e.offset, e.offset + e.new.length) === e.new, "reverse exact span " + e.label);
      text = text.slice(0, e.offset) + e.old + text.slice(e.offset + e.new.length);
      need(I.gitBlob(I.utf8(text)) === e.state_before.git_blob, "reverse full prior " + e.label);
    }
    return text;
  };
  const updateFunction = (source, name, body, label, edits) =>
    exact(source, functionText(source, name), body, label, edits);
  const mathEdits = [], gzipEdits = [];
  let math = parentMath;
  math = exact(math, "4a15b24c03e328d6fadbcf5f480f91a8b1591c3edd8196a7e81e1e5b0aae90a4", frozen.math_pin_sha256, "actual Replace metadata stdin SHA256", mathEdits);
  const constantsStart = math.indexOf("CASES = ");
  const constantsEnd = math.indexOf("READ_FDS = ", constantsStart);
  need(constantsStart > 0 && constantsEnd > constantsStart, "exact top-level census span");
  const constants = [
    "CASES = 3328",
    "CALLS = 26624",
    "EXPECTED_SPAN_BYTES = 4582880",
    "PROFILES = {",
    '    "native_linux_bitmap_replace32_v1": 32,',
    '    "native_linux_bitmap_replace64_v1": 64,',
    "}",
    "EXPECTED_COUNTS = dict(zip(PROFILES, (13312, 13312)))",
    "EXPECTED_SYMBOL_OFFSETS = dict(zip(PROFILES, (22271, 22360)))",
    'EXPECTED_TEXT_SHA256 = "bda9fe2c62e0732fa8f4f5c26f9c1e84a23eeecef97bf38d522dc173c5208ca6"',
    ""
  ].join("\n");
  math = exact(math, math.slice(constantsStart, constantsEnd), constants, "actual two-export census and previously verified ELF identities", mathEdits);
  const resultFunction = [
    "def mathematical_result(entry, arena, packed_dst_old, packed_new_mask, raw_nbits):",
    "    width = PROFILES[entry]",
    "    if len(arena) > 16384:",
    '        return EINVAL, arena, None, "captured-cap"',
    "    count = raw_nbits & ((1 << 32) - 1)",
    "    if count == 0:",
    '        return 0, arena, 0, "zero-count"',
    "    if count > 32768:",
    '        return EINVAL, arena, None, "bounded-count"',
    "    required = ((count + width - 1) // width) * (width // 8)",
    "    offsets = (packed_dst_old & ((1 << 32) - 1), packed_dst_old >> 32,",
    "               packed_new_mask & ((1 << 32) - 1), packed_new_mask >> 32)",
    '    for label, offset in zip(("destination", "old", "new", "mask"), offsets):',
    "        if offset > len(arena):",
    '            return EINVAL, arena, None, label + "-offset"',
    "        if required > len(arena) - offset:",
    '            return EINVAL, arena, None, label + "-whole-word"',
    "    destination, old, new, mask = offsets",
    '    state = int.from_bytes(arena, "little")',
    "    word_mask = (1 << width) - 1",
    "    for relative in range(0, required, width // 8):",
    "        old_word = (state >> (8 * (old + relative))) & word_mask",
    "        new_word = (state >> (8 * (new + relative))) & word_mask",
    "        mask_word = (state >> (8 * (mask + relative))) & word_mask",
    "        result_word = (old_word & (word_mask ^ mask_word)) | (new_word & mask_word)",
    "        destination_shift = 8 * (destination + relative)",
    "        state = ((state & ~(word_mask << destination_shift))",
    "                 | (result_word << destination_shift))",
    '    expected = state.to_bytes(len(arena), "little")',
    "    require(len(expected) == len(arena)",
    "            and expected[:destination] == arena[:destination]",
    "            and expected[destination + required:] == arena[destination + required:],",
    '            "complete arena and all bytes outside destination prefix")',
    '    return 0, expected, required, "replace-sequential-whole-word"',
    "",
    ""
  ].join("\n");
  math = updateFunction(math, "mathematical_result", resultFunction, "independent whole-arena integer sequential word semantics", mathEdits);
  const recordFunction = [
    "def validate_record(row, expected_alignment):",
    '    require(set(row) == {"id", "entry", "alignment", "result", "arguments", "roots"},',
    '            "exact observation keys")',
    '    require(type(row["id"]) is str and type(row["entry"]) is str',
    '            and row["entry"] in PROFILES, "record label and known export")',
    '    require(type(row["alignment"]) is int and row["alignment"] == expected_alignment,',
    '            "record alignment and original outer-loop order")',
    '    arguments = row["arguments"]',
    '    require(type(arguments) is list and len(arguments) == 4, "four exact argument containers")',
    '    for index, key in ((0, "hex"), (1, "word"), (2, "word"), (3, "word")):',
    "        require(type(arguments[index]) is dict and set(arguments[index]) == {key},",
    '                "exact encoded argument kind")',
    '    arena = canonical_hex(arguments[0]["hex"], "complete single mutable arena argument")',
    '    packed_dst_old = exact_u64(arguments[1]["word"], "complete packed destination and old offsets")',
    '    packed_new_mask = exact_u64(arguments[2]["word"], "complete packed new and mask offsets")',
    '    raw_count = exact_u64(arguments[3]["word"], "raw count")',
    "    result, expected, required, category = mathematical_result(",
    '        row["entry"], arena, packed_dst_old, packed_new_mask, raw_count)',
    '    require(exact_u64(row["result"], "native result") == result,',
    '            "native return equals independent mathematical return")',
    '    roots = row["roots"]',
    '    require(type(roots) is list and len(roots) == 1, "one complete exact arena root")',
    "    root = roots[0]",
    "    require(type(root) is dict and set(root) ==",
    '            {"index", "allocation_address", "address", "before_hex", "after_hex"},',
    '            "exact complete root keys")',
    '    require(type(root["index"]) is int and root["index"] == 0,',
    '            "exact integer mutable arena root index")',
    "    prefix = guard_bytes(0, 0, GUARD + expected_alignment)",
    "    suffix = guard_bytes(0, 1, GUARD)",
    '    before = canonical_hex(root["before_hex"], "whole root before")',
    '    after = canonical_hex(root["after_hex"], "whole root after")',
    '    require(before == prefix + arena + suffix, "complete original arena and both guards")',
    "    require(after == prefix + expected + suffix,",
    '            "complete mathematical final arena and both guards")',
    '    allocation = exact_u64(root["allocation_address"], "allocation address")',
    '    address = exact_u64(root["address"], "view address")',
    "    require(allocation > 0 and address == allocation + len(prefix),",
    '            "view address is inside the exact allocation")',
    '    require(address % 8 == expected_alignment, "real view address alignment")',
    '    require(allocation + len(before) < (1 << 64), "complete allocation end in u64 range")',
    '    signature = json.dumps({"id": row["id"], "entry": row["entry"], "arguments": arguments},',
    '                           sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")',
    "    return len(after), category, required, signature",
    "",
    ""
  ].join("\n");
  math = updateFunction(math, "validate_record", recordFunction, "full original four carriers and one exact arena plus guards", mathEdits);
  let host = functionText(math, "validate_host_report");
  const hostPairs = [
    ['report["component"] == "bitmap_binary"', 'report["component"] == "bitmap_replace"'],
    ['build["bytes"] == 64364', 'build["bytes"] == 62864'],
    ["bda82cb03703a4229e9452903d42650d2d84fcec36cc2d384de5a81e44e2e23a", "3741219aebe706d7bfe4a652441e027f047534aa49879f1eb198f3af9ef8b1e4"],
    ['loaded["text_bytes"] == 39040', 'loaded["text_bytes"] == 18353'],
    ['"eight original function addresses"', '"two original function addresses"']
  ];
  for (const [oldText, newText] of hostPairs) {
    need(host.split(oldText).length === 2, "actual HOST exact field " + oldText);
    host = host.replace(oldText, newText);
  }
  math = updateFunction(math, "validate_host_report", host, "actual Replace HOST and BUILD identity pins", mathEdits);
  const configuration = functionText(math, "validate_configuration");
  need(configuration.split("874e752560b25272d77d996661a019e0dde567fd7a087db7d507627994a8eb97").length === 2, "parent private base hash");
  math = updateFunction(math, "validate_configuration", configuration.replace("874e752560b25272d77d996661a019e0dde567fd7a087db7d507627994a8eb97", frozen.base_sha256), "exact existing Replace R2 base", mathEdits);
  let main = functionText(math, "main");
  const mainPairs = [
    ["heptakernel.bitmap-binary-host-independent-math.v1", "heptakernel.bitmap-replace-host-independent-math.v1"],
    ["whole-word binary integers; logical AND/ANDNOT tail mask, unmasked OR/XOR tail; low32 count and full-u64 right offset", "whole-arena integer state; ascending full-word RHS snapshot then store, later-word overlap feedback; both packed-u64 offsets and low32 count; unmasked tail"],
    ["Separate binary HOST/SAVED process evidence; this data-only verifier does not reconstruct or assert completeness of any original start response.", "Separate actual Replace HOST/SAVED process evidence remains authoritative; this data-only verifier does not replace original process records or repair historical collector-response gaps."],
    ["One observation and its two journal events; one pass digest; bounded line and input buffers.", "One complete arena observation and its two journal events, bounded big integers, one pass digest, bounded line and input buffers."]
  ];
  for (const [oldText, newText] of mainPairs) {
    need(main.split(oldText).length === 2, "main exact metadata span");
    main = main.replace(oldText, newText);
  }
  math = updateFunction(math, "main", main, "precise new data-only report scope; original full stream loop preserved", mathEdits);

  let gzip = parentGzip;
  gzip = exact(gzip, "4a817a812590c466fe18bb7468c9c4a7017b17854d3669d77fed99112fb8478e", frozen.gzip_pin_sha256, "actual two raw metadata stdin SHA256", gzipEdits);
  gzip = exact(gzip, "874e752560b25272d77d996661a019e0dde567fd7a087db7d507627994a8eb97", frozen.base_sha256, "exact existing Replace R2 archive base", gzipEdits);
  const oldReadback = [
    '    require(info(source) == before, "original changed while archiving")',
    '    with gzip.open(target, "rb") as replay:',
    "        recovered = digest_stream(replay)",
    '    require(recovered == observed, "complete lossless decompression mismatch")',
    "    archive_before = info(target)",
    '    with target.open("rb") as inp:',
    "        archived = digest_stream(inp)",
    '    require(info(target) == archive_before, "archive changed during complete readback")',
    ""
  ].join("\n");
  const newReadback = [
    '    require(info(source) == before, "original changed while archiving")',
    "    archive_before = info(target)",
    '    with target.open("rb") as inp:',
    "        compressed_before = digest_stream(inp)",
    "    require(info(target) == archive_before",
    '            and compressed_before["bytes"] == archive_before["bytes"],',
    '            "complete stable compressed identity before decompression")',
    '    with gzip.open(target, "rb") as replay:',
    "        recovered = digest_stream(replay)",
    '    require(recovered == observed, "complete lossless decompression mismatch")',
    '    require(info(target) == archive_before, "archive metadata unchanged after decompression")',
    '    with target.open("rb") as inp:',
    "        archived = digest_stream(inp)",
    "    require(info(target) == archive_before and archived == compressed_before,",
    '            "same complete compressed bytes before and after decompression")',
    ""
  ].join("\n");
  gzip = exact(gzip, oldReadback, newReadback, "bind full compressed identity on both sides of lossless decompression", gzipEdits);
  gzip = exact(gzip, "heptakernel.bitmap-binary-HOST-original-jsonl-lossless-gzip-archive.v1", "heptakernel.bitmap-replace-HOST-original-jsonl-lossless-gzip-archive.v1", "distinct archive report schema", gzipEdits);
  gzip = exact(gzip, "c192c704f28a592081980110d336fc77740d76ec64b506f8916cb7b10e91d1dd", "200a31cfee92e2f2e55033858c0bccf4c39dfa3f5f6b3bdd158744ffa8c0ad09", "actual original Replace HOST report SHA256 annotation", gzipEdits);
  need(applyReverse(math, mathEdits) === parentMath, "full math inverse equals actual Binary parent");
  need(applyReverse(gzip, gzipEdits) === parentGzip, "full archive inverse equals actual Binary parent");
  const names = [...parentMath.matchAll(/^def (\w+)\(/gm)].map(x => x[1]);
  const unchanged = names.filter(n => functionText(parentMath, n) === functionText(math, n));
  need(names.length === 23 && unchanged.length === 18, "exact 18 preserved math helpers");
  const archiveHelpers = ["require", "no_execution", "info", "digest_stream"];
  const gzipFunctionText = (source, name) => {
    const start = source.indexOf("def " + name + "(");
    const tail = source.slice(start);
    const found = /\n(?=def |require\(sys\.flags)/.exec(tail);
    need(start >= 0 && found, "complete archive function");
    return tail.slice(0, found.index + 1);
  };
  need(archiveHelpers.every(n => gzipFunctionText(parentGzip, n) === gzipFunctionText(gzip, n)), "all four archive helpers unchanged");
  return {
    math: {text: math, identity: I.identity(math), parent_identity: I.identity(parentMath), edits: mathEdits,
      preserved_functions: unchanged.map(name => ({name, identity: I.identity(functionText(math, name))}))},
    gzip: {text: gzip, identity: I.identity(gzip), parent_identity: I.identity(parentGzip), edits: gzipEdits,
      preserved_functions: archiveHelpers.map(name => ({name, identity: I.identity(gzipFunctionText(gzip, name))}))},
    project_imports: 0, H_calls: 0, process_starts: 0, main_writes: 0,
    qualification: "UNEXECUTED_NEW_DATA_ONLY_CANDIDATES"
  };
}
