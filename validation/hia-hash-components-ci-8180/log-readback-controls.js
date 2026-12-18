function exerciseHashCIReadbackParser(parse, util) {
  const component = "integer";
  const original = {
    "report.json": util.utf8Data('{"status":"SYNTHETIC_DATA_ONLY"}\n'),
    "subject.o": Uint8Array.from({length: 12289}, (_, i) => (i * 17 + 3) & 255),
    "native": Uint8Array.from({length: 31}, (_, i) => i)
  };
  const rows = [];
  function add(kind, value) { rows.push("2026-01-01T00:00:00.0000000Z HEPTAKERNEL_READBACK_" + kind + " " + JSON.stringify(value)); }
  for (const [name, bytes] of Object.entries(original)) {
    const identity = util.identityData(bytes), chunks = Math.ceil(bytes.length / 12288);
    add("BEGIN", {component, name, identity, chunks});
    for (let index = 0; index < chunks; index++) {
      const offset = index * 12288, part = bytes.slice(offset, offset + 12288);
      add("PART", {component, name, index, offset, sha256: util.identityData(part).sha256, base64: util.encode64Data(part)});
    }
    add("END", {component, name, identity, chunks});
  }
  const input = rows.join("\n") + "\n", accepted = [], rejected = [];
  for (const [name, log] of [["timestamped", input], ["untimestamped", input.replace(/2026-01-01T00:00:00.0000000Z /g, "")], ["CRLF", input.replace(/\n/g, "\r\n")], ["unrelated-log-lines", "normal runner log\n" + input + "post run cleanup\n"]]) {
    const out = parse(log, component, util);
    for (const [path, bytes] of Object.entries(original)) if (out.outputs[path].bytes.length !== bytes.length || out.outputs[path].bytes.some((v, i) => v !== bytes[i])) throw Error("synthetic roundtrip " + name);
    accepted.push(name);
  }
  const partIndex = rows.findIndex(line => line.includes('"name":"subject.o"') && line.includes("READBACK_PART"));
  const endIndex = rows.findIndex(line => line.includes('"name":"subject.o"') && line.includes("READBACK_END"));
  const alter = (index, fn) => rows.map((line, i) => i === index ? fn(line) : line).join("\n") + "\n";
  const cases = [
    ["missing-end", rows.filter((_, i) => i !== endIndex).join("\n")],
    ["missing-part", rows.filter((_, i) => i !== partIndex).join("\n")],
    ["duplicate-part", [...rows.slice(0, partIndex), rows[partIndex], ...rows.slice(partIndex)].join("\n")],
    ["wrong-index", alter(partIndex, line => line.replace('"index":0', '"index":1'))],
    ["wrong-offset", alter(partIndex, line => line.replace('"offset":0', '"offset":1'))],
    ["wrong-part-digest", alter(partIndex, line => line.replace(/"sha256":"[a-f0-9]{64}"/, '"sha256":"' + "0".repeat(64) + '"'))],
    ["wrong-component", alter(partIndex, line => line.replace('"component":"integer"', '"component":"byte"'))],
    ["wrong-name", alter(partIndex, line => line.replace('"name":"subject.o"', '"name":"unexpected.o"'))],
    ["duplicate-begin", rows.concat(rows[0]).join("\n")],
    ["truncated-last-line", input.slice(0, input.lastIndexOf("HEPTAKERNEL_READBACK_END"))],
    ["declared-missing-required", rows.filter(line => !line.includes('"name":"native"')).concat('HEPTAKERNEL_READBACK_MISSING {"component":"integer","name":"native"}').join("\n")],
    ["missing-parts-with-valid-end", rows.filter(line => !line.includes("READBACK_PART")).join("\n")]
  ];
  for (const [name, log] of cases) {
    let failed = false; try { parse(log, component, util); } catch (_) { failed = true; }
    if (!failed) throw Error("synthetic mutation accepted: " + name);
    rejected.push(name);
  }
  return {schema:"heptakernel.hash-ci-log-readback-controls.v1", status:"SYNTHETIC_TRANSPORT_CONTROLS_PASS", accepted, rejected, input_bytes: util.identityData(util.utf8Data(input)), actual_CI_logs_used:0, compiler_calls:0, GCC_calls:0, native_calls:0, guest_calls:0};
}
