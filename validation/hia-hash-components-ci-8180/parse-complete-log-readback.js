function parseHashCIReadback(log, component, util) {
  if (typeof log !== "string" || !["integer", "byte"].includes(component)) throw Error("log/component");
  const allowed = new Set(["report.json", "subject.o", "native"]), states = new Map(), missing = new Set();
  const need = (value, message) => { if (!value) throw Error(message); };
  const same = (left, right) => ["bytes", "sha256", "git_blob"].every(key => left[key] === right[key]);
  const metadata = value => {
    need(value && Number.isSafeInteger(value.bytes) && value.bytes >= 0 && value.bytes <= 8 * 1024 * 1024, "whole size");
    need(/^[0-9a-f]{64}$/.test(value.sha256) && /^[0-9a-f]{40}$/.test(value.git_blob), "whole digest");
  };
  for (const originalLine of log.split("\n")) {
    const line = originalLine.endsWith("\r") ? originalLine.slice(0, -1) : originalLine;
    const match = line.match(/^(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z )?HEPTAKERNEL_READBACK_(BEGIN|PART|END|MISSING) (\{.*\})$/);
    if (!match) continue;
    const kind = match[1], row = JSON.parse(match[2]);
    need(row.component === component && allowed.has(row.name), "component or output mismatch");
    if (kind === "MISSING") { need(!states.has(row.name) && !missing.has(row.name), "duplicate missing"); missing.add(row.name); continue; }
    need(!missing.has(row.name), "present/missing contradiction");
    if (kind === "BEGIN") {
      need(!states.has(row.name), "duplicate begin"); metadata(row.identity);
      need(Number.isSafeInteger(row.chunks) && row.chunks === Math.ceil(row.identity.bytes / 12288), "chunk count");
      states.set(row.name, {identity: row.identity, chunks: row.chunks, parts: [], ended: false});
      continue;
    }
    const state = states.get(row.name); need(state && !state.ended, "unbegun or ended output");
    if (kind === "PART") {
      need(Number.isSafeInteger(row.index) && row.index === state.parts.length && row.index < state.chunks, "part order");
      need(row.offset === row.index * 12288, "part offset");
      const bytes = util.decode64Data(row.base64);
      need(util.encode64Data(bytes) === row.base64, "canonical base64");
      const wanted = Math.min(12288, state.identity.bytes - row.offset);
      need(bytes.length === wanted && util.identityData(bytes).sha256 === row.sha256, "complete part");
      state.parts.push(bytes);
      continue;
    }
    metadata(row.identity);
    need(same(row.identity, state.identity) && row.chunks === state.chunks && state.parts.length === state.chunks, "end identity/count");
    state.ended = true;
  }
  const output = {};
  for (const name of allowed) {
    const state = states.get(name); need(state && state.ended && !missing.has(name), "complete required output missing: " + name);
    const bytes = new Uint8Array(state.identity.bytes); let position = 0;
    for (const part of state.parts) { bytes.set(part, position); position += part.length; }
    need(position === bytes.length && same(util.identityData(bytes), state.identity), "whole complete output");
    output[name] = {identity: state.identity, bytes: Array.from(bytes)};
  }
  return {schema: "heptakernel.hash-ci-log-readback.v1", component, complete_original_log: util.identityData(util.utf8Data(log)), outputs: output, subject_invocations: 0};
}
