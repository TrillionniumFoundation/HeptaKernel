/* SPDX-License-Identifier: GPL-2.0-only
 * Pure text/data audit. No project module, compiler, model, or native code runs.
 * inputs: complete frozen src text rows; manifest: exact whole-byte identities.
 */
function auditHiaLibraryCallers(inputs, manifest, components, baselinePath, H) {
  const need = (ok, message) => { if (!ok) throw new Error(message); };
  need(Array.isArray(inputs) && Array.isArray(manifest) && inputs.length === manifest.length,
       "whole frozen source inventory");
  const fixed = new Map(manifest.map(row => [row.path, row]));
  need(fixed.size === manifest.length && new Set(inputs.map(row => row.path)).size === inputs.length,
       "unique whole input paths");
  const source = new Map();
  for (const row of inputs) {
    need(fixed.has(row.path) && typeof row.source === "string", "declared complete source");
    const actual = H.identityData(H.utf8Data(row.source)), expected = fixed.get(row.path);
    need(actual.bytes === expected.bytes && actual.sha256 === expected.sha256 &&
         actual.git_blob === expected.git_blob, "whole input identity: " + row.path);
    source.set(row.path, row.source);
  }
  const calls = text => [...text.matchAll(/^[ \t]+[^\n=]+=[ \t]*call\([^\n)]*\)[ \t]+(\{[^\n]*\})[ \t]*$/gm)]
    .map(match => JSON.parse(match[1]).function).filter(name => typeof name === "string");
  const functions = text => [...text.matchAll(/^fn ([A-Za-z0-9_]+)([^\n]*)\n([\s\S]*?^end\n)/gm)]
    .map(match => ({name: match[1], signature: match[2], body: match[3], text: match[0], start: match.index}));
  const mappings = components.map(row => {
    need(source.has(row.source.path), "whole qualified component source");
    const text = source.get(row.source.path), found = /^exports\(([^)]*)\)/m.exec(text);
    need(found && JSON.stringify(found[1].split(",")) === JSON.stringify(row.exports),
         "complete original export list");
    const callers = [];
    for (const [path, text] of source) {
      if (path === row.source.path) continue;
      const targets = calls(text);
      for (const exported of row.exports) {
        const count = targets.filter(name => name === exported).length;
        if (count) callers.push({path, export: exported, calls: count, git_blob: fixed.get(path).git_blob});
      }
    }
    return {component: row.component, source: fixed.get(row.source.path), exports: row.exports.slice(), callers};
  });
  const original = functions(source.get(baselinePath));
  need(original.length === 1, "one original pure selector definition");
  const copies = [];
  for (const [path, text] of source) {
    const defined = functions(text), found = /^exports\(([^)]*)\)/m.exec(text);
    const exports = found ? found[1].split(",") : [];
    const equal = defined.filter(fn => fn.signature === original[0].signature && fn.body === original[0].body);
    if (!equal.length) continue;
    const edges = defined.map(fn => ({from: fn.name, to: calls(fn.text)}));
    const reachable = [];
    for (const entry of exports) {
      const queue = [[entry]], seen = new Set();
      while (queue.length) {
        const path = queue.shift(), name = path[path.length - 1];
        if (seen.has(name)) continue;
        seen.add(name);
        if (equal.some(fn => fn.name === name)) reachable.push(path);
        for (const target of (edges.find(edge => edge.from === name)?.to || []))
          if (!seen.has(target)) queue.push([...path, target]);
      }
    }
    copies.push({source: fixed.get(path),
      selector_functions: equal.map(fn => ({function: fn.name, line: text.slice(0, fn.start).split("\n").length})),
      incoming_calls: edges.filter(edge => edge.to.some(name => equal.some(fn => fn.name === name))),
      export_reachability: reachable});
  }
  return {schema:"heptakernel.hia-library-caller-static-audit.v1", status:"STATIC_TEXT_DATA_AUDIT_ONLY",
    source_files: manifest.length, source_bytes: manifest.reduce((n,row) => n + row.bytes,0),
    qualified_component_scopes: mappings.length, qualified_export_symbols: mappings.reduce((n,row) => n + row.exports.length,0),
    direct_nonlibrary_symbol_calls: mappings.flatMap(row => row.callers).filter(row => !row.path.startsWith("src/linux_")),
    component_callers:mappings, ready_selector_copies:copies,
    execution:{Python:0,HIA_model:0,HIA_compiler:0,native:0,guest:0,workflow_activation:0,ref_updates:0},
    scope:"Complete exact-symbol call scan and exact-body clone/reachability scan. No generated-name or semantic-equivalence absence claim. Call-graph reachability is syntactic, not an observed execution path.",
    runtime_qualified:false, full_linux_acceptance:"HOLD"};
}
