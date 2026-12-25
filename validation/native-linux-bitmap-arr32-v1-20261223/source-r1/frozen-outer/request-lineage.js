(function verifyBitmapArr32RequestLineage(parent, candidate, I) {
  "use strict";
  function require(ok, message) { if (!ok) throw new Error(message); }
  function same(a, b) { return I.canonical(a) === I.canonical(b); }
  function read(object, path) { return path.reduce((value, key) => value[key], object); }
  function assign(object, path, value) {
    let cursor = object;
    for (const key of path.slice(0, -1)) cursor = cursor[key];
    cursor[path[path.length - 1]] = value;
  }
  const results = {};
  for (const [phase, field] of [["PREP", "prep_request_raw"], ["SOURCE", "source_request_raw"]]) {
    const oldRaw = parent[field], newRaw = candidate[field];
    const before = JSON.parse(oldRaw), after = JSON.parse(newRaw);
    require(I.canonical(before) === oldRaw && I.canonical(after) === newRaw,
            "full exact canonical request text; embedded original texts stay strings");
    require(Object.keys(before).sort().join(",") === Object.keys(after).sort().join(","),
            "identical original request field presence");
    for (const key of ["host", "executable", "env", "memory_max_bytes", "nice", "timeout_seconds"])
      require(same(before[key], after[key]), "resource/executable field unchanged: " + key);
    require(before.args.length === after.args.length && same(before.args.slice(0, 3), ["-I","-S","-B"]) &&
            same(after.args.slice(0, 3), ["-I","-S","-B"]), "exact isolated flags and argument length");
    require(!("cpu_quota_percent" in before) && !("cpu_quota_percent" in after),
            "CPU quota remains omitted");
    if (phase === "SOURCE")
      require(!("stdin" in before) && !("stdin" in after), "SOURCE stdin remains omitted");
    else
      require(typeof before.stdin === "string" && typeof after.stdin === "string" &&
              I.utf8(before.stdin).length <= 1048576 && I.utf8(after.stdin).length <= 1048576,
              "PREP original bounded stdin field remains present");
    const paths = phase === "PREP"
      ? [["args",4],["args",5],["idempotency_key"],["stdin"]]
      : [["cwd"],["args",3],["args",5],["args",7],["args",9],["args",11],["idempotency_key"]];
    const edits = paths.map(path => ({path, old:read(before,path), new:read(after,path)}));
    require(edits.every(row => typeof row.old === "string" && typeof row.new === "string" &&
                              row.old !== row.new), "all declared complete changed string fields");
    const forward = JSON.parse(oldRaw);
    for (const row of edits) {
      require(read(forward,row.path) === row.old, "complete old field");
      assign(forward,row.path,row.new);
    }
    require(I.canonical(forward) === newRaw, "whole exact request forward equality");
    const reverse = JSON.parse(newRaw);
    for (const row of edits.slice().reverse()) {
      require(read(reverse,row.path) === row.new, "complete new field");
      assign(reverse,row.path,row.old);
    }
    require(I.canonical(reverse) === oldRaw, "whole exact request reverse equality");
    results[phase] = {original_parent:I.identity(oldRaw),candidate:I.identity(newRaw),
      edits,whole_forward_equal:true,whole_reverse_equal:true,
      summary:edits.map(row => ({path:row.path,old_text_identity:I.identity(row.old),
                                new_text_identity:I.identity(row.new)}))};
  }
  return {schema:"heptakernel.bitmap-arr32-private-exact-request-lineage.v1",
          storage:"Complete edits contain private operational data. Keep this result private; publish only summaries.",
          executed:false,phases:results};
})