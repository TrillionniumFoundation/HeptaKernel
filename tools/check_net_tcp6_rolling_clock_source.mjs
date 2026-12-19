// Fixed-source static checks for the separate rolling TCP/PIT clock candidate.
// Source text and integer metadata only: no HIA interpreter or device/compiler calls.
import fs from "node:fs";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
const ROOT = "/tmp/heptakernel-8180-tcp6-rolling-clock-static-r-01";
const SOURCE_NAME = "check_net_tcp6_rolling_clock_source.mjs";
const CHANGED = ["clock_admit", "f10", "clock_interrupt", "clock_record"];
const ROLES = ["candidate", "parent", "original_provider", "abi", "derivation",
  "invariants", "consumers", "source_inputs", "original_timer", "elapsed_view"];
const U64 = (1n << 64n) - 1n, MAX_EPOCH = U64 - 17n;
const STATE = 5373952n, RECORD_END = 5488768n;
const TYPES = new Set(["bool", "u8", "u16", "u32", "u64"]);
const EFFECTS = new Set(["privilege", "atomic", "read", "write", "trap"]);
const MANIFEST = {
  "path": "validation/tcp6-retransmit-clock-rolling-source-8180/static-01/static-inputs.json",
  "bytes": 3646,
  "sha256": "3ebb528ed45643e830452652d320e1240746b5be483ae3198fb13a2b0c4a0ae2",
  "git_blob": "dc570021bc9a5f9629d3c9f0782ca260ac632033"
};

function need(ok, label) { if (!ok) throw new Error(label); }
function canonical(x) {
  if (typeof x === "bigint") return { exact_integer: x.toString() };
  if (Array.isArray(x)) return x.map(canonical);
  if (x && typeof x === "object")
    return Object.fromEntries(Object.keys(x).sort().map(k => [k, canonical(x[k])]));
  return x;
}
function same(a, b, label) {
  need(JSON.stringify(canonical(a)) === JSON.stringify(canonical(b)), label);
}
function identity(raw) {
  if (typeof raw === "string") raw = Buffer.from(raw, "utf8");
  return { bytes: raw.length,
    sha256: crypto.createHash("sha256").update(raw).digest("hex"),
    git_blob: crypto.createHash("sha1").update("blob " + raw.length + "\0")
      .update(raw).digest("hex") };
}
function text(raw) {
  const s = raw.toString("utf8");
  need(Buffer.from(s, "utf8").equals(raw) && /^[\x09\x0a\x20-\x7e]*$/.test(s),
    "complete ordinary ASCII source or JSON");
  return s;
}
function list(s) {
  if (s === "") return [];
  const a = s.split(",");
  need(a.every(v => /^[A-Za-z_][A-Za-z_0-9]*$/.test(v)), "ordinary identifiers");
  return a;
}
function parameters(s) {
  if (s === "") return [];
  const out = s.split(",").map(v => {
    const m = /^([A-Za-z_][A-Za-z_0-9]*):(bool|u8|u16|u32|u64)$/.exec(v);
    need(m, "typed scalar parameter"); return { name: m[1], type: m[2] };
  });
  need(new Set(out.map(v => v.name)).size === out.length, "distinct parameters");
  return out;
}
function declaration(line) {
  const m = /^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\) -> \((bool|u8|u16|u32|u64)\) effects\(([^()]*)\) entry\(([A-Za-z_][A-Za-z_0-9]*)\)$/.exec(line);
  need(m, "complete scalar function declaration");
  const effects = list(m[4]);
  need(effects.every(e => EFFECTS.has(e)) && new Set(effects).size === effects.length,
    "finite distinct effects");
  return { name: m[1], params: parameters(m[2]), result: m[3], effects, entry: m[5] };
}
function operation(line) {
  const m = /^  (?:(\w+):(bool|u8|u16|u32|u64)|(_)) = ([a-z0-9_.]+)\(([^()]*)\)(?: (\{.*\}))?$/.exec(line);
  need(m, "complete operation syntax");
  const op = { name: m[1] || null, type: m[2] || null, opcode: m[4],
    args: list(m[5]), attr: null, raw: line };
  if (op.opcode === "const") {
    const a = /^\{"value":(0|[1-9][0-9]*)\}$/.exec(m[6] || "");
    need(a && op.args.length === 0 && op.name && op.type !== "bool",
      "unsigned literal spelling");
    op.attr = a[1]; // Exact decimal; no JSON Number intermediate.
    need(BigInt(op.attr) < (1n << BigInt(op.type.slice(1))), "literal fits declared width");
  } else if (op.opcode === "call") {
    const a = /^\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}$/.exec(m[6] || "");
    need(a, "direct named call annotation"); op.attr = a[1];
  } else if (op.opcode === "int.cast") {
    need(m[6] === '{"mode":"wrap"}', "exact inherited cast annotation"); op.attr = "wrap";
  } else need(m[6] === undefined, "no unrecognized annotation");
  return op;
}
function terminator(line) {
  let m = /^  ret\(([A-Za-z_][A-Za-z_0-9]*)\)$/.exec(line);
  if (m) return { kind: "ret", value: m[1], edges: [], raw: line };
  m = /^  jump ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)$/.exec(line);
  if (m) return { kind: "jump", edges: [{ target: m[1], args: list(m[2]) }], raw: line };
  m = /^  branch ([A-Za-z_][A-Za-z_0-9]*) ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\) ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)$/.exec(line);
  need(m, "complete scalar control terminator");
  return { kind: "branch", condition: m[1],
    edges: [{ target: m[2], args: list(m[3]) }, { target: m[4], args: list(m[5]) }],
    raw: line };
}
function parseModule(raw) {
  need(raw.endsWith("\n") && !raw.includes("\r"), "LF complete module");
  const begin = raw.indexOf("\nfn "); need(begin >= 0, "module declarations present");
  const header = raw.slice(0, begin + 1);
  const h = /^hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports\(([^()]*)\)\n$/.exec(header);
  need(h, "fixed kernel source profile");
  const exports = list(h[1]), functions = []; let offset = begin + 1;
  while (offset < raw.length) {
    const end = raw.indexOf("\nend\n", offset); need(end >= 0, "complete function end");
    const body = raw.slice(offset, end + 5), lines = body.slice(0, -1).split("\n");
    const fn = { ...declaration(lines[0]), raw: body, offset, blocks: [] }; let b = null;
    for (const line of lines.slice(1, -1)) {
      const m = /^block ([A-Za-z_][A-Za-z_0-9]*)\(([^()]*)\)$/.exec(line);
      if (m) {
        need(!b || b.term, "previous block terminates");
        b = { name: m[1], params: parameters(m[2]), ops: [], term: null }; fn.blocks.push(b);
      } else {
        need(b && !b.term, "operation in an unterminated block");
        if (/^  (branch |jump |ret\()/.test(line)) b.term = terminator(line);
        else b.ops.push(operation(line));
      }
    }
    need(lines.at(-1) === "end" && b && b.term, "function terminates");
    need(new Set(fn.blocks.map(x => x.name)).size === fn.blocks.length, "distinct blocks");
    need(fn.blocks[0].name === fn.entry, "entry is first declared block");
    same(fn.blocks[0].params, fn.params, "entry parameters match declaration");
    functions.push(fn); offset = end + 5;
  }
  need(offset === raw.length && new Set(functions.map(f => f.name)).size === functions.length,
    "complete distinct function inventory");
  need(new Set(exports).size === exports.length &&
    exports.every(n => functions.some(f => f.name === n)), "defined distinct exports");
  return { raw, header, exports, functions };
}
function fnOf(m, name) {
  const f = m.functions.find(v => v.name === name); need(f, "function " + name); return f;
}
function blockOf(f, name) {
  const b = f.blocks.find(v => v.name === name); need(b, "block " + f.name + "." + name); return b;
}
function opOf(f, name) {
  const all = f.blocks.flatMap(b => b.ops).filter(v => v.name === name);
  need(all.length === 1, "unique source value " + f.name + "." + name); return all[0];
}
function expectOp(f, name, opcode, args, attr = null) {
  const v = opOf(f, name);
  same({ opcode: v.opcode, args: v.args, attr: v.attr }, { opcode, args, attr },
    "source operation " + f.name + "." + name); return v;
}
function constant(f, name, value, type = "u64") {
  const v = expectOp(f, name, "const", [], String(value));
  need(v.type === type, "constant type " + f.name + "." + name);
}


function typed(m) {
  const calls = [], phi = [], changed = [];
  for (const f of m.functions) {
    let operationCount = 0, edges = 0;
    for (const b of f.blocks) {
      const values = new Map(b.params.map(p => [p.name, p.type]));
      for (const o of b.ops) {
        const ts = o.args.map(a => { need(values.has(a), "local SSA use before definition"); return values.get(a); });
        if (o.opcode === "call") {
          const callee = fnOf(m, o.attr);
          same(ts, callee.params.map(p => p.type), "call arguments " + f.name + " -> " + o.attr);
          need(o.type === callee.result && o.name, "call result");
          need(callee.effects.every(e => f.effects.includes(e)), "callee effects contained");
          calls.push({ caller: f.name, block: b.name, value: o.name, target: o.attr,
            args: o.args, argument_types: ts, result: o.type, callee_effects: callee.effects });
        }
        if (CHANGED.includes(f.name)) {
          const binary = o.args.length === 2 && ts[0] === ts[1];
          if (o.opcode === "const") need(o.name && o.type !== "bool", "typed literal");
          else if (o.opcode === "call") { /* Complete declaration checked above. */ }
          else if (["bool.and", "bool.or"].includes(o.opcode))
            need(binary && ts[0] === "bool" && o.type === "bool", "boolean binary");
          else if (o.opcode === "bool.not")
            need(ts.length === 1 && ts[0] === "bool" && o.type === "bool", "boolean not");
          else if (/^compare\.(eq|ne|lt|le|ge)$/.test(o.opcode))
            need(binary && /^u(8|16|32|64)$/.test(ts[0]) && o.type === "bool", "unsigned comparison");
          else if (["bit.and", "bit.or", "int.add.wrap", "int.sub.wrap", "int.mul.wrap",
            "int.div.checked", "int.shl.checked"].includes(o.opcode)) {
            need(binary && ts[0] === "u64" && o.type === "u64", "unsigned scalar arithmetic");
            if (o.opcode.endsWith(".checked")) need(f.effects.includes("trap"), "checked operation effect");
          } else {
            const contracts = {
              "x86.rflags.read": [[], "u64", ["privilege"]],
              "x86.io.in8": [["u16"], "u64", ["privilege"]],
              "x86.io.out8": [["u16", "u8"], null, ["privilege"]],
              "x86.mmio.read32": [["u64"], "u32", ["privilege", "read", "trap"]],
              "x86.mmio.write32": [["u64", "u32"], null, ["privilege", "write", "trap"]]
            };
            const c = contracts[o.opcode]; need(c, "supported changed-function source opcode");
            same(ts, c[0], "source opcode arguments"); need(o.type === c[1], "source opcode result");
            need(c[2].every(e => f.effects.includes(e)), "source opcode effects");
          }
        }
        if (o.name) {
          need(!values.has(o.name) && TYPES.has(o.type), "single local assignment"); values.set(o.name, o.type);
        }
        operationCount++;
      }
      if (b.term.kind === "ret") need(values.get(b.term.value) === f.result, "typed return");
      if (b.term.kind === "branch") need(values.get(b.term.condition) === "bool", "typed branch");
      for (const e of b.term.edges) {
        const target = blockOf(f, e.target);
        same(e.args.map(a => values.get(a)), target.params.map(p => p.type), "typed complete phi edge");
        need(e.args.every(a => values.has(a)), "defined phi values");
        if (CHANGED.includes(f.name)) phi.push({ function: f.name, source: b.name,
          source_line: b.term.raw, target: e.target, args: e.args, expected_types: target.params.map(p => p.type) });
        edges++;
      }
    }
    if (CHANGED.includes(f.name))
      changed.push({ name: f.name, blocks: f.blocks.length, operations: operationCount, edges });
  }
  return { calls, phi, changed };
}
function dominators(f) {
  const names = f.blocks.map(b => b.name), pred = new Map(names.map(n => [n, []]));
  for (const b of f.blocks) for (const e of b.term.edges) pred.get(e.target).push(b.name);
  const reachable = new Set([f.entry]), queue = [f.entry];
  while (queue.length) for (const e of blockOf(f, queue.shift()).term.edges)
    if (!reachable.has(e.target)) { reachable.add(e.target); queue.push(e.target); }
  need(reachable.size === names.length, "all source blocks syntactically reachable");
  const d = new Map(names.map(n => [n, new Set(n === f.entry ? [n] : names)]));
  let changed = true, rounds = 0;
  while (changed) {
    need(++rounds <= names.length * names.length + 1, "bounded dominance fixed point"); changed = false;
    for (const n of names.filter(n => n !== f.entry)) {
      need(pred.get(n).length, "nonentry predecessor");
      const p = pred.get(n), next = new Set([...d.get(p[0])].filter(v => p.every(x => d.get(x).has(v))));
      next.add(n);
      if ([...next].sort().join() !== [...d.get(n)].sort().join()) { d.set(n, next); changed = true; }
    }
  }
  return Object.fromEntries(names.map(n => [n, [...d.get(n)].sort()]));
}
function replaceAt(raw, offset, before, after) {
  need(Number.isSafeInteger(offset) && offset >= 0 && raw.slice(offset, offset + before.length) === before,
    "exact ordered replacement span");
  return raw.slice(0, offset) + after + raw.slice(offset + before.length);
}
function derive(parent, candidate, original, d) {
  same(parent.header, candidate.header, "whole module header preserved");
  same(parent.functions.map(f => f.name), candidate.functions.map(f => f.name), "all function names/order");
  same(d.complete_function_replacements.map(r => r.name), CHANGED, "four replacement records");
  need(parent.functions.length === 28 && d.fixed_functions === 28 &&
    d.changed_functions === 4 && d.unchanged_complete_functions === 24, "fixed complete inventory");
  const records = [], functionIdentities = [];
  for (const r of d.complete_function_replacements) {
    same(r.old, fnOf(parent, r.name).raw, "complete original function text");
    same(r.new, fnOf(candidate, r.name).raw, "complete candidate function text");
    let s = r.old, rename = null;
    if (r.name === "f10") {
      const q = r.quota_to_capacity;
      need(q.original_suffix === "_quota" && q.new_suffix === "_capacity", "explicit f10 normalization contract");
      const matches = [...s.matchAll(/_quota\b/g)].map(m => m.index);
      same(matches, q.occurrence_offsets, "all 16 original normalization offsets");
      need(matches.length === 16, "bounded f10 normalization");
      // This explicitly precedes the recorded edits. Offsets refer to the original
      // function, so apply descending offsets; inverse uses the longer new text.
      for (const pos of [...matches].reverse()) s = replaceAt(s, pos, "_quota", "_capacity");
      const normalized = s, inverseOffsets = matches.map((p, i) => p + 3 * i);
      let back = normalized;
      for (const pos of [...inverseOffsets].reverse()) back = replaceAt(back, pos, "_capacity", "_quota");
      same(back, r.old, "normalization inverse complete function");
      rename = { old_offsets: matches, new_offsets: inverseOffsets, whole_after: identity(normalized),
        original_suffix: "_quota", new_suffix: "_capacity", inverse_equal: true };
    } else need(r.quota_to_capacity === undefined, "no undeclared normalization");
    const normalized = s;
    for (const e of r.edits) s = replaceAt(s, e.offset_at_step, e.old, e.new);
    same(s, r.new, "complete ordered edit result");
    for (const e of [...r.edits].reverse()) s = replaceAt(s, e.offset_at_step, e.new, e.old);
    same(s, normalized, "complete inverse edit result");
    if (rename) for (const p of [...rename.new_offsets].reverse()) s = replaceAt(s, p, "_capacity", "_quota");
    same(s, r.old, "complete edit plus normalization inverse");
    records.push({ name: r.name, edits: r.edits.length, normalization: rename,
      before: identity(r.old), after: identity(r.new), full_forward_and_reverse_equal: true });
  }
  const rebuilt = parent.header + parent.functions.map(f =>
    d.complete_function_replacements.find(r => r.name === f.name)?.new || f.raw).join("");
  same(rebuilt, candidate.raw, "entire forward module");
  same(candidate.header + candidate.functions.map(f =>
    d.complete_function_replacements.find(r => r.name === f.name)?.old || f.raw).join(""),
    parent.raw, "entire inverse module");
  for (const f of parent.functions) {
    const after = fnOf(candidate, f.name), changed = CHANGED.includes(f.name);
    if (!changed) same(f.raw, after.raw, "complete unchanged function " + f.name);
    functionIdentities.push({ name: f.name, before_offset: f.offset, after_offset: after.offset,
      before: identity(f.raw), after: identity(after.raw), unchanged: !changed });
    const saved = d.full_function_table.find(v => v.name === f.name);
    need(saved && saved.old_offset === f.offset && saved.new_offset === after.offset &&
      saved.old.bytes === f.raw.length && saved.old.sha256 === identity(f.raw).sha256 &&
      saved.new.bytes === after.raw.length && saved.new.sha256 === identity(after.raw).sha256 &&
      saved.unchanged === !changed, "saved full-function identity table");
  }
  let prefix = original.raw;
  need((prefix.match(/"function":"clock_arm"/g) || []).length === 2, "two prior retry adaptations");
  prefix = prefix.replace('exports(f7,f10,f11,f12,f13,f14)\n', 'exports(f7,f10,f11,f12,f13,f14,f15)\n')
    .replaceAll('"function":"clock_arm"', '"function":"clock_retry_arm"');
  need(parent.raw.startsWith(prefix) && prefix.length === d.parent_chain.prefix_in_parent_bytes,
    "full original-provider transformed prefix");
  same(parent.functions.filter(f => f.offset >= prefix.length).map(f => f.name),
    ["f15", "clock_retry_arm"], "only existing parent appendages");
  return { complete_functions: 28, changed_functions: 4, unchanged_functions: 24,
    replacements: records, functions: functionIdentities, complete_modules_equal_both_directions: true,
    original_provider_prefix_bytes: prefix.length, original_provider_prefix_equal: true };
}


function conjunctionLeaves(f, name, seen = new Set()) {
  need(!seen.has(name), "acyclic boolean conjunction");
  const o = opOf(f, name);
  if (o.opcode !== "bool.and") return [name];
  const next = new Set(seen); next.add(name);
  return o.args.flatMap(a => conjunctionLeaves(f, a, next));
}
function sourcePolicy(m, t) {
  const a = fnOf(m, "clock_admit"), p = fnOf(m, "f10"),
    irq = fnOf(m, "clock_interrupt"), r = fnOf(m, "clock_record"),
    read = fnOf(m, "f13"), route = fnOf(m, "f12"), stop = fnOf(m, "f14");
  same(m.exports, ["f7", "f10", "f11", "f12", "f13", "f14", "f15"], "public ABI list");
  same(p.params, parameters("start_s:u64,start_capacity:u64,start_limit:u64"), "new three-argument ABI");
  for (const f of [a, p]) {
    constant(f, "last_limit", MAX_EPOCH); constant(f, "first_limit", 1);
    expectOp(f, "limit_valid", "bool.and", ["limit_nonzero", "limit_bounded"]);
  }
  for (const [name, value] of [["v1",512],["v3",0],["v5",STATE],["v7",1],["v9",512],["v14",0]])
    constant(p, name, value);
  expectOp(p, "v0", "x86.rflags.read", []); expectOp(p, "v2", "bit.and", ["v0","v1"]);
  expectOp(p, "v4", "compare.eq", ["v2","v3"]); expectOp(p, "v6", "compare.eq", ["start_s","v5"]);
  expectOp(p, "v8", "compare.ge", ["start_capacity","v7"]);
  expectOp(p, "v10", "compare.le", ["start_capacity","v9"]);
  expectOp(p, "limit_nonzero", "compare.ge", ["start_limit","first_limit"]);
  expectOp(p, "limit_bounded", "compare.le", ["start_limit","last_limit"]);
  same(conjunctionLeaves(p, "all_valid").sort(),
    ["v4","v6","v8","v10","limit_nonzero","limit_bounded"].sort(), "complete initialization guard");
  same(blockOf(p,"start").term.raw,
    "  branch all_valid masks(start_s,start_capacity,start_limit) bad()", "first I/O follows guard");
  need(blockOf(p,"start").ops.every(o => !o.opcode.startsWith("x86.") || o.opcode === "x86.rflags.read"),
    "no port or memory operation before initialization guard");
  const pd = dominators(p);
  need(pd.masks.includes("start") && pd.program.includes("zero") && pd.publish.includes("program"),
    "header inspection/program/publication source dominance");
  const chain = [];
  for (const b of p.blocks) for (const edge of b.term.edges) {
    if (["masks","zero","word","program","publish"].includes(edge.target)) {
      same(edge.args.slice(0,3), [b.name+"_s", b.name+"_capacity", b.name+"_limit"],
        "all preparation phi values propagated");
      chain.push({ from:b.name, to:edge.target, args:edge.args.slice(0,3) });
    }
  }
  need(chain.length === 6, "six full limit/capacity forwarding edges");
  constant(p,"epoch_limit_at",104); constant(p,"v35",1346982994); constant(p,"v36",0);
  expectOp(p,"epoch_limit_written","call",["publish_s","epoch_limit_at","publish_limit"],"irq_store");
  expectOp(p,"v37","call",["publish_s","v36","v35"],"irq_store");
  const publication=blockOf(p,"publish").ops.map(o=>o.name);
  need(publication.indexOf("epoch_limit_written") < publication.indexOf("v37"),
    "limit published before distinct magic");

  for (const [name,value] of [["epoch_limit_at",104],["v24",1346982994],["v26",1],["v28",3],
    ["v30",60000],["v32",1],["v34",512],["v38",1048576],["v40",1048576],
    ["v51",1],["v53",2],["v56",0],["v64",112],["v65",128],["v70",8]])
    constant(a,name,value);
  expectOp(a,"epoch_limit","call",["header_s","epoch_limit_at"],"irq_load");
  expectOp(a,"limit_nonzero","compare.ge",["epoch_limit","first_limit"]);
  expectOp(a,"limit_bounded","compare.le",["epoch_limit","last_limit"]);
  for(const [id,offset,loaded] of [["v12",16,"v13"],["v16",32,"v17"],
    ["v18",40,"v19"],["v20",48,"v21"],["v22",96,"v23"]]) {
    constant(a,id,offset); expectOp(a,loaded,"call",["header_s",id],"irq_load");
  }
  for(const [name,opcode,args] of [
    ["v25","compare.eq",["v9","v24"]],["v27","compare.ge",["v11","v26"]],
    ["v29","compare.le",["v11","v28"]],["v31","compare.eq",["v15","v30"]],
    ["v33","compare.ge",["v17","v32"]],["v35","compare.le",["v17","v34"]],
    ["v36","compare.le",["v13","epoch_limit"]],["v37","compare.le",["v21","v13"]],
    ["v39","compare.lt",["v19","v38"]],["v41","compare.lt",["v23","v40"]],
    ["v52","compare.eq",["v11","v51"]],["v54","compare.eq",["v11","v53"]],
    ["v55","bool.not",["v52"]],["v57","compare.eq",["v13","v56"]],
    ["v58","bool.or",["v55","v57"]],["v59","bool.not",["v54"]],
    ["v60","compare.lt",["v13","epoch_limit"]],["v61","bool.or",["v59","v60"]]
  ]) expectOp(a,name,opcode,args);
  same(conjunctionLeaves(a,"v63").sort(),
    ["v25","v27","v29","v31","v33","v35","v36","v37","v39","v41",
      "limit_nonzero","limit_bounded","v58","v61"].sort(), "complete admitted header conjunction");
  same(blockOf(a,"header").term.raw, "  branch v63 unused(header_s,v64) bad()", "admission gates reserved scan");
  expectOp(a,"v71","int.add.wrap",["word_at","v70"]);
  expectOp(a,"v66","compare.lt",["unused_at","v65"]);
  expectOp(a,"v67","call",["word_s","word_at"],"irq_load");
  constant(a,"v68",0); expectOp(a,"v69","compare.eq",["v67","v68"]);
  same(blockOf(a,"word").term.raw,"  branch v69 unused(word_s,v71) bad()", "reserved qwords checked zero");

  constant(irq,"v2",2); expectOp(irq,"v3","compare.eq",["v1","v2"]);
  constant(irq,"v41",16); constant(irq,"v43",1); constant(irq,"v45",104);
  expectOp(irq,"v42","call",["limit_s","v41"],"irq_load");
  expectOp(irq,"v44","int.add.wrap",["v42","v43"]);
  expectOp(irq,"v46","call",["limit_s","v45"],"irq_load");
  expectOp(irq,"v47","compare.eq",["v44","v46"]);
  same(blockOf(irq,"limit").term.raw,
    "  branch v47 stop(limit_s,limit_frame,v44) arm(limit_s,limit_frame,v44)", "terminal selection uses limit");
  constant(irq,"v54",3); constant(irq,"v55",8); constant(irq,"v57",0);
  expectOp(irq,"v56","call",["stopped_s","v55","v54"],"irq_store");
  same(blockOf(irq,"stopped").term.raw,
    "  jump record(stopped_s,stopped_frame,stopped_next,v57)", "terminal zero loaded count");
  expectOp(irq,"v63","call",["record_s","record_frame","record_next","record_loaded"],"clock_record");
  constant(irq,"v64",16); expectOp(irq,"v65","call",["record_s","v64","record_next"],"irq_store");
  const recording=blockOf(irq,"record").ops.map(o=>o.name);
  need(recording.indexOf("v63") < recording.indexOf("v65"), "record completes before epoch publication");

  constant(r,"v0",1); constant(r,"capacity_at",32);
  expectOp(r,"v1","int.sub.wrap",["start_next","v0"]);
  expectOp(r,"capacity","call",["start_s","capacity_at"],"irq_load");
  expectOp(r,"completed_turns","int.div.checked",["v1","capacity"]);
  expectOp(r,"completed_slots","int.mul.wrap",["completed_turns","capacity"]);
  expectOp(r,"slot","int.sub.wrap",["v1","completed_slots"]);
  constant(r,"v2",128); constant(r,"v4",224);
  expectOp(r,"v3","int.add.wrap",["start_s","v2"]);
  expectOp(r,"v5","int.mul.wrap",["slot","v4"]); expectOp(r,"v6","int.add.wrap",["v3","v5"]);
  const stores = [["v8","v7",0,"start_next"],["v10","v9",8,"v1"],
    ["v13","v12",16,"v11"],["v16","v15",24,"v14"],["v19","v18",32,"v17"],
    ["v21","v20",40,"start_loaded"],["v25","v24",48,"v23"],["v29","v28",56,"v27"]];
  for(const [name,off,number,value] of stores) {
    constant(r,off,number); expectOp(r,name,"call",["v6",off,value],"irq_store");
  }
  constant(r,"v30",64); constant(r,"v32",0); constant(r,"v33",160); constant(r,"v38",4);
  expectOp(r,"v31","int.add.wrap",["v6","v30"]);
  same(blockOf(r,"start").term.raw,"  jump copy(start_frame,v31,v32)", "complete frame copy starts at zero");
  expectOp(r,"v34","compare.lt",["copy_at","v33"]);
  expectOp(r,"v35","int.add.wrap",["word_frame","word_at"]);
  expectOp(r,"v36","x86.mmio.read32",["v35"]);
  expectOp(r,"v37","int.add.wrap",["word_to","word_at"]);
  same(blockOf(r,"word").ops.filter(o=>o.opcode==="x86.mmio.write32").map(o=>o.args),
    [["v37","v36"]], "four-byte destination copy");
  expectOp(r,"v39","int.add.wrap",["word_at","v38"]);
  same(blockOf(r,"word").term.raw,"  jump copy(word_frame,word_to,v39)", "copy loop induction step");
  const store=fnOf(m,"irq_store");
  same(blockOf(store,"start").ops.filter(o=>o.opcode==="x86.mmio.write32").map(o=>o.args),
    [["address","low"],["upper_address","high"]], "qword is two four-byte writes");
  expectOp(store,"address","int.add.wrap",["state","offset"]);
  constant(store,"four",4); expectOp(store,"upper_address","int.add.wrap",["address","four"]);

  // Inherited bodies are whole-byte preserved. These landmarks connect their
  // retained contracts to the new header; no device operation is interpreted.
  constant(read,"v3",8); constant(read,"v5",2);
  expectOp(read,"v4","call",["active_s","v3"],"irq_load");
  expectOp(read,"v6","compare.eq",["v4","v5"]);
  same(blockOf(read,"active").term.raw,"  branch v6 outside(active_s) bad()", "active-only successful reader");
  for(const [name,value] of [["v45",96],["v47",1],["v49",96],["v51",18446744073709551600n],
    ["v52",16],["v54",40],["v56",1],["v58",40],["v60",48],["v62",U64]]) constant(read,name,value);
  expectOp(read,"v48","int.add.wrap",["v46","v47"]);
  expectOp(read,"v57","int.add.wrap",["v55","v56"]);
  expectOp(read,"v50","call",["busy_s","v49","v48"],"irq_store");
  expectOp(read,"v59","call",["publish_s","v58","v57"],"irq_store");
  same(blockOf(read,"publish").term.raw,"  ret(v53)", "full global epoch returned");
  constant(stop,"v31",3); constant(stop,"v32",8);
  expectOp(stop,"v33","call",["publish_s","v32","v31"],"irq_store");
  const privateCalls = {};
  for (const name of ["clock_interrupt","clock_record"])
    privateCalls[name] = t.calls.filter(c=>c.target===name).map(c=>({caller:c.caller,block:c.block,args:c.args}));
  same(privateCalls.clock_interrupt,[{caller:"f12",block:"clock",args:["v41","clock_frame"]}], "sole private interrupt caller");
  same(privateCalls.clock_record,[{caller:"clock_interrupt",block:"record",
    args:["record_s","record_frame","record_next","record_loaded"]}], "sole private record caller");
  need(!m.exports.includes("clock_interrupt")&&!m.exports.includes("clock_record"), "private guarded entries");
  const rd=dominators(route);
  need(["start","bounds","route"].every(b=>rd.clock.includes(b)), "public admission and frame bounds dominate private interrupt");
  constant(route,"v5",STATE); expectOp(route,"v6","call",["v5"],"clock_admit");
  constant(route,"v7",1); expectOp(route,"v8","compare.eq",["v6","v7"]);
  expectOp(route,"v9","bool.and",["v4","v8"]);
  same(blockOf(route,"start").term.raw,"  branch v9 bounds(start_frame) bad()", "clock admission is required");
  return { preparation_phi_chain:chain, preparation_dominators:pd, private_route_dominators:rd,
    private_calls:privateCalls, record_qword_offsets:stores.map(v=>v[2]),
    active_observable_epoch_strictly_before_limit:true,
    terminal_epoch_not_a_successful_f13_sample:true, counter_limits_preserved:2,
    source_device_opcodes_are_type_annotations_only:true };
}


function integerChecks() {
  // Mathematical integers only; this is not a HIA or device-state evaluator.
  const capacities=[], all=crypto.createHash("sha256");
  let slots=0, representatives=0, retainedWindows=0;
  for(let c=1n;c<=512n;c++) {
    const geometry=crypto.createHash("sha256"), samples=crypto.createHash("sha256");
    for(let slot=0n;slot<c;slot++) {
      const start=STATE+128n+224n*slot, end=start+224n;
      need(start>=STATE+128n && end<=STATE+128n+224n*c && end<=RECORD_END && end<(1n<<47n),
        "entire slot interval is bounded");
      geometry.update([c,slot,start,end].join(",")+"\n"); slots++;
    }
    const ns=[...new Set([1n,c,c+1n,2n*c,2n*c+1n,512n,513n,649n,650n,1215n,1216n,
      MAX_EPOCH-c,MAX_EPOCH-1n,MAX_EPOCH].filter(n=>n>=1n&&n<=MAX_EPOCH))];
    for(const n of ns) {
      const previous=n-1n, q=previous/c, product=q*c, slot=previous-product;
      need(q>=0n && product<=previous && product<=U64 && slot>=0n && slot<c &&
        slot===previous%c && previous+1n===n && n<=MAX_EPOCH,"exact Euclidean modulo and nonwrap next");
      samples.update([c,n,previous,q,product,slot].join(",")+"\n"); representatives++;
    }
    for(const e of [c,c+1n,MAX_EPOCH]) {
      const count=e<c?e:c, first=e-count+1n, seen=new Set();
      for(let n=first;n<=e;n++) seen.add(((n-1n)%c).toString());
      need(BigInt(seen.size)===count && first>=1n && e<=MAX_EPOCH,"retained window is injective");
      retainedWindows++;
    }
    const row={capacity:c.toString(),slots:Number(c),representative_epochs:ns.length,
      geometry_sha256:geometry.digest("hex"),euclidean_samples_sha256:samples.digest("hex"),
      first_start:(STATE+128n).toString(),last_end:(STATE+128n+224n*c).toString()};
    capacities.push(row); all.update(JSON.stringify(row)+"\n");
  }
  need(slots===131328,"all capacity/slot combinations");
  const header=[], frame=[];
  for(let o=0;o<64;o+=4) header.push([o,o+4]);
  for(let j=0;j<160;j+=4) frame.push([64+j,68+j]);
  const cover=[...header,...frame];
  need(header.length===16 && frame.length===40 && cover[0][0]===0 &&
    cover.at(-1)[1]===224 && cover.every((v,i)=>i===0||cover[i-1][1]===v[0]),
    "exact 224-byte ordinary source write coverage");
  const deadlines=[];
  for(const t of [22n,42n,82n,163n,325n,649n,1215n]) {
    const maxOrigin=MAX_EPOCH-t-1n;
    for(const a of [0n,1n,511n,MAX_EPOCH-t-2n,maxOrigin,maxOrigin+1n]) {
      const arithmeticAdmitted=a<=maxOrigin, d=a+t, l=d+1n;
      need(arithmeticAdmitted===(d<MAX_EPOCH),"strict observable headroom equivalence");
      if(arithmeticAdmitted) need(d<=U64 && l<=MAX_EPOCH && a<d && d<l,"deadline addition cannot wrap");
      deadlines.push({origin:a.toString(),delta:t.toString(),deadline:d.toString(),
        minimum_limit:l.toString(),admitted:arithmeticAdmitted});
    }
  }
  same(deadlines.filter(v=>v.origin==="0"&&["649","1215"].includes(v.delta)).map(v=>[v.delta,v.minimum_limit]),
    [["649","650"],["1215","1216"]],"strict active-window examples");
  need(MAX_EPOCH-1n<18446744073709551600n && MAX_EPOCH<U64,"successful samples exclude refusal patterns");
  const limit=1048576n;
  need(limit-1n+1n===limit && limit<=U64,"last admitted read counter increment is exact");
  return {domain:"Mathematical integers/source expressions only; no state-machine or device execution",
    capacities,capacity_slot_pairs:slots,representative_epoch_pairs:representatives,
    retained_window_checks:retainedWindows,capacity_table_sha256:all.digest("hex"),
    universal_arithmetic_argument:[
      "Given active 0<=E<L<=MAX_EPOCH, next=E+1 belongs to [1,L] and cannot wrap.",
      "Given C>0, Euclidean Q=floor((next-1)/C) satisfies 0<=Q*C<=next-1<2^64.",
      "Thus multiplication/subtraction are exact and slot=(next-1)-Q*C lies in [0,C).",
      "The full record interval ends at most at STATE+128+224*C<=5488768.",
      "C consecutive positive epochs have distinct residues of (epoch-1) modulo C.",
      "Finite samples supplement these arguments; u64 epochs are not exhaustively enumerated."
    ],header_four_byte_intervals:header,frame_four_byte_intervals:frame,deadline_cases:deadlines,
    terminal_rule:"E==L is phase3; unchanged f13 needs phase2. Only E<L may be a successful sample.",
    independent_counter_rule:"Each counter can reach 1048576 after its last admitted increment; later admission fails.",
    counter_budget_reset_or_extension:false,hardware_liveness_or_scheduling_claim:false};
}


function metadata(input, m, t) {
  const a=JSON.parse(input.abi), v=JSON.parse(input.invariants),
    c=JSON.parse(input.consumers), si=JSON.parse(input.source_inputs);
  need(a.status==="SOURCE_CANDIDATE_NOT_COMPILED_OR_ACTIVATED" &&
    a.qualification.source_only && !a.old_two_parameter_callers_compatible,"source-only ABI");
  checkID(Buffer.from(m.raw),a.source,"ABI source"); same(a.exports,m.exports,"ABI exports");
  same(a.admission.record_capacity,{min:"1",max:"512"},"ABI capacity");
  same(a.admission.epoch_limit,{min:"1",max:MAX_EPOCH.toString(),maximum_is:"UINT64_MAX-17"},"ABI epoch limit");
  same(a.magic,{old_hex:"0x50495443",old_decimal:"1346982979",new_hex:"0x50495452",
    new_decimal:"1346982994",u64_little_endian_hex:"5254495000000000",
    exact_full_u64_compare:true,old_header_rejected:true,new_header_rejected_by_old_clock_admit:true},"ABI magic");
  const magic=Buffer.alloc(8); magic.writeBigUInt64LE(1346982994n);
  need(magic.toString("hex")===a.magic.u64_little_endian_hex,"exact magic bytes");
  need(a.reservation.start===STATE.toString() && a.reservation.end_exclusive===RECORD_END.toString() &&
    a.reservation.bytes===114816 && a.reservation.smaller_capacity_does_not_release_tail_ownership,
    "ABI complete fixed reservation");
  same(a.header_fields.map(x=>[x.offset,x.bytes]),Array.from({length:14},(_,i)=>[8*i,8]).concat([[112,16]]),
    "complete header layout");
  need(a.header_fields[13].name==="epoch_limit" && a.header_fields[4].name==="record_capacity","header meanings");
  need(!a.read_and_stop.terminal_epoch_is_readable_as_f13_success &&
    !a.record.concurrent_readers_supported && !a.timing_scope.infinite_clock_liveness,
    "no accidental observation or liveness promotion");
  same(a.observable_deadline.examples,[{origin:"0",required_delta:"649",minimum_limit:"650"},
    {origin:"0",required_delta:"1215",minimum_limit:"1216"}],"ABI deadline examples");
  checkID(Buffer.from(m.raw),v.source,"invariants source");
  need(v.symbols.M===MAX_EPOCH.toString() && v.symbols.UINT64_MAX===U64.toString() &&
    v.call_and_effect_scope.declared_direct_calls===t.calls.length &&
    v.call_and_effect_scope.changed_function_phi_edges===t.phi.length,"invariant fields");
  checkID(Buffer.from(m.raw),c.candidate,"consumer source");
  need(c.strict_observable_horizon.terminal_epoch_not_a_normal_read &&
    c.old_worker_or_test_calls===0 && c.new_HIA_or_device_calls===0,"consumer boundaries retained");
  same(c.actual_existing_chain[1].current_arguments,["state=0x520000","quota=512"],"old two-argument fixture");
  need(c.actual_existing_chain[1].third_argument_supplied===false,"old caller remains unadapted");
  const row=si.inputs.find(x=>x.role==="candidate"); need(row,"input ledger source role");
  checkID(Buffer.from(m.raw),row,"source ledger");
  need(input.original_timer.includes('  v0:u64 = const() {"value":1215}\n') &&
    input.original_timer.includes('  v3:u64 = const() {"value":649}\n') &&
    input.original_timer.includes('{"value":18446744073709551600}'),"fixed timer thresholds/sentinel");
  need(input.elapsed_view.includes('  last_quota:u64 = const() {"value":512}\n') &&
    input.elapsed_view.includes('  active_last:bool = compare.lt(a_last,a_quota)\n'),
    "old bounded elapsed view is not expanded");
  return {documented_magic:a.magic,full_reservation:a.reservation,header:a.header_fields,
    strict_headroom:a.observable_deadline,old_two_argument_fixture_unchanged:true,
    bounded_elapsed_view_not_promoted:true,whole_repository_dynamic_closure:false};
}
function negativeControls(source) {
  const changes=[
    ["third phi missing","masks(start_s,start_capacity,start_limit)","masks(start_s,start_capacity)"],
    ["active equality allowed","v60:bool = compare.lt(v13,epoch_limit)","v60:bool = compare.le(v13,epoch_limit)"],
    ["wrong divisor","int.div.checked(v1,capacity)","int.div.checked(v1,capacity_at)"],
    ["previous epoch replaced by slot",'call(v6,v9,v1) {"function":"irq_store"}','call(v6,v9,slot) {"function":"irq_store"}'],
    ["linear record address","int.mul.wrap(slot,v4)","int.mul.wrap(v1,v4)"],
    ["wrong limit offset",'epoch_limit_at:u64 = const() {"value":104}','epoch_limit_at:u64 = const() {"value":96}'],
    ["terminal left active",'v54:u64 = const() {"value":3}','v54:u64 = const() {"value":2}'],
    ["frame overrun",'v33:u64 = const() {"value":160}','v33:u64 = const() {"value":164}'],
    ["u64 literal overflow",'last_limit:u64 = const() {"value":18446744073709551598}',
      'last_limit:u64 = const() {"value":18446744073709551616}'],
    ["narrow slot","slot:u64 = int.sub.wrap(v1,completed_slots)","slot:u32 = int.sub.wrap(v1,completed_slots)"],
    ["trap effect absent",
      "fn clock_record(start_s:u64,start_frame:u64,start_next:u64,start_loaded:u64) -> (u64) effects(privilege,atomic,read,write,trap)",
      "fn clock_record(start_s:u64,start_frame:u64,start_next:u64,start_loaded:u64) -> (u64) effects(privilege,atomic,read,write)"],
    ["old shared magic","1346982994","1346982979"]
  ];
  const result=[];
  for(const [name,before,after] of changes) {
    need(source.includes(before),"negative control has original text");
    const mutated=source.replace(before,after); need(mutated!==source,"negative mutation exists");
    let refusal=null;
    try { const m=parseModule(mutated), t=typed(m); sourcePolicy(m,t); }
    catch(e) { refusal=String(e.message); }
    need(refusal!==null,"negative source metadata accepted: "+name);
    result.push({name,refusal,mutation_sha256:identity(mutated).sha256,
      did_not_depend_on_whole_source_hash_mismatch:true});
  }
  need(result.length===12,"bounded refusal controls"); return result;
}

function stable(s){return Object.fromEntries(["dev","ino","nlink","mode","size","mtimeNs","ctimeNs"].map(k=>[k,s[k].toString()]));}
function ancestors(path){
 need(path.startsWith("/")&&!path.includes("\0"),"absolute path");
 const p=path.split("/").filter(Boolean);need(p.length>0&&p.every(x=>x!=="."&&x!==".."),"ordinary path");
 let q="";for(const x of p.slice(0,-1)){q+="/"+x;const s=fs.lstatSync(q);need(s.isDirectory()&&!s.isSymbolicLink(),"ordinary parent");}
}
function readWhole(path){
 ancestors(path);const st=fs.lstatSync(path,{bigint:true});
 need(st.isFile()&&!st.isSymbolicLink()&&st.nlink===1n&&st.size<=2097152n&&(st.mode&0o777n)===0o600n,"bounded 0600 ordinary input");
 const fd=fs.openSync(path,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{same(stable(st),stable(fs.fstatSync(fd,{bigint:true})),"opened same inode");const raw=fs.readFileSync(fd);
  same(stable(st),stable(fs.fstatSync(fd,{bigint:true})),"stable descriptor");same(stable(st),stable(fs.lstatSync(path,{bigint:true})),"stable path");
  need(raw.length===Number(st.size),"whole read");return{path,raw,receipt:{path,...identity(raw),stat:stable(st)}};
 }finally{fs.closeSync(fd);}
}
function checkID(raw,want,label){same(identity(raw),{bytes:want.bytes,sha256:want.sha256,git_blob:want.git_blob},"whole identity "+label);}
function writeFresh(path,value){
 const raw=Buffer.from(JSON.stringify(value,null,2)+"\n","utf8");need(raw.length<=2097152,"bounded report");
 const fd=fs.openSync(path,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
 try{fs.writeFileSync(fd,raw);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 const reread=readWhole(path);need(reread.raw.equals(raw),"complete report readback");return reread.receipt;
}


const QUALIFICATION = {
  saved_source_and_integer_data_only:true, complete_modified_functions:4,
  inherited_complete_functions:24, device_opcodes_checked_only_as_source_type_annotations:true,
  hardware_operation_semantics:false, HIA_interpretations:0, compiler_calls:0,
  old_module_or_test_calls:0, native_calls:0, device_calls:0, guest_calls:0,
  current_default_or_fixture_changed:false, concurrent_ring_reader_protocol:false,
  elapsed_view_expanded:false, whole_kernel_or_Linux_acceptance:"HOLD"
};
function options() {
  need(process.argv.length===10,"four explicit option pairs");
  const o={};
  for(let i=2;i<process.argv.length;i+=2) {
    const k=process.argv[i]; need(["--manifest","--input-root","--output","--self-sha256"].includes(k)&&!(k in o),
      "known unique option"); o[k]=process.argv[i+1];
  }
  need(o["--input-root"]===ROOT && o["--manifest"]===ROOT+"/static-inputs.json" &&
    o["--output"]===ROOT+"/data-01" && /^[0-9a-f]{64}$/.test(o["--self-sha256"]),
    "fixed new scene and complete self digest");
  need(fileURLToPath(import.meta.url)===ROOT+"/"+SOURCE_NAME,"fixed new method path");
  same(process.execArgv,["--max-old-space-size=128"],"bounded Node invocation");
  need(process.env.PATH==="" && process.env.LC_ALL==="C" && process.env.TZ==="UTC" &&
    !process.env.NODE_OPTIONS && !process.env.LD_PRELOAD,"fixed clear-environment recipe");
  return o;
}
function absent(path) {
  try { fs.lstatSync(path); } catch(e) { if(e.code==="ENOENT") return; throw e; }
  throw new Error("fresh path already exists: "+path);
}
function afterReads(before) {
  return before.map(b=>{
    try {
      const a=readWhole(b.path), equal=JSON.stringify(canonical(a.receipt))===JSON.stringify(canonical(b.receipt));
      return {path:b.path,before:b.receipt,after:a.receipt,equal};
    } catch(e) { return {path:b.path,before:b.receipt,error:String(e.message),equal:false}; }
  });
}
const originals=[];
let output=null;
try {
  const o=options(), manifestFile=readWhole(o["--manifest"]);
  originals.push(manifestFile); checkID(manifestFile.raw,MANIFEST,"fixed input manifest");
  const manifest=JSON.parse(text(manifestFile.raw));
  need(manifest.schema==="heptakernel.tcp6-rolling-clock-static-inputs.v1" &&
    manifest.input_count===10 && manifest.total_bytes===414961,"fixed complete manifest contract");
  same(manifest.inputs.map(v=>v.role),ROLES,"ten unique ordered roles");
  const self=readWhole(fileURLToPath(import.meta.url)); originals.push(self);
  need(self.receipt.sha256===o["--self-sha256"],"self SHA from frozen external recipe");
  const input={};
  for(const row of manifest.inputs) {
    need(row.relative_path==="inputs/"+row.role+".data","fixed ordinary input path");
    const f=readWhole(ROOT+"/"+row.relative_path); originals.push(f);
    checkID(f.raw,row,row.role); input[row.role]=text(f.raw);
  }
  need(originals.length===12 && manifest.inputs.reduce((n,r)=>n+r.bytes,0)===414961,
    "complete fixed original set");
  absent(o["--output"]); ancestors(o["--output"]);
  fs.mkdirSync(o["--output"],{mode:0o700}); output=o["--output"];
  const candidate=parseModule(input.candidate), parent=parseModule(input.parent),
    original=parseModule(input.original_provider), derivation=JSON.parse(input.derivation);
  const sourceRelations=derive(parent,candidate,original,derivation), typedSource=typed(candidate);
  need(typedSource.calls.length===189 && typedSource.phi.length===35 &&
    typedSource.changed.reduce((n,f)=>n+f.blocks,0)===26,"fixed call/phi/block inventory");
  same(typedSource.calls.map(c=>{
    const f=fnOf(candidate,c.caller), b=blockOf(f,c.block), op=b.ops.find(x=>x.name===c.value);
    return {caller:c.caller,offset_in_function:f.raw.indexOf(op.raw+"\n"),
      target:c.target,args:c.args,result_type:c.result,callee_effects:c.callee_effects,
      caller_effects_contain_callee:true};
  }),derivation.declared_call_relations,"all saved direct call relations");
  same(typedSource.phi.map(({function:f,source_line,target,args,expected_types})=>
    ({function:f,source_line,target,args,expected_types})),derivation.changed_function_phi_relations,
    "all saved changed-function phi relations");
  const policy=sourcePolicy(candidate,typedSource), contracts=metadata(input,candidate,typedSource),
    integers=integerChecks(), refusalControls=negativeControls(input.candidate), postreads=afterReads(originals);
  need(postreads.length===12 && postreads.every(r=>r.equal),"all twelve whole postreads identical");
  const report={schema:"heptakernel.tcp6-rolling-clock-static-result.v1",
    status:"FIXED_ROLLING_SOURCE_AND_INTEGER_STATIC_CHECKS_PASS",
    method:self.receipt,manifest:manifestFile.receipt,input_role_count:10,
    source_relations:sourceRelations,source_types:typedSource,source_policy:policy,
    contract_binding:contracts,integer_data:integers,negative_controls:refusalControls,
    complete_input_and_method_postreads:postreads,qualification:QUALIFICATION,
    requires_successful_external_terminal_and_complete_streams:true};
  const saved=writeFresh(output+"/rolling-clock-static.json",report);
  process.stdout.write(JSON.stringify({schema:report.schema,status:report.status,
    complete_functions:28,changed_functions:4,unchanged_functions:24,calls:189,changed_phi_edges:35,
    capacity_slot_pairs:integers.capacity_slot_pairs,representative_epoch_pairs:integers.representative_epoch_pairs,
    refusal_controls:refusalControls.length,complete_afterreads:postreads.length,
    report:{bytes:saved.bytes,sha256:saved.sha256,git_blob:saved.git_blob}})+"\n");
} catch(e) {
  const failure={schema:"heptakernel.tcp6-rolling-clock-static-failure.v1",status:"FAILED",
    error:String(e.stack||e),complete_available_postreads:afterReads(originals),
    qualification:QUALIFICATION,no_retry_authorized:true};
  if(output) try { writeFresh(output+"/failure.json",failure); }
  catch(retentionError) { process.stderr.write("Failure retention: "+String(retentionError.stack||retentionError)+"\n"); }
  process.stderr.write(JSON.stringify(failure)+"\n"); process.exitCode=1;
}
