// SPDX-License-Identifier: GPL-2.0-only
// Pure V8 data checker. Evaluating this trusted file returns a factory.
// It never compiles HIA/C, loads an object, imports a project module or accesses I/O.
(function makeLinuxNsTimePairSourceChecker() {
"use strict";
const HASH = (()=>{const utf8Data=s=>Uint8Array.from(encodeURIComponent(s).replace(/%([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16))),c=>c.charCodeAt(0));
const rotl=(x,n)=>(x<<n)|(x>>>(32-n)),rotr=(x,n)=>(x>>>n)|(x<<(32-n));
function padded(b){const p=new Uint8Array(Math.ceil((b.length+9)/64)*64);p.set(b);p[b.length]=128;const d=new DataView(p.buffer);d.setUint32(p.length-8,Math.floor(b.length/0x20000000),false);d.setUint32(p.length-4,(b.length*8)>>>0,false);return p;}
const hex=a=>Array.from(a,x=>(x>>>0).toString(16).padStart(8,"0")).join("");
function sha1(b){const p=padded(b),d=new DataView(p.buffer),h=new Uint32Array([0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0]),w=new Uint32Array(80);for(let at=0;at<p.length;at+=64){for(let i=0;i<16;i++)w[i]=d.getUint32(at+i*4,false);for(let i=16;i<80;i++)w[i]=rotl(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);let[a,c,e,f,g]=h;for(let i=0;i<80;i++){let z,k;if(i<20){z=(c&e)|(~c&f);k=0x5a827999;}else if(i<40){z=c^e^f;k=0x6ed9eba1;}else if(i<60){z=(c&e)|(c&f)|(e&f);k=0x8f1bbcdc;}else{z=c^e^f;k=0xca62c1d6;}const t=(rotl(a,5)+z+g+k+w[i])>>>0;g=f;f=e;e=rotl(c,30);c=a;a=t;}const v=[a,c,e,f,g];for(let i=0;i<5;i++)h[i]=(h[i]+v[i])>>>0;}return hex(h);}
const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(b){const p=padded(b),d=new DataView(p.buffer),h=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]),w=new Uint32Array(64);for(let at=0;at<p.length;at+=64){for(let i=0;i<16;i++)w[i]=d.getUint32(at+i*4,false);for(let i=16;i<64;i++){let a=w[i-15],b=w[i-2];w[i]=(w[i-16]+(rotr(a,7)^rotr(a,18)^(a>>>3))+w[i-7]+(rotr(b,17)^rotr(b,19)^(b>>>10)))>>>0;}let[a,b,c,e,f,g,i,j]=h;for(let n=0;n<64;n++){const t=(j+(rotr(f,6)^rotr(f,11)^rotr(f,25))+((f&g)^(~f&i))+K[n]+w[n])>>>0,u=((rotr(a,2)^rotr(a,13)^rotr(a,22))+((a&b)^(a&c)^(b&c)))>>>0;j=i;i=g;g=f;f=(e+t)>>>0;e=c;c=b;b=a;a=(t+u)>>>0;}const z=[a,b,c,e,f,g,i,j];for(let n=0;n<8;n++)h[n]=(h[n]+z[n])>>>0;}return hex(h);}
function identityData(b){b=Uint8Array.from(b);const prefix=utf8Data("blob "+b.length+"\0"),whole=new Uint8Array(prefix.length+b.length);whole.set(prefix);whole.set(b,prefix.length);return{bytes:b.length,sha256:sha256(b),git_blob:sha1(whole)};}
const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function encode64Data(b){let out="";for(let i=0;i<b.length;i+=3){const v=(b[i]<<16)|((b[i+1]||0)<<8)|(b[i+2]||0);out+=alphabet[(v>>>18)&63]+alphabet[(v>>>12)&63]+(i+1<b.length?alphabet[(v>>>6)&63]:"=")+(i+2<b.length?alphabet[v&63]:"=");}return out;}
function decode64Data(s){s=s.replace(/\s/g,"");if(s.length%4||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s))throw Error("Invalid base64");const out=[];for(let i=0;i<s.length;i+=4){const v=(alphabet.indexOf(s[i])<<18)|(alphabet.indexOf(s[i+1])<<12)|((s[i+2]==="="?0:alphabet.indexOf(s[i+2]))<<6)|(s[i+3]==="="?0:alphabet.indexOf(s[i+3]));out.push((v>>>16)&255);if(s[i+2]!=="=")out.push((v>>>8)&255);if(s[i+3]!=="=")out.push(v&255);}const b=Uint8Array.from(out);if(encode64Data(b)!==s)throw Error("Noncanonical base64");return b;}
return{identityData,utf8Data,encode64Data,decode64Data};})();

const LIMITS = Object.freeze({
  sourceBytes: 16384, sourceLines: 256, functions: 8, blocksPerFunction: 32,
  instructionsPerBlock: 64, arguments: 8, callDepth: 8, stepsPerCase: 512,
  cases: 60000, traceBytes: 16 * 1024 * 1024, maximumViewLength: 79,
  randomInputs: 8192, guardedSpecialInputs: 256, guardBytes: 32
});
const TYPE_BITS = Object.freeze({u8: 8, u32: 32, u64: 64, usize: 64});
const EXPORTS = Object.freeze([
  "native_linux_ns_to_timespec64",
  "native_linux_ns_to_kernel_old_timeval64"
]);
const U64 = 1n << 64n, MASK64 = U64 - 1n, SIGN64 = 1n << 63n;
const NS = 1000000000n, US = 1000000n;
function need(ok, reason) {
  if (!ok) throw new Error("ns-time-source-check: " + reason);
}
function sameKeys(object, names) {
  return object !== null && typeof object === "object" && !Array.isArray(object) &&
    Object.keys(object).sort().join("\0") === names.slice().sort().join("\0");
}
function ident(value) {
  need(typeof value === "string" && /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(value), "identifier");
  return value;
}
function list(text) {
  if (text === "") return [];
  const values = text.split(",");
  need(values.length <= LIMITS.arguments && values.every(x => x.length), "bounded argument list");
  return values;
}
function parameters(text) {
  const seen = new Set();
  return list(text).map(item => {
    const match = /^([A-Za-z_][A-Za-z0-9_]*):(mutbuf|usize|u64|u32|u8|bool)$/.exec(item);
    need(match && !seen.has(match[1]), "unique typed parameter");
    ident(match[1]); seen.add(match[1]);
    return {name: match[1], type: match[2]};
  });
}
function names(text) { return list(text).map(ident); }
function attrs(op, text) {
  if (op === "const") {
    const match = /^\{"value":(0|[1-9][0-9]{0,19})\}$/.exec(text);
    need(match, "complete lossless decimal const attribute");
    return {value: match[1]};
  }
  if (op === "call") {
    const match = /^\{"function":"([A-Za-z_][A-Za-z0-9_]*)"\}$/.exec(text);
    need(match, "complete private call attribute");
    return {function: ident(match[1])};
  }
  if (op === "int.cast") {
    need(text === '{"mode":"wrap"}', "explicit wrapping cast only");
    return {mode: "wrap"};
  }
  need(text === undefined, "no unmodeled instruction attributes");
  return {};
}
function parseInstruction(line) {
  let match;
  if ((match = /^  ret\(([A-Za-z_][A-Za-z0-9_]*)\)$/.exec(line)))
    return {kind: "ret", args: [ident(match[1])]};
  if ((match = /^  jump ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)$/.exec(line)))
    return {kind: "jump", target: ident(match[1]), args: names(match[2])};
  if ((match = /^  branch ([A-Za-z_][A-Za-z0-9_]*) ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\) ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)$/.exec(line)))
    return {kind: "branch", condition: ident(match[1]),
      yes: {target: ident(match[2]), args: names(match[3])},
      no: {target: ident(match[4]), args: names(match[5])}};
  match = /^  (?:(?:([A-Za-z_][A-Za-z0-9_]*):(usize|u64|u32|u8|bool))|(_)) = ([a-z][a-z0-9.]*)\(([^()]*)\)(?: (\{.*\}))?$/.exec(line);
  need(match, "whole instruction line, no ignored source");
  const op = match[4], allowed = new Set([
    "const", "call", "buffer.len", "buffer.store", "compare.ge", "compare.ne", "compare.lt",
    "bit.and", "bit.xor", "int.div.checked", "int.rem.checked",
    "int.sub.wrap", "int.add.wrap", "int.cast", "int.shr.checked"
  ]);
  need(allowed.has(op), "modeled opcode only");
  return {kind: "op", output: match[1] ? ident(match[1]) : "_",
    type: match[2] || "unit", op, args: names(match[5]), attrs: attrs(op, match[6])};
}
function parseProgram(source) {
  need(typeof source === "string" && source.length <= LIMITS.sourceBytes &&
    /^[\x09\x0a\x20-\x7e]*$/.test(source) && source.endsWith("\n"), "complete bounded ASCII HIA source");
  const lines = source.split("\n");
  need(lines.pop() === "" && lines.length <= LIMITS.sourceLines, "complete bounded source lines");
  need(lines[0] === "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf", "exact HIA profile");
  const exportsLine = /^exports\(([^()]*)\)$/.exec(lines[1]);
  need(exportsLine, "complete export declaration");
  const exports = names(exportsLine[1]);
  need(exports.length > 0 && new Set(exports).size === exports.length, "unique exports");
  const functions = new Map(); let fn = null, block = null;
  for (let index = 2; index < lines.length; index++) {
    const line = lines[index]; let match;
    if ((match = /^fn ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\) -> \((u32)\) effects\((write,trap)\) entry\(([A-Za-z_][A-Za-z0-9_]*)\)$/.exec(line))) {
      need(fn === null && functions.size < LIMITS.functions && !functions.has(match[1]), "distinct complete function");
      fn = {name: ident(match[1]), params: parameters(match[2]), result: match[3],
        effects: ["write", "trap"], entry: ident(match[5]), blocks: new Map()};
      functions.set(fn.name, fn); block = null; continue;
    }
    if ((match = /^block ([A-Za-z_][A-Za-z0-9_]*)\(([^()]*)\)$/.exec(line))) {
      need(fn && (!block || block.terminal) && fn.blocks.size < LIMITS.blocksPerFunction &&
        !fn.blocks.has(match[1]), "distinct terminated block");
      block = {name: ident(match[1]), params: parameters(match[2]), operations: [], terminal: null};
      fn.blocks.set(block.name, block); continue;
    }
    if (line === "end") {
      need(fn && block && block.terminal, "complete function end");
      fn = null; block = null; continue;
    }
    need(fn && block && !block.terminal && block.operations.length < LIMITS.instructionsPerBlock,
      "instruction inside open bounded block");
    const instruction = parseInstruction(line);
    if (instruction.kind === "op") block.operations.push(instruction);
    else block.terminal = instruction;
  }
  need(fn === null && block === null && functions.size > 0, "whole source consumed through all ends");
  const program = {exports, functions, sourceLines: lines.length};
  checkTypesAndGraph(program);
  return program;
}
function checkTypesAndGraph(program) {
  const calls = new Map();
  for (const name of program.exports) need(program.functions.has(name), "export has an actual definition");
  for (const fn of program.functions.values()) {
    const entry = fn.blocks.get(fn.entry);
    need(entry && entry.params.map(p => p.type).join(",") === fn.params.map(p => p.type).join(","),
      "entry function parameter types");
    const called = new Set(); calls.set(fn.name, called);
    const edges = new Map();
    for (const block of fn.blocks.values()) {
      const types = new Map(block.params.map(p => [p.name, p.type]));
      const type = name => { need(types.has(name), "defined local SSA operand"); return types.get(name); };
      const integer = name => Object.hasOwn(TYPE_BITS, type(name));
      const sameIntegerPair = op => {
        need(op.args.length === 2 && integer(op.args[0]) && type(op.args[0]) === type(op.args[1]),
          "same-width integer operands");
      };
      for (const op of block.operations) {
        need(op.output === "_" || !types.has(op.output), "unique local SSA destination");
        if (op.op === "const") {
          need(op.args.length === 0 && Object.hasOwn(TYPE_BITS, op.type), "typed integer constant");
          const value = BigInt(op.attrs.value);
          need(value >= 0n && value < (1n << BigInt(TYPE_BITS[op.type])), "exact constant width");
        } else if (op.op === "call") {
          const target = program.functions.get(op.attrs.function);
          need(target && target.result === op.type && op.args.length === target.params.length &&
            op.args.every((name, i) => type(name) === target.params[i].type), "complete typed private call");
          called.add(target.name);
        } else if (op.op === "buffer.len") {
          need(op.args.length === 1 && type(op.args[0]) === "mutbuf" && op.type === "usize", "typed view length");
        } else if (op.op === "buffer.store") {
          need(op.output === "_" && op.type === "unit" && op.args.length === 3 &&
            type(op.args[0]) === "mutbuf" && type(op.args[1]) === "usize" && type(op.args[2]) === "u8",
            "typed byte store");
        } else if (op.op.startsWith("compare.")) {
          sameIntegerPair(op); need(op.type === "bool", "boolean comparison result");
        } else if (op.op === "int.cast") {
          need(op.args.length === 1 && integer(op.args[0]) && Object.hasOwn(TYPE_BITS, op.type) &&
            op.attrs.mode === "wrap", "typed wrapping integer cast");
        } else {
          sameIntegerPair(op);
          need(op.type === type(op.args[0]), "same-width integer result");
        }
        if (op.output !== "_") types.set(op.output, op.type);
        else need(op.op === "buffer.store", "only byte stores are discarded");
      }
      const terminal = block.terminal; need(terminal, "exact terminal");
      const outgoing = [];
      function edge(target) {
        const next = fn.blocks.get(target.target);
        need(next && next.params.length === target.args.length &&
          target.args.every((name, i) => type(name) === next.params[i].type), "typed complete CFG edge");
        outgoing.push(target.target);
      }
      if (terminal.kind === "ret") need(type(terminal.args[0]) === fn.result, "typed return");
      else if (terminal.kind === "jump") edge(terminal);
      else {
        need(terminal.kind === "branch" && type(terminal.condition) === "bool", "typed conditional branch");
        edge(terminal.yes); edge(terminal.no);
      }
      edges.set(block.name, outgoing);
    }
    const reached = new Set(), pending = [fn.entry];
    while (pending.length) { const name = pending.pop(); if (reached.has(name)) continue;
      reached.add(name); pending.push(...edges.get(name)); }
    need(reached.size === fn.blocks.size, "all parsed blocks participate in CFG");
  }
  const active = new Set(), finished = new Set();
  function visit(name, depth) {
    need(depth <= LIMITS.callDepth && !active.has(name), "bounded nonrecursive private call graph");
    if (finished.has(name)) return;
    active.add(name); for (const target of calls.get(name)) visit(target, depth + 1);
    active.delete(name); finished.add(name);
  }
  for (const name of program.exports) visit(name, 1);
  need(finished.size === program.functions.size, "all parsed functions reachable from exports");
}

function validValue(type, value) {
  if (type === "bool") return typeof value === "boolean";
  if (Object.hasOwn(TYPE_BITS, type))
    return typeof value === "bigint" && value >= 0n && value < (1n << BigInt(TYPE_BITS[type]));
  if (type === "mutbuf")
    return value !== null && value.bytes instanceof Uint8Array &&
      Number.isSafeInteger(value.base) && value.base >= 0 &&
      Number.isSafeInteger(value.length) && value.length >= 0 && value.length <= LIMITS.maximumViewLength &&
      value.base + value.length <= value.bytes.length;
  return false;
}
function evaluate(program, name, bits, view) {
  need(program.exports.includes(name) && validValue("u64", bits) && validValue("mutbuf", view),
    "typed bounded source interpretation arguments");
  const context = {steps: 0, writes: [], blocks: new Map(), ops: new Map(), calls: 0};
  const tick = () => { need(++context.steps <= LIMITS.stepsPerCase, "per-case interpretation step cap"); };
  function execute(functionName, values, depth) {
    tick(); need(depth <= LIMITS.callDepth, "interpretation call-depth cap");
    const fn = program.functions.get(functionName);
    need(fn && fn.params.length === values.length &&
      values.every((value, i) => validValue(fn.params[i].type, value)), "typed function values");
    let block = fn.blocks.get(fn.entry), arguments_ = values;
    while (true) {
      tick();
      const key = fn.name + "/" + block.name;
      context.blocks.set(key, (context.blocks.get(key) || 0) + 1);
      need(block.params.length === arguments_.length &&
        arguments_.every((value, i) => validValue(block.params[i].type, value)), "typed block values");
      const environment = new Map(block.params.map((parameter, i) => [parameter.name, arguments_[i]]));
      const get = variable => { need(environment.has(variable), "runtime SSA definition"); return environment.get(variable); };
      for (const instruction of block.operations) {
        tick();
        context.ops.set(instruction.op, (context.ops.get(instruction.op) || 0) + 1);
        const operands = instruction.args.map(get); let value;
        const width = TYPE_BITS[instruction.type], mask = width ? (1n << BigInt(width)) - 1n : 0n;
        switch (instruction.op) {
          case "const": value = BigInt(instruction.attrs.value); break;
          case "call":
            context.calls++;
            value = execute(instruction.attrs.function, operands, depth + 1); break;
          case "buffer.len": value = BigInt(operands[0].length); break;
          case "buffer.store": {
            const buffer = operands[0], at = operands[1], byte = operands[2];
            need(at < BigInt(buffer.length) && byte >= 0n && byte <= 255n, "checked model byte store");
            const physical = buffer.base + Number(at);
            need(physical >= buffer.base && physical < buffer.base + buffer.length &&
              physical < buffer.bytes.length, "bounded physical data write");
            buffer.bytes[physical] = Number(byte);
            context.writes.push({view_index: Number(at), physical_index: physical, byte: Number(byte)});
            need(context.writes.length <= 32, "per-case data-write cap");
            break;
          }
          case "compare.ge": value = operands[0] >= operands[1]; break;
          case "compare.ne": value = operands[0] !== operands[1]; break;
          case "compare.lt": value = operands[0] < operands[1]; break;
          case "bit.and": value = operands[0] & operands[1]; break;
          case "bit.xor": value = operands[0] ^ operands[1]; break;
          case "int.div.checked":
            need(operands[1] !== 0n, "checked unsigned divisor");
            value = operands[0] / operands[1]; break;
          case "int.rem.checked":
            need(operands[1] !== 0n, "checked unsigned remainder divisor");
            value = operands[0] % operands[1]; break;
          case "int.add.wrap": value = (operands[0] + operands[1]) & mask; break;
          case "int.sub.wrap": value = (operands[0] - operands[1]) & mask; break;
          case "int.cast": value = operands[0] & mask; break;
          case "int.shr.checked":
            need(operands[1] < BigInt(width), "checked unsigned shift count");
            value = operands[0] >> operands[1]; break;
          default: throw new Error("unmodeled runtime opcode");
        }
        if (instruction.output !== "_") {
          need(validValue(instruction.type, value), "typed instruction result");
          environment.set(instruction.output, value);
        }
      }
      tick();
      const terminal = block.terminal;
      if (terminal.kind === "ret") {
        const result = get(terminal.args[0]); need(validValue(fn.result, result), "typed u32 result");
        return result;
      }
      const edge = terminal.kind === "jump" ? terminal : get(terminal.condition) ? terminal.yes : terminal.no;
      arguments_ = edge.args.map(get); block = fn.blocks.get(edge.target);
    }
  }
  const status = execute(name, [view, bits], 1);
  return {status, steps: context.steps, writes: context.writes, privateCalls: context.calls,
    blocks: Object.fromEntries(context.blocks), opcodes: Object.fromEntries(context.ops)};
}
function floorDivision(numerator, denominator) {
  need(denominator > 0n, "positive mathematical denominator");
  let quotient = numerator / denominator, remainder = numerator % denominator;
  if (remainder < 0n) { quotient -= 1n; remainder += denominator; }
  need(remainder >= 0n && remainder < denominator &&
    quotient * denominator + remainder === numerator, "independent Euclidean division invariant");
  return {quotient, remainder};
}
function oracle(operation, bits) {
  const signed = BigInt.asIntN(64, bits);
  if (operation === 0) {
    const pair = floorDivision(signed, NS);
    return {seconds: pair.quotient, subseconds: pair.remainder};
  }
  need(operation === 1, "oracle operation");
  // Independent route: floor the entire signed input to microseconds first.
  const microseconds = floorDivision(signed, 1000n).quotient;
  const pair = floorDivision(microseconds, US);
  return {seconds: pair.quotient, subseconds: pair.remainder};
}
function expectedAllocation(operation, bits, before, base, length) {
  const expected = before.slice();
  if (length < 16) return {status: 2n, bytes: expected, pair: null};
  const pair = oracle(operation, bits), data = new DataView(expected.buffer, expected.byteOffset, expected.byteLength);
  // Built-in signed/unsigned LE serialization is independent of the HIA byte loop.
  data.setBigInt64(base, pair.seconds, true);
  data.setBigUint64(base + 8, pair.subseconds, true);
  return {status: 0n, bytes: expected, pair};
}

function makeAllocation(sequence, bits, length) {
  const bytes = new Uint8Array(LIMITS.guardBytes * 2 + length);
  let seed = Number((bits ^ (bits >> 32n)) & 0xffffffffn) ^ sequence;
  for (let i = 0; i < bytes.length; i++) {
    seed = (Math.imul(seed ^ (seed >>> 16), 1664525) + 1013904223 + i) | 0;
    bytes[i] = (seed >>> ((i & 3) * 8)) & 255;
  }
  return bytes;
}
function compareCase(program, operation, bits, length, sequence) {
  const before = makeAllocation(sequence, bits, length), bytes = before.slice(), base = LIMITS.guardBytes;
  const expected = expectedAllocation(operation, bits, before, base, length);
  const observed = evaluate(program, EXPORTS[operation], bits, {bytes, base, length});
  need(observed.status === expected.status, "oracle status equality");
  need(bytes.length === expected.bytes.length && bytes.every((byte, i) => byte === expected.bytes[i]),
    "complete allocation including both canaries and every extra view byte");
  need(observed.privateCalls === 1 && observed.writes.length === (length < 16 ? 0 : 16),
    "one private call and exactly bounded output writes");
  if (length >= 16) {
    const decoded = new DataView(bytes.buffer);
    need(decoded.getBigInt64(base, true) === expected.pair.seconds &&
      decoded.getBigUint64(base + 8, true) === expected.pair.subseconds, "independently decoded pair equality");
    const indices = observed.writes.map(row => row.view_index).sort((a, b) => a - b);
    need(indices.length === 16 && indices.every((value, i) => value === i), "each output byte written exactly once");
  }
  return {observed, bytes, expected};
}
function inputWords() {
  const values = new Map();
  function addSigned(value, kind) {
    if (value < -SIGN64 || value >= SIGN64) return;
    const word = BigInt.asUintN(64, value), key = word.toString(16).padStart(16, "0");
    if (!values.has(key)) values.set(key, {bits: word, kind});
  }
  const targeted = [
    -SIGN64, -SIGN64 + 1n, -SIGN64 + 999n, -SIGN64 + 1000n,
    SIGN64 - 1n, SIGN64 - 2n, SIGN64 - 1000n,
    -1000000001n, -1000000000n, -999999999n, -1001n, -1000n, -999n,
    -1n, 0n, 1n, 999n, 1000n, 1001n, 999999999n, 1000000000n, 1000000001n
  ];
  for (const value of targeted) addSigned(value, "explicit_extrema_and_units");
  const seconds = [-9223372036n, -2147483648n, -2147483647n, -65536n, -1n, 0n,
    1n, 65536n, 2147483647n, 2147483648n, 9223372036n];
  for (const sec of seconds)
    for (const offset of [-1001n, -1000n, -999n, -1n, 0n, 1n, 999n, 1000n, 1001n, NS - 1n])
      addSigned(sec * NS + offset, "second_and_microsecond_boundary");
  for (let bit = 0n; bit < 64n; bit++)
    for (const sign of [-1n, 1n])
      for (const offset of [-1n, 0n, 1n])
        addSigned(sign * (1n << bit) + offset, "signed_power_of_two_boundary");
  for (let value = -2048n; value <= 2048n; value++) addSigned(value, "exhaustive_small_interval");
  let state = 0x1c5f93a7e26804bdn;
  const initial = state;
  for (let i = 0; i < LIMITS.randomInputs; i++) {
    state = (state + 0x9e3779b97f4a7c15n) & MASK64;
    let word = state;
    word = ((word ^ (word >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
    word = ((word ^ (word >> 27n)) * 0x94d049bb133111ebn) & MASK64;
    word ^= word >> 31n;
    addSigned(BigInt.asIntN(64, word), "full_width_splitmix64");
  }
  return {values: [...values.values()], rng: {algorithm: "SplitMix64", seed: initial.toString(16).padStart(16, "0"),
    final_state: state.toString(16).padStart(16, "0"), generated: LIMITS.randomInputs}};
}

function expectedMetadata(program) {
  need(program.exports.join(",") === EXPORTS.join(",") &&
    [...program.functions.keys()].join(",") === [...EXPORTS, "linux_ns_to_time_pair"].join(","),
    "fixed export and private function order");
  const bytes = new Uint8Array(32 + EXPORTS.length * 320), data = new DataView(bytes.buffer);
  bytes.set(HASH.utf8Data("HIALVW01"), 0);
  const put = (at, value) => data.setBigUint64(at, BigInt(value), true);
  put(8, 1); put(16, EXPORTS.length); put(24, 320);
  const records = [];
  for (let index = 0; index < EXPORTS.length; index++) {
    const name = EXPORTS[index], fn = program.functions.get(name);
    need(fn.params.map(p => p.type).join(",") === "mutbuf,u64" &&
      fn.result === "u32" && fn.effects.join(",") === "write,trap", "expected export type/effects");
    const at = 32 + index * 320, nameBytes = HASH.utf8Data(name);
    put(at, 2); put(at + 8, nameBytes.length); put(at + 16, 2);
    put(at + 24, 3); put(at + 32, 12); put(at + 40, 7); put(at + 48, 1);
    bytes.set(nameBytes, at + 168);
    put(at + 296, index + 2); put(at + 304, 0); put(at + 312, 1);
    records.push({kind: 2, name, parameters: [7, 1], result: 3, effects: 12,
      register_words: 3, symbol: index + 2, calls: 0, contract: 1});
  }
  return {bytes, records, identity: HASH.identityData(bytes),
    hex: Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("")};
}
function programDescription(program) {
  const functions = [], opcodes = new Set(), constants = [], calls = [];
  let blocks = 0, operations = 0;
  for (const fn of program.functions.values()) {
    const local = [];
    for (const block of fn.blocks.values()) {
      blocks++;
      local.push({name: block.name, parameters: block.params, operations: block.operations.length,
        terminal: block.terminal.kind});
      for (const op of block.operations) {
        operations++; opcodes.add(op.op);
        if (op.op === "const") constants.push({function: fn.name, block: block.name, name: op.output,
          type: op.type, exact_decimal: op.attrs.value});
        if (op.op === "call") calls.push({function: fn.name, block: block.name, target: op.attrs.function});
      }
    }
    functions.push({name: fn.name, parameters: fn.params, result: fn.result, effects: fn.effects,
      entry: fn.entry, blocks: local});
  }
  need(calls.length === 2 && calls.every(row => row.target === "linux_ns_to_time_pair"),
    "two source private calls, no imported calls");
  const sign = constants.find(row => row.name === "sign_mask"), all = constants.find(row => row.name === "all_bits");
  need(sign && sign.exact_decimal === "9223372036854775808" &&
    BigInt(sign.exact_decimal) === SIGN64 && all && all.exact_decimal === "18446744073709551615" &&
    BigInt(all.exact_decimal) === MASK64, "exact full-width decimal literals");
  return {source_lines: program.sourceLines, function_count: functions.length, block_count: blocks,
    operation_count: operations, functions, opcodes: [...opcodes].sort(), constants, private_calls: calls,
    full_source_consumed: true, full_typed_CFG_checked: true, external_imports: 0,
    numeric_attributes_through_Number: false};
}

function expectFailure(name, action) {
  let failure = null;
  try { action(); } catch (error) { failure = String(error.message || error); }
  need(failure !== null, "negative control was incorrectly accepted: " + name);
  return {name, status: "EXPECTED_REJECTION", diagnostic: failure.slice(0, 240)};
}
function negativeControls(source) {
  const edits = [
    ["unknown_opcode", "bit.xor", "bit.or"],
    ["unknown_SSA_operand", "bit.and(s_bits,sign_mask)", "bit.and(s_bits,missing_operand)"],
    ["wrong_edge_arity", "short_view()", "short_view(output)"],
    ["out_of_width_const", "all_bits:u64", "all_bits:u8"],
    ["duplicate_attribute", '{"value":1000}', '{"value":1000,"value":1000}'],
    ["nondecimal_numeric_syntax", '{"value":1000}', '{"value":1e3}']
  ];
  const rejected = edits.map(([name, before, after]) => {
    need(source.includes(before), "negative selector exists");
    return expectFailure(name, () => parseProgram(source.replace(before, after)));
  });
  rejected.push(expectFailure("trailing_unparsed_source", () => parseProgram(source + "garbage\n")));
  rejected.push(expectFailure("missing_final_end", () => parseProgram(source.replace(/end\n$/, ""))));
  const semantic = [
    {name: "negative_normalization_off_by_one", before: '{"value":999999999}', after: '{"value":999999998}',
      operation: 0, bits: MASK64, length: 16},
    {name: "negative_all_bits_precision_change", before: '{"value":18446744073709551615}',
      after: '{"value":18446744073709551614}', operation: 0, bits: MASK64, length: 16},
    {name: "wrong_microsecond_scale", before: '{"value":1000}', after: '{"value":1}',
      operation: 1, bits: 1001n, length: 16},
    {name: "short_view_one_byte_too_small", before: '{"value":16}', after: '{"value":15}',
      operation: 0, bits: 0n, length: 15},
    {name: "wrong_byte_shift_semantics", before: "int.shr.checked", after: "int.div.checked",
      operation: 0, bits: 1234567890123456789n, length: 16},
    {name: "nonprogressing_output_loop", before: "output_byte(w_output,next_seconds,next_subseconds,next_at)",
      after: "output_byte(w_output,w_seconds,w_subseconds,w_at)", operation: 0, bits: 123456789n, length: 79}
  ];
  for (const control of semantic) {
    need(source.includes(control.before), "semantic negative selector exists");
    const changed = parseProgram(source.replace(control.before, control.after));
    rejected.push(expectFailure(control.name, () =>
      compareCase(changed, control.operation, control.bits, control.length, 12345)));
  }
  return rejected;
}

function runDataCases(program) {
  const generated = inputWords(), corpus = generated.values;
  const guarded = [...corpus.slice(0, LIMITS.guardedSpecialInputs / 2),
    ...corpus.slice(-LIMITS.guardedSpecialInputs / 2)];
  need(guarded.length === LIMITS.guardedSpecialInputs &&
    new Set(guarded.map(item => item.bits.toString())).size === guarded.length, "distinct guarded corpus");
  const trace = new Uint8Array(LIMITS.traceBytes), traceView = new DataView(trace.buffer);
  let sequence = 0, used = 0, steps = 0, maximumSteps = 0, fullBytes = 0, writes = 0;
  const categories = {}, statuses = {"0": 0, "2": 0}, lengths = {}, blockCoverage = {}, opcodeCoverage = {};
  const samples = [], sampleWords = new Set([-SIGN64, -1001n, -1000n, -1n, 0n, 1n, NS + 1n, SIGN64 - 1n]
    .map(value => BigInt.asUintN(64, value).toString()));
  function one(item, operation, length, group) {
    need(sequence < LIMITS.cases && Number.isSafeInteger(length) && length >= 0 &&
      length <= LIMITS.maximumViewLength, "bounded complete case family");
    const result = compareCase(program, operation, item.bits, length, sequence);
    const frameBytes = 24 + result.bytes.length;
    need(used + frameBytes <= trace.length, "bounded full allocation result transcript");
    traceView.setUint32(used, sequence, true);
    traceView.setUint8(used + 4, operation); traceView.setUint8(used + 5, length);
    traceView.setUint16(used + 6, result.bytes.length, true);
    traceView.setBigUint64(used + 8, item.bits, true);
    traceView.setUint32(used + 16, Number(result.observed.status), true);
    traceView.setUint32(used + 20, frameBytes, true);
    trace.set(result.bytes, used + 24); used += frameBytes;
    categories[group] = (categories[group] || 0) + 1;
    statuses[result.observed.status.toString()]++;
    lengths[length] = (lengths[length] || 0) + 1;
    steps += result.observed.steps; maximumSteps = Math.max(maximumSteps, result.observed.steps);
    fullBytes += result.bytes.length; writes += result.observed.writes.length;
    for (const [key, value] of Object.entries(result.observed.blocks))
      blockCoverage[key] = (blockCoverage[key] || 0) + value;
    for (const [key, value] of Object.entries(result.observed.opcodes))
      opcodeCoverage[key] = (opcodeCoverage[key] || 0) + value;
    if (length === 16 && sampleWords.has(item.bits.toString()))
      samples.push({operation: EXPORTS[operation], signed_nanoseconds: BigInt.asIntN(64, item.bits).toString(),
        bits: item.bits.toString(16).padStart(16, "0"), status: Number(result.observed.status),
        seconds: result.expected.pair.seconds.toString(), subseconds: result.expected.pair.subseconds.toString(),
        encoded_pair_hex: Array.from(result.bytes.slice(32, 48), value => value.toString(16).padStart(2, "0")).join("")});
    sequence++;
  }
  for (const item of corpus) for (let operation = 0; operation < 2; operation++) one(item, operation, 16, item.kind);
  for (const item of guarded) for (let operation = 0; operation < 2; operation++) {
    for (let length = 0; length < 16; length++) one(item, operation, length, "all_short_lengths");
    for (const length of [17, 24, 31, 32, 63, 64, 79]) one(item, operation, length, "extra_bytes_and_canaries");
  }
  const allBlocks = [...program.functions.values()].flatMap(fn =>
    [...fn.blocks.keys()].map(name => fn.name + "/" + name));
  need(allBlocks.every(name => blockCoverage[name] > 0) && samples.length === 16,
    "every parsed block reached and explicit boundary samples present");
  const corpusKinds = {};
  for (const item of corpus) corpusKinds[item.kind] = (corpusKinds[item.kind] || 0) + 1;
  return {cases: sequence, unique_input_words: corpus.length, input_kinds: corpusKinds,
    case_groups: categories, result_counts: statuses, view_lengths: lengths, guarded_words: guarded.length,
    whole_allocation_comparisons: sequence, whole_allocation_bytes_compared: fullBytes,
    prefix_canary_bytes: 32, suffix_canary_bytes: 32, additional_view_bytes_compared: true,
    stores: writes, interpreter_steps: steps, maximum_steps_per_case: maximumSteps,
    block_coverage: blockCoverage, opcode_coverage: opcodeCoverage, all_parsed_blocks_reached: true,
    result_transcript: HASH.identityData(trace.subarray(0, used)), RNG: generated.rng, samples,
    full_64bit_domain_exhaustively_enumerated: false};
}

const INPUTS = Object.freeze({
  hia: {bytes: 3657, sha256: "eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969",
    git_blob: "e43b9d61a39a7d3c27772270493eeedefb920d49"},
  linux_time_c: {bytes: 27895, sha256: "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e",
    git_blob: "079ab34f61db66f9c71eb1ac59c7ee54f40d2839"},
  linux_time64_h: {bytes: 4793, sha256: "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
    git_blob: "9934331c7b86b7fb981c7aec0494ac2f5e72977e"},
  linux_vdso_time64_h: {bytes: 426, sha256: "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    git_blob: "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"},
  linux_time_types_h: {bytes: 1292, sha256: "45f5bd4a2412fe6c1f1415a1e00e8521ad45f37117ab7dd1e9fafd7f922b224a",
    git_blob: "03a0d8aaadca59152e84f4b461759846423b898a"}
});
function inputIdentities(inputs) {
  need(sameKeys(inputs, Object.keys(INPUTS)), "complete fixed input set");
  const observed = {};
  for (const [role, pin] of Object.entries(INPUTS)) {
    need(typeof inputs[role] === "string", "whole text input");
    const identity = HASH.identityData(HASH.utf8Data(inputs[role]));
    need(identity.bytes === pin.bytes && identity.sha256 === pin.sha256 && identity.git_blob === pin.git_blob,
      "whole fixed source identity: " + role);
    observed[role] = identity;
  }
  return observed;
}
function upstreamFunctions(inputs) {
  const matches = [
    ["ns_to_timespec64", /^struct timespec64 ns_to_timespec64\(s64 nsec\)\n\{[\s\S]*?^\}/gm],
    ["ns_to_kernel_old_timeval", /^struct __kernel_old_timeval ns_to_kernel_old_timeval\(s64 nsec\)\n\{[\s\S]*?^\}/gm]
  ];
  const functions = {};
  for (const [name, expression] of matches) {
    const bodies = [...inputs.linux_time_c.matchAll(expression)];
    need(bodies.length === 1, "one complete original function definition");
    functions[name] = {identity: HASH.identityData(HASH.utf8Data(bodies[0][0])),
      whole_original_function_text_selected: true, compiled_or_executed: false};
  }
  need(/#define NSEC_PER_SEC\s+1000000000L/.test(inputs.linux_vdso_time64_h) &&
    /#define NSEC_PER_USEC\s+1000L/.test(inputs.linux_vdso_time64_h) &&
    /#define USEC_PER_SEC\s+1000000L/.test(inputs.linux_vdso_time64_h), "original time unit constants");
  need(/struct timespec64 \{\n\ttime64_t\ttv_sec;[\s\S]*?\n\tlong\t\ttv_nsec;/.test(inputs.linux_time64_h) &&
    /struct __kernel_old_timeval \{\n\t__kernel_long_t tv_sec;\n\t__kernel_long_t tv_usec;\n\};/.test(inputs.linux_time_types_h),
    "original two-field time declarations; LP64 remains an explicit model assumption");
  return {repository: "gregkh/linux", commit: "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    functions, LP64_layout_assumption: true, C_compilation_or_execution: false,
    identity_scope: "Literal original function segments, not independent published Git objects"};
}

function verify(inputs) {
  const empty = HASH.identityData(new Uint8Array());
  need(empty.sha256 === "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" &&
    empty.git_blob === "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", "hash known values");
  const identities = inputIdentities(inputs), upstream = upstreamFunctions(inputs);
  const program = parseProgram(inputs.hia), description = programDescription(program);
  const metadata = expectedMetadata(program);
  const controls = negativeControls(inputs.hia);
  const sourceCases = runDataCases(program);
  return {
    schema: "heptakernel.linux-ns-time-pair-source-data-check.v1",
    status: "HIA_SOURCE_INTERPRETATION_AND_INTEGER_ORACLE_PASS",
    scope: {
      complete_HIA_subset_source_interpreted: true, HIA_source_interpretations: sourceCases.cases,
      independent_Euclidean_oracle: true, entire_allocation_compared: true,
      signed_64_input_bits_and_LP64_model: true, expected_metadata_only: true,
      compiler_invocations: 0, C_compilations: 0, HIA_compilations: 0,
      native_subject_invocations: 0, gate_invocations: 0, guest_invocations: 0,
      process_owner_or_unknown_task_resumed: false, runtime_qualified: false,
      actual_object_or_metadata_observed: false, native_component_catalog_changed: false,
      gate_catalog_changed: false, kernel_default_changed: false
    },
    limits: LIMITS, inputs: identities, upstream, parsed_program: description,
    negative_controls: controls, data_cases: sourceCases,
    expected_metadata: {status: "EXPECTED_FROM_SOURCE_NOT_COMPILER_OUTPUT",
      identity: metadata.identity, records: metadata.records, hex: metadata.hex},
    remaining: [
      "This finite data run is not exhaustive enumeration of all 2^64 inputs.",
      "The all-input mathematical argument is documented separately from measured cases.",
      "HIA primitive modeling is not a proof of compiler lowering or native ABI behavior.",
      "No real object, linked image, metadata, native gate, guest, or default kernel admission was observed."
    ]
  };
}
return Object.freeze({verify, parseProgram, evaluate, expectedMetadata, limits: LIMITS});
});
