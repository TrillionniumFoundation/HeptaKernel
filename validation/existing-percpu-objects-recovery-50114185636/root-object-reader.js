// SPDX-License-Identifier: GPL-2.0-only
// Pure byte inspection. This function never loads or executes an ELF.
function inspectOriginalViewsObjectData(bytes, exports, U) {
  const need = (ok, why) => { if (!ok) throw Error(why); };
  const get = (at, width) => {
    need(Number.isSafeInteger(at) && at >= 0 && at + width <= bytes.length, "read bounds");
    let n = 0n;
    for (let i = width - 1; i >= 0; --i) n = n * 256n + BigInt(bytes[at + i]);
    need(n <= BigInt(Number.MAX_SAFE_INTEGER), "integer range");
    return Number(n);
  };
  const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const eqSlice = (at, expected, why) => need(same(bytes.slice(at, at + expected.length), expected), why);
  const out = new Uint8Array(bytes.length);
  const put = (target, at, width, value) => {
    let n = BigInt(value);
    need(n >= 0n, "unsigned field");
    for (let i = 0; i < width; ++i) { target[at + i] = Number(n & 255n); n >>= 8n; }
    need(n === 0n, "field overflow");
  };
  const encode = s => U.utf8Data(s);
  const names = encode("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0");
  const strings = encode("\0" + exports.map(e => e.name + "\0").join(""));
  need(exports.length > 0 && exports.length <= 128 &&
       new Set(exports.map(e => e.name)).size === exports.length, "export set");
  need(exports.every(e => /^[A-Za-z_][A-Za-z_0-9]*$/.test(e.name) && e.name.length < 128 &&
       e.params.length <= 16 && e.params.every(t => Number.isInteger(t) && t > 0)), "export contract");
  need(bytes.length >= 576, "short object");
  const sectionAt = get(40, 8);
  need(sectionAt + 512 === bytes.length, "section table EOF");
  const textSize = get(sectionAt + 64 + 32, 8);
  need(textSize > 0 && 64 + textSize <= sectionAt, "text extent");
  const symAt = Math.ceil((64 + textSize) / 8) * 8;
  const symBytes = (2 + exports.length) * 24;
  const strAt = symAt + symBytes;
  const namesAt = strAt + strings.length;
  const relaAt = Math.ceil((namesAt + names.length) / 8) * 8;
  const metadataAt = relaAt;
  const metadataBytes = 32 + exports.length * 320;
  need(metadataAt + metadataBytes === sectionAt, "canonical layout extent");
  out.set([127, 69, 76, 70, 2, 1, 1], 0);
  for (const [at, width, value] of [[16,2,1],[18,2,62],[20,4,1],[40,8,sectionAt],
                                   [52,2,64],[58,2,64],[60,2,8],[62,2,4]]) put(out,at,width,value);
  const rows = [
    [0,0,0,0,0,0,0,0,0,0],
    [1,1,6,0,64,textSize,0,0,16,0],
    [7,2,0,0,symAt,symBytes,3,2,8,24],
    [15,3,0,0,strAt,strings.length,0,0,1,0],
    [23,3,0,0,namesAt,names.length,0,0,1,0],
    [33,1,0,0,namesAt+names.length,0,0,0,1,0],
    [49,4,0,0,relaAt,0,2,1,8,24],
    [60,1,0,0,metadataAt,metadataBytes,0,0,8,0]
  ];
  const fieldOffsets = [0,4,8,16,24,32,40,44,48,56];
  const widths = [4,4,8,8,8,8,4,4,8,8];
  rows.forEach((row,i) => row.forEach((v,j) => put(out,sectionAt+i*64+fieldOffsets[j],widths[j],v)));
  out.set(strings,strAt); out.set(names,namesAt);
  put(out,symAt+24+4,1,3); put(out,symAt+24+6,2,1);
  const metadata = new Uint8Array(metadataBytes);
  metadata.set(encode("HIALVW01"),0);
  put(metadata,8,8,1); put(metadata,16,8,exports.length); put(metadata,24,8,320);
  let nameAt = 1;
  const spans = [];
  exports.forEach((e,i) => {
    const sym = symAt + (i+2)*24;
    const value = get(sym+8,8), size = get(sym+16,8);
    need(size > 0 && value <= textSize && size <= textSize-value, "export span");
    put(out,sym,4,nameAt); put(out,sym+4,1,18); put(out,sym+6,2,1);
    put(out,sym+8,8,value); put(out,sym+16,8,size);
    const rec = 32+i*320;
    [2,e.name.length,e.params.length,e.result,e.effects].forEach((v,j)=>put(metadata,rec+j*8,8,v));
    e.params.forEach((v,j)=>put(metadata,rec+40+j*8,8,v));
    metadata.set(encode(e.name),rec+168);
    put(metadata,rec+296,8,i+2); put(metadata,rec+304,8,0); put(metadata,rec+312,8,1);
    spans.push({name:e.name,offset:value,bytes:size});
    nameAt += e.name.length+1;
  });
  const ordered = [...spans].sort((a,b)=>a.offset-b.offset);
  need(ordered.slice(1).every((s,i)=>ordered[i].offset+ordered[i].bytes <= s.offset), "overlapping exports");
  out.set(metadata,metadataAt);
  // Text is observed data. Copying it permits comparison of every other ELF byte;
  // it is not a claim that this reader proves the machine instructions correct.
  out.set(bytes.slice(64,64+textSize),64);
  need(same(out,bytes), "complete canonical ELF, symbols, strings, padding or metadata mismatch");
  return {
    object:U.identityData(bytes), text:U.identityData(bytes.slice(64,64+textSize)),
    metadata:U.identityData(metadata), export_spans:ordered,
    complete_ELF_header_sections_symbols_strings_padding_metadata:true,
    export_count:exports.length, imports:0, relocation_records:0,
    machine:"EM_X86_64",class:"ELF64",type:"ET_REL",data:"LSB",
    GNU_stack_flags:0, source_contract_effects:exports.map(e=>e.effects),
    actual_machine_execution:false, machine_instruction_equivalence_proved:false
  };
}
