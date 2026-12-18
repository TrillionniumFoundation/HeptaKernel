/* SPDX-License-Identifier: GPL-2.0-only
 * Pure ELF data review; never loads or executes an image.
 * Link order: ether-crc.o, crc32.o, bitrev.o. Null nativeValues reviews only
 * the original objects and their typed import/relocation relationship.
 */
function verifyEtherCRCLinkedBytes(etherValues, crc32Values, bitrevValues, nativeValues, identityData) {
  function need(ok, message) { if (!ok) throw Error(message); }
  function same(a, b) { return a.length === b.length && a.every((v, i) => v === b[i]); }
  function elf(values, type) {
    need(values && Number.isSafeInteger(values.length) && values.length >= 64 &&
      values.length <= 8 * 1024 * 1024, "ELF input size");
    need(Array.from(values).every(v => Number.isInteger(v) && v >= 0 && v <= 255), "ELF input octets");
    const b = Uint8Array.from(values), d = new DataView(b.buffer);
    function bounds(p, n) {
      need(Number.isSafeInteger(p) && Number.isSafeInteger(n) && p >= 0 && n >= 0 &&
        p <= b.length && n <= b.length - p, "ELF byte bounds");
    }
    const u16 = p => { bounds(p, 2); return d.getUint16(p, true); };
    const u32 = p => { bounds(p, 4); return d.getUint32(p, true); };
    const u64 = p => { bounds(p, 8); const n = Number(d.getBigUint64(p, true)); need(Number.isSafeInteger(n), "ELF exact u64"); return n; };
    const i64 = p => { bounds(p, 8); const n = Number(d.getBigInt64(p, true)); need(Number.isSafeInteger(n), "ELF exact i64"); return n; };
    need(same(b.slice(0, 7), [127,69,76,70,2,1,1]) && u16(16) === type &&
      u16(18) === 62 && u32(20) === 1 && u16(52) === 64 && u16(58) === 64, "ELF64LE x86-64 header");
    const shoff = u64(40), count = u16(60), namesIndex = u16(62), sections = [];
    need(count > 0 && namesIndex < count, "ELF section counts"); bounds(shoff, count * 64);
    for (let index = 0; index < count; ++index) {
      const p = shoff + index * 64;
      const row = {index, nameOffset:u32(p), type:u32(p+4), flags:u64(p+8), address:u64(p+16),
        offset:u64(p+24), bytes:u64(p+32), link:u32(p+40), info:u32(p+44), align:u64(p+48), stride:u64(p+56)};
      if (row.type !== 8) bounds(row.offset, row.bytes);
      sections.push(row);
    }
    function string(section, offset) {
      need(section && section.type === 3 && Number.isInteger(offset) && offset >= 0 && offset < section.bytes, "ELF string offset");
      let out = "", end = offset;
      while (end < section.bytes && b[section.offset + end]) {
        out += String.fromCharCode(b[section.offset + end]); ++end;
      }
      need(end < section.bytes, "ELF terminated string"); return out;
    }
    const named = new Map();
    for (const section of sections) {
      section.name = string(sections[namesIndex], section.nameOffset);
      need(!named.has(section.name), "ELF unique section names"); named.set(section.name, section);
    }
    const table = named.get(".symtab"), symbols = [], globals = new Map();
    need(table && table.type === 2 && table.stride === 24 && table.bytes % 24 === 0 &&
      table.link < count, "ELF complete symbol table");
    for (let index = 0; index < table.bytes / 24; ++index) {
      const p = table.offset + index * 24;
      const symbol = {index, name:string(sections[table.link],u32(p)), info:b[p+4], other:b[p+5],
        section:u16(p+6), value:u64(p+8), bytes:u64(p+16)};
      symbols.push(symbol);
      if (symbol.name && (symbol.info >> 4) === 1) {
        need(!globals.has(symbol.name), "ELF unique global symbol"); globals.set(symbol.name, symbol);
      }
    }
    return {b, sections, named, symbols, globals, table, bounds, u16, u32, u64, i64};
  }
  const def = (name, parameters, effects, kind=2, calls=0) => ({name, parameters, result:3, effects, kind, calls, contract:1});
  const modules = [
    {name:"ether", elf:elf(etherValues,1), records:[
      def("native_linux_ether_crc",[6],10), def("native_linux_ether_crc_le",[6],10),
      def("native_linux_crc32_le",[3,6],10,1,2), def("native_linux_bitrev32",[3],8,1,1)]},
    {name:"crc32", elf:elf(crc32Values,1), records:[
      def("native_linux_crc32_le",[3,6],10), def("native_linux_crc32_be",[3,6],10), def("native_linux_crc32c",[3,6],10)]},
    {name:"bitrev", elf:elf(bitrevValues,1), records:[
      def("native_linux_bitrev8",[3],8), def("native_linux_bitrev16",[3],8), def("native_linux_bitrev32",[3],8)]}
  ];
  const providers = new Map(), calls = [], moduleReports = [];
  for (const module of modules) {
    const o = module.elf, text = o.named.get(".text"), metadata = o.named.get(".hia.abi");
    const expectedNames = ["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"];
    need(same(o.sections.map(s=>s.name), expectedNames), "original canonical section names/order");
    need(text.type === 1 && text.flags === 6 && text.address === 0 && text.bytes > 0, "original text");
    need(metadata.type === 1 && metadata.flags === 0 && metadata.address === 0 &&
      metadata.align === 8 && metadata.bytes === 32 + 320 * module.records.length, "original metadata dimensions");
    need(o.symbols.length === 2 + module.records.length && o.table.info === 2, "original symbol count");
    const expected = new Uint8Array(metadata.bytes), view = new DataView(expected.buffer);
    const put = (offset, value) => view.setBigUint64(offset, BigInt(value), true);
    expected.set(Array.from("HIALVW01", c=>c.charCodeAt(0))); put(8,1); put(16,module.records.length); put(24,320);
    const spans = [];
    for (let index = 0; index < module.records.length; ++index) {
      const record = module.records[index], symbol = o.symbols[index + 2], p = 32 + index * 320;
      need(symbol.name === record.name && symbol.info === 18 && symbol.other === 0 &&
        symbol.section === (record.kind === 2 ? text.index : 0), "original typed symbol binding");
      if (record.kind === 2) {
        need(symbol.bytes > 0 && symbol.value <= text.bytes && symbol.bytes <= text.bytes - symbol.value, "original export extent");
        need(!providers.has(record.name), "one exact provider per export");
        providers.set(record.name,{module,record,symbol}); spans.push([symbol.value,symbol.value+symbol.bytes]);
      } else need(symbol.value === 0 && symbol.bytes === 0, "undefined import zero extent");
      put(p,record.kind); put(p+8,record.name.length); put(p+16,record.parameters.length);
      put(p+24,record.result); put(p+32,record.effects);
      record.parameters.forEach((v,i)=>put(p+40+8*i,v));
      expected.set(Array.from(record.name,c=>c.charCodeAt(0)),p+168);
      put(p+296,index+2); put(p+304,record.calls); put(p+312,record.contract);
    }
    spans.sort((a,b)=>a[0]-b[0]); need(spans.every((v,i)=>!i||spans[i-1][1]<=v[0]),"original export nonoverlap");
    module.metadata = o.b.slice(metadata.offset,metadata.offset+metadata.bytes);
    need(same(module.metadata,expected),"entire independently reconstructed typed metadata");
    module.text = text; module.originalText = o.b.slice(text.offset,text.offset+text.bytes);
    const rela = o.named.get(".rela.text");
    need(rela.type === 4 && rela.stride === 24 && rela.bytes % 24 === 0 &&
      rela.link === o.table.index && rela.info === text.index,"original CALL relocation section");
    need(o.sections.every(s=>(s.type!==4&&s.type!==9)||s===rela||s.bytes===0),"no other original relocation section");
    module.calls = [];
    const occupied = new Set();
    for (let at=0; at<rela.bytes; at+=24) {
      const p = rela.offset+at, offset=o.u64(p), info=o.u64(p+8), type=info % 4294967296,
        symbolIndex=Math.floor(info/4294967296), addend=o.i64(p+16), symbol=o.symbols[symbolIndex];
      need(type===4 && addend===-4 && symbol && symbol.section===0 && symbol.info===18 &&
        offset>=1 && offset<=text.bytes-4 && module.originalText[offset-1]===0xe8,"exact external CALL/PLT32 form");
      need(module.records.some(r=>r.kind===1&&r.name===symbol.name),"relocation targets a declared import");
      for(let i=0;i<4;++i) {
        need(!occupied.has(offset+i)&&module.originalText[offset+i]===0,"nonoverlapping zero CALL displacement");
        occupied.add(offset+i);
      }
      const call={module:module.name,offset,symbol:symbol.name,symbol_index:symbolIndex,type,addend};
      module.calls.push(call); calls.push(call);
    }
    for(const record of module.records)
      if(record.kind===1)need(module.calls.filter(c=>c.symbol===record.name).length===record.calls,"exact typed call-site count");
    need(module.calls.length===(module.name==="ether"?3:0),"exact original relocation count");
    moduleReports.push({name:module.name,object:identityData(o.b),text:identityData(module.originalText),
      metadata:identityData(module.metadata),exports:module.records.filter(r=>r.kind===2).map(r=>r.name),
      imports:module.records.filter(r=>r.kind===1).map(r=>r.name),external_calls:module.calls.length});
  }
  need(providers.size===8&&calls.length===3,"complete eight-export composition");
  for(const module of modules)for(const record of module.records)if(record.kind===1) {
    const provider=providers.get(record.name);
    need(provider && provider.module!==module && same(record.parameters,provider.record.parameters) &&
      record.result===provider.record.result && record.effects===provider.record.effects &&
      record.contract===provider.record.contract,"exact import/provider contract");
  }
  const result={schema:"heptakernel.ether-crc-three-object-linked-byte-review.v1",
    status:"THREE_ORIGINAL_OBJECTS_AND_TYPED_CALLS_PASS_NATIVE_PENDING",objects:moduleReports,
    typed_import_bindings:2,original_external_calls:calls,metadata_headers:3,metadata_records:10,
    expected_metadata_bytes:3296,new_subject_calls:0};
  if(nativeValues===null)return result;
  const n=elf(nativeValues,2),nt=n.named.get(".text"),nm=n.named.get(".hia.abi");
  need(nt&&nt.type===1&&(nt.flags&7)===6&&nm&&nm.type===1&&nm.flags===0&&nm.bytes===3296,"linked text and metadata sections");
  const programs=[],phoff=n.u64(32),phnum=n.u16(56),phsize=n.u16(54);
  need(phsize===56&&phnum>0,"linked program header size");n.bounds(phoff,phnum*phsize);
  for(let i=0;i<phnum;++i){const p=phoff+i*phsize;programs.push({type:n.u32(p),flags:n.u32(p+4),
    offset:n.u64(p+8),address:n.u64(p+16),filesz:n.u64(p+32),memsz:n.u64(p+40)});}
  const stack=programs.filter(p=>p.type===0x6474e551);
  need(stack.length===1&&(stack[0].flags&1)===0,"one nonexecutable stack declaration");
  const placements=[];
  for(const module of modules) {
    const bases=[],exports=[];
    for(const record of module.records)if(record.kind===2) {
      const a=module.elf.globals.get(record.name),z=n.globals.get(record.name);
      need(a&&z&&z.info===18&&z.other===0&&z.section===nt.index&&z.bytes===a.bytes,"linked exact export binding");
      bases.push(z.value-a.value);exports.push({name:record.name,address:z.value,bytes:z.bytes,object_offset:a.value});
    }
    need(bases.every(v=>v===bases[0]),"one placement for whole original object");
    const base=bases[0],start=nt.offset+base-nt.address,end=base+module.text.bytes;
    need(Number.isSafeInteger(end)&&start>=nt.offset&&start<=nt.offset+nt.bytes&&module.text.bytes<=nt.offset+nt.bytes-start,"whole linked object text extent");
    const loads=programs.filter(p=>p.type===1&&base>=p.address&&end<=p.address+p.filesz&&
      start===p.offset+base-p.address);
    need(loads.length===1&&(loads[0].flags&7)===5,"whole HIA text in read-execute nonwrite load segment");
    module.base=base;module.linkedStart=start;
    placements.push({module:module.name,address:base,end,file_offset:start,exports});
  }
  const sorted=[...placements].sort((a,b)=>a.address-b.address);
  need(sorted.every((v,i)=>!i||sorted[i-1].end<=v.address),"whole HIA object placements nonoverlapping");
  const resolved=[];
  for(const module of modules) {
    const expected=module.originalText.slice();
    for(const call of module.calls) {
      const provider=providers.get(call.symbol),S=provider.module.base+provider.symbol.value,
        A=call.addend,P=module.base+call.offset,value=S+A-P;
      need(Number.isSafeInteger(value)&&value>=-2147483648&&value<=2147483647,"signed PC32 displacement range");
      new DataView(expected.buffer).setInt32(call.offset,value,true);
      resolved.push({...call,provider:provider.module.name,S,A,P,value,
        expected_little_endian:Array.from(expected.slice(call.offset,call.offset+4))});
    }
    const linked=n.b.slice(module.linkedStart,module.linkedStart+module.text.bytes);
    need(same(linked,expected),"all original text bytes including exact S+A-P relocations");
    module.linkedText=identityData(linked);
  }
  const concatenated=new Uint8Array(3296);let used=0;
  for(const module of modules){concatenated.set(module.metadata,used);used+=module.metadata.length;}
  need(used===3296&&same(n.b.slice(nm.offset,nm.offset+nm.bytes),concatenated),"complete three-header metadata concatenation in fixed link order");
  const dynamicWriteExtents=[];
  for(const section of n.sections)if((section.type===4||section.type===9)&&section.bytes) {
    const stride=section.type===4?24:16;
    need(section.stride===stride&&section.bytes%stride===0,"linked relocation shape");
    for(let offset=0;offset<section.bytes;offset+=stride) {
      const p=section.offset+offset,target=n.u64(p),info=n.u64(p+8),
        type=info%4294967296,symbolIndex=Math.floor(info/4294967296);
      let width;
      if(type===0)width=0;
      else if([1,6,7,8,37].includes(type))width=8;
      else if([2,4,10,11].includes(type))width=4;
      else if(type===5) {
        const table=n.sections[section.link];
        need(table&&(table.type===2||table.type===11)&&table.stride===24&&
          table.bytes%24===0&&symbolIndex>0&&symbolIndex<table.bytes/24,"COPY symbol table");
        width=n.u64(table.offset+symbolIndex*24+16);
        need(width>0,"COPY nonempty symbol size");
      } else throw Error("unsupported native relocation write width: "+type);
      const end=target+width;
      need(Number.isSafeInteger(end)&&end>=target,"native relocation write extent");
      need(placements.every(span=>width===0||end<=span.address||target>=span.end),
        "entire runtime relocation write disjoint from HIA text");
      dynamicWriteExtents.push({section:section.name,type,symbol_index:symbolIndex,target,width,end});
    }
  }
  return {...result,status:"COMPLETE_THREE_OBJECT_LINKED_TEXT_METADATA_AND_RELOCATIONS_PASS",
    native:identityData(n.b),placements,resolved_external_calls:resolved,
    linked_HIA_text:modules.map(m=>({module:m.name,...m.linkedText})),
    complete_metadata:identityData(concatenated),nonexecutable_stack:true,
    all_HIA_load_segments_read_execute_nonwrite:true,native_relocation_write_extents_checked:dynamicWriteExtents.length,
    native_relocation_write_extents:dynamicWriteExtents};
}
