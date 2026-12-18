/* Byte-only ELF64 adapter for saved original graph evidence.
 * Specifications: e507c47313b0340b23f1e13441841117abb503e2 data_object/linked_image
 * and 63f85384b3175342ee32e2003afee36ad24f670e parse_elf/actual_relocations.
 * No filesystem, imports, process, Python AST, HIA parser, instruction dispatcher,
 * numeric source model, dynamic loader, or native entry. Original .text is data.
 * The caller supplies the existing complete-byte identity function.
 */
function originalGraphELFByteReaders(hashBytes) {
  const need = (ok, why) => { if (!ok) throw Error("original graph ELF data: " + why); };
  const bytesEqual = (a, b, why) => {
    need(a.length === b.length, why + " length");
    for (let i = 0; i < a.length; i++) need(a[i] === b[i], why + " byte " + i);
  };
  const numberExact = (value, why) => {
    need(value >= 0n && value <= BigInt(Number.MAX_SAFE_INTEGER), why + " exact bounded integer");
    return Number(value);
  };
  const stringAt = (table, offset) => {
    need(Number.isSafeInteger(offset) && offset >= 0 && offset < table.length, "string offset");
    let result = "";
    for (let at = offset; at < table.length; at++) {
      const value = table[at];
      if (value === 0) return result;
      need(value < 128, "ASCII symbol/section name");
      result += String.fromCharCode(value);
    }
    throw Error("original graph ELF data: unterminated string");
  };
  const PROFILES = {
    ".hia.abi": ["HIALVW01", 1],
    ".hia.vabi": ["HIAVMW01", 3],
    ".hia.uabi": ["HIAUVW01", 4],
    ".hia.aabi": ["HIAACW01", 5]
  };
  function parse(raw) {
    const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const range = (at, length, why) => need(Number.isSafeInteger(at) && Number.isSafeInteger(length) &&
      at >= 0 && length >= 0 && at <= bytes.length && length <= bytes.length - at, why);
    const u16 = at => { range(at, 2, "u16 bounds"); return view.getUint16(at, true); };
    const u32 = at => { range(at, 4, "u32 bounds"); return view.getUint32(at, true); };
    const u64b = at => { range(at, 8, "u64 bounds"); return view.getBigUint64(at, true); };
    const u64 = at => numberExact(u64b(at), "ELF u64 field");
    const i64 = at => { range(at, 8, "i64 bounds"); return view.getBigInt64(at, true); };
    const slice = (at, length) => { range(at, length, "file extent"); return bytes.slice(at, at + length); };
    range(0, 64, "complete ELF header");
    bytesEqual(slice(0, 16), Uint8Array.from([127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0]), "ELF identification");
    const header = [slice(0,16),u16(16),u16(18),u32(20),u64(24),u64(32),u64(40),u32(48),
      u16(52),u16(54),u16(56),u16(58),u16(60),u16(62)];
    need(header[2] === 62 && header[3] === 1 && header[8] === 64 && header[11] === 64,
      "ELF64 little-endian x86-64");
    const count = header[12], at = header[6];
    need(count > 0 && at <= bytes.length && count <= Math.floor((bytes.length-at)/64) &&
      header[13] < count, "section table bounds");
    const rows = [];
    for (let i = 0; i < count; i++) {
      const p = at + i * 64;
      rows.push([u32(p),u32(p+4),u64(p+8),u64(p+16),u64(p+24),u64(p+32),
        u32(p+40),u32(p+44),u64(p+48),u64(p+56)]);
    }
    /* The old actual-graph reader accounts for all section file bytes; no
       writable allocation or image mapping is performed for any section. */
    const sectionData = row => slice(row[4], row[5]);
    const names = sectionData(rows[header[13]]);
    const sections = Object.create(null);
    for (let i = 0; i < count; i++) {
      const row = rows[i], name = stringAt(names, row[0]);
      need(!Object.hasOwn(sections, name), "unique section name");
      sections[name] = {index:i,row,data:sectionData(row),type:row[1],flags:row[2],address:row[3],
        offset:row[4],size:row[5],link:row[6],info:row[7],alignment:row[8],stride:row[9]};
    }
    const symbolTables = Object.create(null);
    for (const [name, section] of Object.entries(sections)) {
      const row = section.row;
      if (row[1] !== 2 && row[1] !== 11) continue;
      need(row[9] === 24 && row[5] % 24 === 0 && row[6] < count, "complete symbol table fields");
      const strings = sectionData(rows[row[6]]), records = [];
      for (let off = 0; off < row[5]; off += 24) {
        const p = row[4] + off;
        records.push({name:stringAt(strings,u32(p)),info:bytes[p+4],other:bytes[p+5],
          section:u16(p+6),value:u64(p+8),size:u64(p+16)});
      }
      symbolTables[name] = records;
    }
    return {bytes,header,rows,sections,symbolTables,u16,u32,u64,u64b,i64,slice};
  }
  function relocationRecords(elf) {
    const text = elf.sections[".text"].data;
    const table = elf.sections[".symtab"], symbols = elf.symbolTables[".symtab"];
    need(table && symbols, "original symbol table");
    const result = [], offsets = new Set();
    for (const [name, section] of Object.entries(elf.sections)) {
      const row = section.row;
      if (row[1] !== 4 && row[1] !== 9) continue;
      need(name === ".rela.text" && row[1] === 4 && row[9] === 24 && row[5] % 24 === 0,
        "only complete RELA.text");
      need(row[6] === table.index && row[7] === elf.sections[".text"].index, "relocation tables");
      for (let off = 0; off < row[5]; off += 24) {
        const p = row[4] + off, offset = elf.u64(p), info = elf.u64b(p+8), addend = elf.i64(p+16);
        const index = numberExact(info >> 32n,"relocation symbol"), kind = Number(info & 0xffffffffn);
        need(index > 0 && index < symbols.length && kind === 4 && addend === -4n, "PLT32 external CALL");
        const symbol = symbols[index];
        need(symbol.section === 0 && symbol.value === 0 && symbol.size === 0 && symbol.info === 18,
          "undefined imported function");
        need(offset > 0 && offset <= text.length-4 && text[offset-1] === 232 &&
          text.slice(offset,offset+4).every(x=>x===0), "zero E8 CALL operand");
        need(!offsets.has(offset), "unique relocation operand");
        offsets.add(offset);
        result.push({offset,name:symbol.name,addend:-4});
      }
    }
    return result;
  }
  function objectRecord(raw) {
    const elf = parse(raw), h = elf.header;
    need(h[1] === 1 && h[2] === 62 && h[3] === 1 && h[4] === 0 && h[5] === 0 &&
      h[7] === 0 && h[8] === 64 && h[9] === 0 && h[10] === 0 && h[11] === 64,
      "original relocatable header");
    need((h[12] === 6 || h[12] === 8) && h[6]+h[12]*64 === elf.bytes.length, "complete original section table");
    need(elf.sections[".text"] && elf.sections[".text"].flags === 6, "original text flags");
    const text = elf.sections[".text"].data, records = elf.symbolTables[".symtab"];
    need(records, "original symbol table");
    const named = Object.create(null);
    for (const record of records) if (record.name) {
      need(!Object.hasOwn(named,record.name), "unique named object symbol");
      named[record.name] = record;
    }
    const exports = Object.create(null);
    for (const [name, record] of Object.entries(named)) {
      if (record.section !== 0 && (record.info >> 4) === 1) exports[name] = record;
    }
    need(Object.keys(exports).length > 0 && Object.values(exports).every(s=>s.section===1 && s.info===18),
      "global function definitions");
    const relocations = relocationRecords(elf);
    const metadataNames = Object.keys(elf.sections).filter(name=>name.startsWith(".hia."));
    need(metadataNames.length <= 1 && metadataNames.every(name=>Object.hasOwn(PROFILES,name)), "fixed four profiles");
    const imports = Object.create(null), metadataExports = Object.create(null);
    if (metadataNames.length) {
      const name = metadataNames[0], section = elf.sections[name], content = section.data;
      const [magic, contract] = PROFILES[name];
      need(content.length >= 32, "complete metadata header");
      bytesEqual(content.slice(0,8),Uint8Array.from([...magic].map(c=>c.charCodeAt(0))),"metadata magic");
      const at = section.offset, version = elf.u64(at+8), count = elf.u64(at+16), stride = elf.u64(at+24);
      need(version === 1 && stride === 320 && count <= Math.floor((content.length-32)/320) &&
        content.length === 32+count*stride, "complete metadata extent");
      for (let i = 0; i < count; i++) {
        const p = at + 32 + i*320;
        const kind = elf.u64(p), length = elf.u64(p+8), arity = elf.u64(p+16),
          result = elf.u64(p+24), effects = elf.u64(p+32);
        const parameters = Array.from({length:16},(_,j)=>elf.u64(p+40+8*j));
        const index = elf.u64(p+296), calls = elf.u64(p+304), tag = elf.u64(p+312);
        need((kind===1||kind===2) && length>0 && length<128 && arity<=16 && tag===contract, "metadata record shape");
        need(parameters.slice(arity).every(x=>x===0) && parameters.slice(0,arity).every(x=>[1,6,7].includes(x)) &&
          [1,3].includes(result) && [10,14,30].includes(effects), "original metadata types");
        need(parameters.slice(0,arity).reduce((n,t)=>n+([6,7].includes(t)?2:1),0)<=6, "six register words");
        const nameBytes = elf.slice(p+168,length);
        need(nameBytes.every(x=>x<128),"ASCII metadata name");
        const symbolName = Array.from(nameBytes,x=>String.fromCharCode(x)).join("");
        need(elf.slice(p+168+length,128-length).every(x=>x===0), "metadata name padding");
        need(index>=2 && index<records.length,"metadata symbol index");
        const symbol=records[index];
        need(symbol.name===symbolName && symbol.info===18 && symbol.other===0,"metadata symbol binding");
        need(!Object.hasOwn(imports,symbolName) && !Object.hasOwn(metadataExports,symbolName),"unique metadata names");
        if(kind===1) {
          need(symbol.section===0 && symbol.value===0 && symbol.size===0 &&
            calls===relocations.filter(x=>x.name===symbolName).length,"all imported calls");
        } else {
          need(symbol.section===elf.sections[".text"].index && calls===0 && symbol.size>0 &&
            symbol.value<=text.length && symbol.size<=text.length-symbol.value,"export extent");
        }
        const record={parameters:parameters.slice(0,arity),result,effects,calls,contract:tag,symbol:index};
        (kind===1?imports:metadataExports)[symbolName]=record;
      }
      const sorted = value => [...value].sort().join("\n");
      need(sorted(Object.keys(imports))===sorted(Object.entries(named).filter(([,x])=>x.section===0).map(([name])=>name)),
        "full undefined metadata set");
      need(sorted(Object.keys(metadataExports))===sorted(Object.keys(exports)),"full export metadata set");
    } else {
      need(relocations.length===0 && !Object.values(named).some(x=>x.section===0),"terminal object without imports");
    }
    return {
      record:{identity:hashBytes(elf.bytes),text:hashBytes(text),exports,
        metadata:{section:metadataNames.length?metadataNames[0]:null,imports,exports:metadataExports,relocations}},
      parsed:elf
    };
  }
  function linkedImage(raw) {
    const elf=parse(raw),h=elf.header;
    need(h[1]===3 && h[2]===62 && h[3]===1 && h[4]===0,"analysis ET_DYN entry zero");
    need(h[8]===64 && h[9]===56 && h[11]===64 && h[6]+h[12]*64===elf.bytes.length,"complete image tables");
    const tables=Object.create(null);
    for(const name of [".symtab",".dynsym"]) {
      need(elf.symbolTables[name],"both original symbol tables");
      const named=Object.create(null);
      for(const symbol of elf.symbolTables[name]) if(symbol.name) {
        need(!Object.hasOwn(named,symbol.name),"unique linked named symbol");
        named[symbol.name]=symbol;
      }
      tables[name]=named;
    }
    need(h[5]<=elf.bytes.length && h[10]<=Math.floor((elf.bytes.length-h[5])/h[9]),"program table bounds");
    const programs=[];
    for(let i=0;i<h[10];i++) {
      const p=h[5]+i*h[9];
      const row=[elf.u32(p),elf.u32(p+4),elf.u64(p+8),elf.u64(p+16),elf.u64(p+24),
        elf.u64(p+32),elf.u64(p+40),elf.u64(p+48)];
      need(row[2]<=elf.bytes.length && row[5]<=elf.bytes.length-row[2] && row[5]<=row[6],"program file/memory ranges");
      programs.push(row);
    }
    const stacks=programs.filter(p=>p[0]===0x6474e551);
    need(stacks.length===1 && (stacks[0][1]&1)===0,"one nonexecutable GNU stack");
    need(!programs.some(p=>p[0]===3),"no interpreter segment");
    for(const section of Object.values(elf.sections)) {
      need(![4,9].includes(section.type)||section.size===0,"no unresolved relocation sections");
      need(![14,15,16].includes(section.type)||section.size===0,"no initialization arrays");
      need(!(section.flags&4)||section===elf.sections[".text"],"only original linked text executable");
    }
    const ds=elf.sections[".dynamic"];
    need(ds && ds.size%16===0,"complete dynamic entries");
    const dynamic=[];
    for(let off=0;off<ds.size;off+=16) {
      const at=ds.offset+off,tag=elf.i64(at),value=elf.u64(at+8);
      need(tag>=BigInt(Number.MIN_SAFE_INTEGER)&&tag<=BigInt(Number.MAX_SAFE_INTEGER),"exact dynamic tag");
      dynamic.push([Number(tag),value]);
    }
    need(!dynamic.some(([tag,value])=>[1,7,8,9,12,13,17,18,19,23,25,26,27,28,32,33].includes(tag)&&value!==0),
      "no needed library, runtime relocation, or entry hook");
    return {parsed:elf,tables,programs,dynamic};
  }
  return {parse,relocationRecords,objectRecord,linkedImage,profiles:PROFILES,bytesEqual};
}
return originalGraphELFByteReaders;
