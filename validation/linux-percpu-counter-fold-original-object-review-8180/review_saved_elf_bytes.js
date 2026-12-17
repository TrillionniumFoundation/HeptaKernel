/* Independent saved ELF data reader. No imports, process, HIA parser, instruction execution, or loader. */
function reviewSavedELF(bytes, specification, hashBytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const demand = (v, s) => { if (!v) throw Error("saved ELF: " + s); };
  const view = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const range = (p, n) => { demand(Number.isSafeInteger(p) && Number.isSafeInteger(n) && p >= 0 && n >= 0 && p <= b.length && n <= b.length - p, "range"); };
  const u16 = p => { range(p, 2); return view.getUint16(p, true); };
  const u32 = p => { range(p, 4); return view.getUint32(p, true); };
  const u64b = p => { range(p, 8); return view.getBigUint64(p, true); };
  const u64 = p => { const n = u64b(p); demand(n <= BigInt(Number.MAX_SAFE_INTEGER), "integer cannot be represented exactly"); return Number(n); };
  const ascii = text => { demand([...text].every(c => c.charCodeAt(0) < 128), "ASCII"); return Uint8Array.from([...text].map(c => c.charCodeAt(0))); };
  const equalBytes = (left, right, why) => { demand(left.length === right.length, why + " length"); for (let i = 0; i < left.length; i++) demand(left[i] === right[i], why + " at byte " + i); };
  const equalArray = (left, right, why) => demand(JSON.stringify(left) === JSON.stringify(right), why);
  const cut = (p, n) => { range(p, n); return b.slice(p, p+n); };
  const align8 = n => Math.ceil(n / 8) * 8;
  demand(b.length >= 64, "header");
  equalBytes(cut(0, 16), Uint8Array.from([127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0]), "ELF identification");
  equalArray([u16(16),u16(18),u32(20),u64(24),u64(32),u32(48),u16(52),u16(54),u16(56),u16(58),u16(60),u16(62)], [1,62,1,0,0,0,64,0,0,64,8,4], "ELF64 LE x86-64 ET_REL header and no program headers");
  const shoff = u64(40);
  demand(shoff + 8*64 === b.length, "complete section table and EOF");
  const sections = [];
  for (let i=0;i<8;i++) {
    const at=shoff+i*64;
    sections.push([u32(at),u32(at+4),u64(at+8),u64(at+16),u64(at+24),u64(at+32),u32(at+40),u32(at+44),u64(at+48),u64(at+56)]);
  }
  const textBytes=sections[1][5], records=specification.records;
  demand(records.length > 0 && records.every((r,i)=>r.symbol_index===i+2), "ordered metadata record/symbol mapping");
  const symbolNames=records.map(r=>r.name);
  demand(new Set(symbolNames).size===symbolNames.length, "unique named symbols");
  const symbolStrings=ascii("\0"+symbolNames.join("\0")+"\0");
  const sectionNames=ascii("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"+specification.metadata_section+"\0");
  const symAt=align8(64+textBytes), symBytes=(records.length+2)*24;
  const strAt=symAt+symBytes, namesAt=strAt+symbolStrings.length;
  const relaAt=align8(namesAt+sectionNames.length), relaBytes=specification.external_source_calls_in_text_order.length*24;
  const metaAt=relaAt+relaBytes, metaBytes=32+records.length*320;
  demand(metaBytes===specification.metadata_bytes && metaAt+metaBytes===shoff, "ABI size, section location and end");
  const expectedSections = [
    [0,0,0,0,0,0,0,0,0,0],
    [1,1,6,0,64,textBytes,0,0,16,0],
    [7,2,0,0,symAt,symBytes,3,2,8,24],
    [15,3,0,0,strAt,symbolStrings.length,0,0,1,0],
    [23,3,0,0,namesAt,sectionNames.length,0,0,1,0],
    [33,1,0,0,namesAt+sectionNames.length,0,0,0,1,0],
    [49,4,0,0,relaAt,relaBytes,2,1,8,24],
    [60,1,0,0,metaAt,metaBytes,0,0,8,0]
  ];
  equalArray(sections,expectedSections,"all eight section rows");
  equalBytes(cut(strAt,symbolStrings.length),symbolStrings,"complete .strtab");
  equalBytes(cut(namesAt,sectionNames.length),sectionNames,"complete .shstrtab");
  demand(cut(64+textBytes,symAt-64-textBytes).every(x=>x===0),"post-text padding");
  demand(cut(namesAt+sectionNames.length,relaAt-namesAt-sectionNames.length).every(x=>x===0),"post-name padding");
  equalBytes(cut(symAt,24),new Uint8Array(24),"null symbol");
  const sectionSymbol=new Uint8Array(24),ss=new DataView(sectionSymbol.buffer);ss.setUint8(4,3);ss.setUint16(6,1,true);
  equalBytes(cut(symAt+24,24),sectionSymbol,"local .text section symbol");
  const symbols=[],exports=[],imports=[];let nameOffset=1,priorEnd=-1;
  for (const record of records) {
    const p=symAt+record.symbol_index*24;
    const actual={index:record.symbol_index,name:record.name,name_offset:u32(p),info:b[p+4],other:b[p+5],section:u16(p+6),value:u64(p+8),size:u64(p+16)};
    equalArray([actual.name_offset,actual.info,actual.other,actual.section],[nameOffset,18,0,record.kind===2?1:0],"symbol role "+record.name);
    nameOffset+=record.name.length+1;
    demand(record.kind===1 || record.kind===2,"metadata symbol kind");
    demand(record.parameters.length<=6 && record.parameters.reduce((s,t)=>s+([6,7].includes(t)?2:1),0)<=6,"qualified public argument word count");
    demand(record.parameters.every(x=>[1,3,6,7].includes(x)) && [1,3].includes(record.result),"fixed source public scalar/view types");
    demand(record.effects>=0 && (record.effects & ~30)===0 && record.contract===specification.contract,"unchanged effects and contract");
    if(record.kind===2){
      demand(actual.size>0 && actual.value<=textBytes && actual.size<=textBytes-actual.value && actual.value>=priorEnd,"ordered, nonoverlapping public wrapper span");
      priorEnd=actual.value+actual.size;exports.push(actual);
      demand(record.calls===0,"export call metadata");
    } else {
      demand(actual.value===0 && actual.size===0,"undefined import zero value/size");
      if(record.effects & 16)demand(record.name==="native_disk_init_anon_publish"||record.name==="native_disk_init_anon_zero","fixed privileged import roles");
      imports.push(actual);
    }
    symbols.push(actual);
  }
  const text=cut(64,textBytes),relocations=[],used=new Set(),counts={};
  for(let i=0;i<relaBytes/24;i++){
    const p=relaAt+24*i,offset=u64(p),info=u64b(p+8),addend=view.getBigInt64(p+16,true);
    const type=Number(info & 0xffffffffn),symbolIndex=Number(info>>32n),symbol=symbols.find(s=>s.index===symbolIndex);
    demand(type===4 && addend===-4n && symbol && symbol.section===0,"fixed PLT32 import relocation");
    demand(offset>=1 && offset<=textBytes && 4<=textBytes-offset && text[offset-1]===0xe8 && text.slice(offset,offset+4).every(x=>x===0),"direct E8 zero operand");
    demand(!used.has(offset),"unique relocation operand");used.add(offset);
    demand(i===0||offset>relocations[i-1].offset,"strict source-order relocation positions");
    demand(symbol.name===specification.external_source_calls_in_text_order[i],"source-order external CALL name");
    counts[symbol.name]=(counts[symbol.name]||0)+1;
    relocations.push({offset,type,symbol_index:symbolIndex,name:symbol.name,addend:-4,opcode_offset:offset-1,opcode:232,operand_bytes:[0,0,0,0]});
  }
  for(const r of records)if(r.kind===1)demand((counts[r.name]||0)===r.calls,"complete import call count "+r.name);
  /* Reconstruct every non-text byte from the original frozen ABI layout.
     .text is opaque data copied verbatim, not decoded/executed. Export positions
     are original ELF observations checked against the original compiler receipt. */
  const expected=new Uint8Array(b.length),ev=new DataView(expected.buffer);
  const put=(p,data)=>expected.set(data,p);
  const w16=(p,n)=>ev.setUint16(p,n,true);
  const w32=(p,n)=>ev.setUint32(p,n,true);
  const w64=(p,n)=>ev.setBigUint64(p,BigInt(n),true);
  put(0,Uint8Array.from([127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0]));
  w16(16,1);w16(18,62);w32(20,1);w64(40,shoff);w16(52,64);w16(58,64);w16(60,8);w16(62,4);
  put(64,text);put(strAt,symbolStrings);put(namesAt,sectionNames);put(symAt+24,sectionSymbol);
  for(const s of symbols){const p=symAt+s.index*24;w32(p,s.name_offset);expected[p+4]=18;w16(p+6,s.section);w64(p+8,s.value);w64(p+16,s.size);}
  for(let i=0;i<relocations.length;i++){const x=relocations[i],p=relaAt+i*24;w64(p,x.offset);w64(p+8,(BigInt(x.symbol_index)<<32n)|4n);w64(p+16,(1n<<64n)-4n);}
  put(metaAt,ascii(specification.magic));w64(metaAt+8,1);w64(metaAt+16,records.length);w64(metaAt+24,320);
  for(let i=0;i<records.length;i++){
    const r=records[i],p=metaAt+32+320*i;
    demand(r.name.length<=128&&r.parameters.length<=16,"metadata capacity");
    [r.kind,r.name.length,r.parameters.length,r.result,r.effects].forEach((v,j)=>w64(p+j*8,v));
    r.parameters.forEach((v,j)=>w64(p+40+j*8,v));put(p+168,ascii(r.name));
    w64(p+296,r.symbol_index);w64(p+304,r.calls);w64(p+312,r.contract);
  }
  for(let i=0;i<expectedSections.length;i++){
    const s=expectedSections[i],p=shoff+i*64;
    w32(p,s[0]);w32(p+4,s[1]);w64(p+8,s[2]);w64(p+16,s[3]);w64(p+24,s[4]);w64(p+32,s[5]);w32(p+40,s[6]);w32(p+44,s[7]);w64(p+48,s[8]);w64(p+56,s[9]);
  }
  equalBytes(expected,b,"entire ELF reconstruction with unchanged opaque text");
  const sectionLabels=["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",specification.metadata_section];
  return {
    object:hashBytes(b),header:{class:64,endianness:"little",type:1,machine:62,entry:0,program_headers:0,section_count:8,section_table_offset:shoff,section_table_bytes:512,EOF:b.length},
    whole_object_bytes_accounted:true,whole_object_reconstruction_equal:true,
    non_text_bytes_reconstructed:b.length-textBytes,opaque_text_not_executed:true,
    text:hashBytes(text),metadata:hashBytes(cut(metaAt,metaBytes)),
    sections:expectedSections.map((s,i)=>({name:sectionLabels[i],name_offset:s[0],type:s[1],flags:s[2],address:s[3],offset:s[4],bytes:s[5],link:s[6],info:s[7],alignment:s[8],entry_bytes:s[9],content:hashBytes(cut(s[4],s[5]))})),
    symbols,export_spans:exports.map(s=>({name:s.name,offset:s.value,bytes:s.size})),imports:imports.map(s=>s.name),
    complete_metadata_records:records,complete_relocations:relocations,relocation_count:relocations.length,
    complete_source_external_call_order_equal:true,unmodified_contract:specification.contract,
    unknown_sections:false,unaccounted_tail:false,unused_parameter_and_name_padding_zero:true,
    native_execution:false,linking:false,stack_analysis:false,machine_semantics_equivalence_claimed:false
  };
}
return reviewSavedELF;
