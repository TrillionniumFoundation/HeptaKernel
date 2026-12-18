function reviewLastBitWholeELF(m,api) {
 const {ELF,identity,utf8}=api;
 function need(x,s){if(!x)throw Error(s);}
 function order(x){if(Array.isArray(x))return x.map(order);if(x&&typeof x==="object")return Object.fromEntries(Object.keys(x).sort().map(k=>[k,order(x[k])]));return x;}
 function eq(a,b,s){need(JSON.stringify(order(a))===JSON.stringify(order(b)),s);}
 function eqid(a,b,s){for(const k of ["bytes","sha256","git_blob"])need(a[k]===b[k],s+" "+k);}
 const R=JSON.parse(m.report), object=ELF.objectRecord(m.object),P=object.parsed,O=object.record;
 eqid(O.identity,R.object,"whole object");
 const hex=m.metadata.trim();need(hex.length===1344&&/^[a-f0-9]+$/.test(hex),"complete metadata hex");
 const expected=Uint8Array.from(hex.match(/../g).map(x=>parseInt(x,16)));
 ELF.bytesEqual(P.sections[".hia.abi"].data,expected,"whole672 metadata");
 need(Object.keys(O.exports).length===2&&Object.keys(O.metadata.imports).length===0&&O.metadata.relocations.length===0,"2 exports/0 imports/0 external CALLs");
 eqid(O.text,R.canonical_object.text,"whole text");eqid(identity(expected),R.canonical_object.metadata,"whole metadata");
 const names=utf8("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0"),strings=utf8("\0_find_last_bit\0find_last_bit\0");
 const t=P.sections[".text"].size,sy=(64+t+7)&~7,st=sy+96,ns=st+strings.length,re=(ns+names.length+7)&~7,end=re+672;
 eq(P.header.slice(1),[1,62,1,0,0,end,0,64,0,0,64,8,4],"canonical header");need(P.bytes.length===end+512,"canonical EOF");
 eq(P.rows,[[0,0,0,0,0,0,0,0,0,0],[1,1,6,0,64,t,0,0,16,0],[7,2,0,0,sy,96,3,2,8,24],[15,3,0,0,st,strings.length,0,0,1,0],[23,3,0,0,ns,names.length,0,0,1,0],[33,1,0,0,ns+names.length,0,0,0,1,0],[49,4,0,0,re,0,2,1,8,24],[60,1,0,0,re,672,0,0,8,0]],"all canonical sections");
 need(P.bytes.slice(64+t,sy).every(x=>x===0)&&P.bytes.slice(ns+names.length,re).every(x=>x===0),"all padding zero");
 ELF.bytesEqual(P.bytes.slice(st,ns),strings,"complete symbol strings");ELF.bytesEqual(P.bytes.slice(ns,ns+names.length),names,"complete section strings");
 need(P.bytes.slice(sy,sy+24).every(x=>x===0),"null symbol");need(P.u32(sy+24)===0&&P.bytes[sy+28]===3&&P.bytes[sy+29]===0&&P.u16(sy+30)===1&&P.u64(sy+32)===0&&P.u64(sy+40)===0,"local section symbol");
 let nameOffset=1;const spans=[];
 for(const [name,s] of Object.entries(O.exports)){
  const md=O.metadata.exports[name];eq(md.parameters,[6,1],"parameters");
  need(md.result===1&&md.effects===10&&md.calls===0&&md.contract===1,"typed signature");need(s.info===18&&s.other===0&&s.section===1&&s.size===69,"export symbol");
  const at=sy+md.symbol*24;need(P.u32(at)===nameOffset,"canonical symbol name offset");nameOffset+=name.length+1;
  spans.push({name,offset:s.value,bytes:s.size});
 }
 eq(spans,R.canonical_object.export_spans,"complete source export spans");
 const result=[];
 for(const opt of ["O0","O2"]){
  const N=ELF.parse(m.native[opt]),saved=JSON.parse(m.physical[opt]),nr=R.native.find(x=>x.optimization===opt),nt=N.sections[".text"],meta=N.sections[".hia.abi"],symbols=N.symbolTables[".symtab"];
  need(N.header[1]===2&&N.header[2]===62&&Array.isArray(symbols)&&nt&&meta,"native executable sections");
  const bases=[];
  for(const [name,s] of Object.entries(O.exports)){
   const x=symbols.filter(v=>v.name===name);need(x.length===1,"unique native export "+name);
   const v=x[0];need(v.info===18&&v.other===0&&v.section===nt.index&&v.size===s.size,"native export span "+name);
   bases.push(v.value-s.value);
  }
  need(bases[0]===bases[1],"common text base");const base=bases[0],off=base-nt.address;
  need(off>=0&&off+P.sections[".text"].size<=nt.size,"complete native text extent");
  const loaded=nt.data.slice(off,off+P.sections[".text"].size);
  ELF.bytesEqual(loaded,P.sections[".text"].data,"every original HIA text byte");
  ELF.bytesEqual(meta.data,expected,"every metadata byte");
  need(N.header[9]===56,"program header width");
  const ph=[];for(let i=0;i<N.header[10];i++){const a=N.header[5]+56*i;ph.push({type:N.u32(a),flags:N.u32(a+4)});}
  const stacks=ph.filter(x=>x.type===0x6474e551);need(stacks.length===1&&(stacks[0].flags&1)===0,"non-executable GNU stack");
  eq(saved,R.physical_links[opt],"full link receipt");eqid(identity(N.bytes),saved.native_image,"link native");eqid(identity(N.bytes),nr.native_image,"report native");
  eqid(identity(expected),saved.whole_metadata,"native metadata receipt");
  need(saved.bindings.length===1&&saved.bindings[0].text_base===base&&saved.bindings[0].whole_bytes_checked===true,"native text anchor receipt");
  eqid(saved.bindings[0].original,O.identity,"saved object");eqid(saved.bindings[0].whole_relocated_text,identity(loaded),"saved text");eq(saved.bindings[0].relocations,[],"no patches");
  need(saved.status==="PASS"&&saved.nonexecutable_stack===true,"link receipt status");
  need(nr.status==="PASS"&&nr.cases===153&&nr.placements===3&&nr.exports===2&&nr.rows===918&&nr.zero_pointer_entries===4&&nr.native_entries===922,"native finite count");
  result.push({optimization:opt,image:identity(N.bytes),text_base:base,whole_HIA_text:identity(loaded),whole_metadata:identity(meta.data),both_export_symbols_exact:true,nonexecutable_stack:true,recorded_native_entries:922});
 }
 return {status:"COMPLETE_SAVED_OBJECT_AND_TWO_NATIVE_BYTE_BINDINGS_PASS",object:O,canonical_header_sections_strings_symbols_padding_and_EOF:true,metadata:identity(expected),native:result,decoded_instructions:0,subject_invocations:0,full_compiler_correctness_or_stack_claim:false};
}
return reviewLastBitWholeELF;
