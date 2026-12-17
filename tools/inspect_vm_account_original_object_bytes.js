"use strict";
// Read saved bytes only. This does not compile, load, link, disassemble, or
// execute an HIA object. H supplies whole-byte SHA-256 and Git-blob identities.
function inspectVMAccountingObject(raw, expected, metadataHex, originalObservation, H) {
  function need(ok, message) { if (!ok) throw Error(message); }
  need(raw instanceof Uint8Array && raw.length >= 64 && raw.length <= 8*1024*1024,
       "bounded complete ELF input");
  const v = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const u16 = p => v.getUint16(p, true);
  const u32 = p => v.getUint32(p, true);
  const u64 = p => { const n=v.getBigUint64(p,true); need(n<=BigInt(Number.MAX_SAFE_INTEGER),"exact u64"); return Number(n); };
  const bytes = (p,n) => { need(Number.isSafeInteger(p)&&Number.isSafeInteger(n)&&p>=0&&n>=0&&p+n<=raw.length,"whole byte range"); return raw.slice(p,p+n); };
  const zero = (p,n,label) => { const a=bytes(p,n); need(a.every(x=>x===0),label); };
  const equal = (a,b,label) => need(a.length===b.length&&a.every((x,i)=>x===b[i]),label);
  const ascii = (p,n) => { const a=bytes(p,n); need(a.every(x=>x<128),"ASCII field"); return String.fromCharCode(...a); };
  const stringAt = (section, offset) => {
    need(Number.isSafeInteger(offset)&&offset>=0&&offset<section.size,"string offset");
    let end=section.offset+offset;
    while(end<section.offset+section.size && raw[end]!==0) end++;
    need(end<section.offset+section.size,"terminated string");
    return ascii(section.offset+offset,end-section.offset-offset);
  };
  equal(bytes(0,16),Uint8Array.from([127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0]),"ELF64 LE System V identifier");
  need(u16(16)===1&&u16(18)===62&&u32(20)===1,"x86-64 relocatable version1");
  need(u64(24)===0&&u64(32)===0&&u32(48)===0,"relocatable entry/programs/flags");
  need(u16(52)===64&&u16(54)===0&&u16(56)===0&&u16(58)===64&&u16(60)===8&&u16(62)===4,
       "exact original section/header geometry");
  const shoff=u64(40);
  need(shoff%8===0&&shoff>=64&&shoff+512===raw.length,"whole section table and EOF");
  const names=["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.vabi"];
  const sections=[];
  for(let i=0;i<8;i++) {
    const p=shoff+64*i;
    sections.push({index:i,name_offset:u32(p),type:u32(p+4),flags:u64(p+8),address:u64(p+16),
      offset:u64(p+24),size:u64(p+32),link:u32(p+40),info:u32(p+44),alignment:u64(p+48),stride:u64(p+56)});
  }
  zero(shoff,64,"null section all bytes");
  const descriptors=[
    null,[1,6,0,0,16,0],[2,0,3,2,8,24],[3,0,0,0,1,0],
    [3,0,0,0,1,0],[1,0,0,0,1,0],[4,0,2,1,8,24],[1,0,0,0,8,0]
  ];
  let previous=64;
  for(let i=1;i<8;i++) {
    const s=sections[i], d=descriptors[i];
    need(s.type===d[0]&&s.flags===d[1]&&s.link===d[2]&&s.info===d[3]&&s.alignment===d[4]&&s.stride===d[5]
         &&s.address===0,"section fields "+i);
    need(s.offset===Math.ceil(previous/s.alignment)*s.alignment&&s.offset+s.size<=shoff,
         "ordered disjoint original section extent "+i);
    zero(previous,s.offset-previous,"zero section alignment padding");
    previous=s.offset+s.size;
  }
  need(shoff===Math.ceil(previous/8)*8,"section table alignment");
  zero(previous,shoff-previous,"zero table alignment padding");
  const nameTable="\0"+names.slice(1).join("\0")+"\0";
  equal(bytes(sections[4].offset,sections[4].size),H.utf8Data(nameTable),"whole original section-name table");
  for(let i=0;i<8;i++) {
    const s=sections[i];s.name=stringAt(sections[4],s.name_offset);
    need(s.name===names[i],"section name "+i);
  }
  need(sections[1].size>0&&sections[5].size===0,"text and nonexecutable GNU-stack marker");
  const declarations=expected.exports.map(x=>({...x,kind:2})).concat(expected.imports.map(x=>({...x,kind:1})));
  need(new Set(declarations.map(x=>x.name)).size===declarations.length,"unique authored ABI symbols");
  need(sections[2].size===24*(declarations.length+2),"complete symbol count");
  const stringTable="\0"+declarations.map(x=>x.name).join("\0")+"\0";
  equal(bytes(sections[3].offset,sections[3].size),H.utf8Data(stringTable),"whole original symbol-name table");
  zero(sections[2].offset,24,"null symbol all bytes");
  const q=sections[2].offset+24;
  need(u32(q)===0&&raw[q+4]===3&&raw[q+5]===0&&u16(q+6)===1&&u64(q+8)===0&&u64(q+16)===0,
       "original local text section symbol");
  const symbols=[];
  for(let i=0;i<declarations.length;i++) {
    const d=declarations[i],p=sections[2].offset+24*(i+2);
    const s={index:i+2,name:stringAt(sections[3],u32(p)),info:raw[p+4],other:raw[p+5],
             section:u16(p+6),value:u64(p+8),size:u64(p+16)};
    need(s.name===d.name&&s.info===18&&s.other===0,"global function symbol "+d.name);
    if(d.kind===2) need(s.section===1&&s.size>0&&s.value+s.size<=sections[1].size,"whole export extent "+d.name);
    else need(s.section===0&&s.value===0&&s.size===0,"undefined import "+d.name);
    symbols.push(s);
  }
  const extents=symbols.filter(s=>s.section===1).slice().sort((a,b)=>a.value-b.value);
  for(let i=1;i<extents.length;i++) need(extents[i-1].value+extents[i-1].size<=extents[i].value,"disjoint exported function extents");
  need(typeof metadataHex==="string"&&metadataHex.endsWith("\n")&&metadataHex.indexOf("\n")===metadataHex.length-1,
       "canonical authored hex LF");
  const hex=metadataHex.slice(0,-1);
  need(hex.length%2===0&&/^[0-9a-f]+$/.test(hex),"canonical lowercase complete metadata hex");
  const authored=new Uint8Array(hex.length/2);
  for(let i=0;i<authored.length;i++) authored[i]=parseInt(hex.slice(2*i,2*i+2),16);
  const metadata=bytes(sections[7].offset,sections[7].size),mid=H.identityData(metadata);
  equal(metadata,authored,"whole metadata equals independently authored bytes");
  need(mid.bytes===expected.expected_metadata.bytes&&mid.sha256===expected.expected_metadata.sha256
       &&mid.git_blob===expected.expected_metadata.git_blob,"authored metadata identity");
  const m=sections[7].offset;
  need(ascii(m,8)==="HIAVMW01"&&u64(m+8)===1&&u64(m+16)===declarations.length&&u64(m+24)===320
       &&metadata.length===32+320*declarations.length,"whole typed metadata format");
  const records=[];
  for(let i=0;i<declarations.length;i++) {
    const d=declarations[i],p=m+32+320*i;
    need(u64(p)===d.kind&&u64(p+8)===d.name.length&&u64(p+16)===d.parameters.length
         &&u64(p+24)===d.result&&u64(p+32)===d.effects,"metadata signature "+d.name);
    let words=0;
    for(let j=0;j<16;j++) {
      const t=u64(p+40+8*j);
      need(t===(j<d.parameters.length?d.parameters[j]:0),"all parameter slots "+d.name);
      if(j<d.parameters.length) { need(t>=1&&t<=7,"known argument type");words+=t>=6?2:1; }
    }
    need(words<=6&&d.name.length<=127,"original register/name limit");
    need(ascii(p+168,d.name.length)===d.name,"complete ABI name");
    zero(p+168+d.name.length,128-d.name.length,"ABI name padding");
    need(u64(p+296)===i+2&&u64(p+304)===d.calls&&u64(p+312)===3,"symbol/count/contract3");
    records.push({kind:d.kind,name:d.name,parameters:d.parameters.slice(),result:d.result,effects:d.effects,
                  symbol:i+2,calls:d.calls,contract:3,register_words:words});
  }
  const relocationSection=sections[6],text=bytes(sections[1].offset,sections[1].size);
  need(relocationSection.size===24*expected.external_CALL_relocations,"complete authored relocation count");
  need(expected.imports.reduce((n,d)=>n+d.calls,0)===expected.external_CALL_relocations,"authored CALL conservation");
  const counts=new Map(expected.imports.map(d=>[d.name,0])),seen=new Set(),relocations=[];
  for(let i=0;i<relocationSection.size/24;i++) {
    const p=relocationSection.offset+24*i,offset=u64(p),kind=u32(p+8),symbolIndex=u32(p+12),addend=v.getBigInt64(p+16,true);
    const target=symbols.find(s=>s.index===symbolIndex);
    need(kind===4&&addend===-4n&&target&&target.section===0&&counts.has(target.name),"original external PLT32 import relocation");
    need(offset>0&&offset+4<=text.length&&!seen.has(offset),"unique whole relocation extent");
    need(text[offset-1]===232&&text.slice(offset,offset+4).every(x=>x===0),"CALL opcode and zero displacement");
    for(const prior of seen) need(offset+4<=prior||prior+4<=offset,"disjoint relocation operands");
    seen.add(offset);counts.set(target.name,counts.get(target.name)+1);
    relocations.push({offset,target:target.name,addend:-4});
  }
  for(const d of expected.imports) need(counts.get(d.name)===d.calls,"exact original CALL count "+d.name);
  const objectIdentity=H.identityData(raw),textIdentity=H.identityData(text);
  need(originalObservation.object_sha256===objectIdentity.sha256&&originalObservation.text_bytes===text.length
       &&originalObservation.text_sha256===textIdentity.sha256&&originalObservation.contract===3
       &&originalObservation.metadata_section===".hia.vabi"&&originalObservation.metadata_magic==="HIAVMW01",
       "independent whole-object/text agreement with saved original observer");
  need(JSON.stringify(originalObservation.records.map(r=>[r.kind,r.name,r.parameters,r.result,r.effects,r.symbol,r.calls,r.contract,r.register_words]))
       ===JSON.stringify(records.map(r=>[r.kind,r.name,r.parameters,r.result,r.effects,r.symbol,r.calls,r.contract,r.register_words])),
       "every original observer metadata record independently reproduced");
  need(JSON.stringify(originalObservation.relocations.map(r=>[r.offset,r.target,r.addend]))
       ===JSON.stringify(relocations.map(r=>[r.offset,r.target,r.addend])),
       "every original observer relocation independently reproduced");
  return {schema:"heptakernel.vm-account-object-byte-inspection.v1",status:"PASS",object:objectIdentity,
    text:textIdentity,metadata:mid,sections,symbols,records,relocations,entire_object_bytes_checked:true,
    exact_authored_metadata_bytes:true,all_padding_and_EOF_checked:true,code_executed:false,
    linked:false,stack_qualified:false,runtime_qualified:false,machine_instruction_semantics_proved:false};
}
