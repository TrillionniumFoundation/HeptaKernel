/* SPDX-License-Identifier: GPL-2.0-only
 * Pure saved-byte review of the fresh wait4 standalone fixture. No image is
 * loaded or executed. Null nativeValues checks the complete canonical object.
 * This supplies no default-kernel, 32/90-object, stack, or guest credit.
 */
function verifyWait4NochildLinkedSavedBytes(objectValues, nativeValues, identityData, expected) {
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
    need(count > 0 && count <= 4096 && namesIndex > 0 && namesIndex < count, "ELF section counts"); bounds(shoff, count * 64);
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
        need(end - offset < 4096, "ELF bounded string");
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
      table.bytes >= 24 && table.bytes / 24 <= 65536 && table.link < count, "ELF complete symbol table");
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
  function add(a,b,label) {
    const v=a+b; need(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&a>=0&&b>=0&&Number.isSafeInteger(v),label); return v;
  }
  function intersects(a,b,c,d) { return a<d&&c<b; }
  function identity(bytes,want,label) {
    need(typeof identityData==="function"&&want&&Number.isSafeInteger(want.bytes)&&
      /^[0-9a-f]{40}$/.test(want.git_blob)&&/^[0-9a-f]{64}$/.test(want.sha256),label+" expected identity");
    const got=identityData(bytes);
    need(got&&got.bytes===want.bytes&&got.git_blob===want.git_blob&&got.sha256===want.sha256,label+" whole identity"); return got;
  }
  const records=[
    {kind:2,name:"native_vfs_resident_bridge",parameters:[6,7,7],result:1,effects:14,calls:0},
    {kind:2,name:"native_vfs_frame_bridge",parameters:[7,7,7],result:3,effects:14,calls:0},
    {kind:1,name:"native_vfs_open_packet",parameters:[6,6,7],result:3,effects:14,calls:2},
    {kind:1,name:"native_vfs_user_stage_in",parameters:[6,7],result:3,effects:14,calls:1},
    {kind:1,name:"native_linux_vfs_dispatch",parameters:[7,7,7],result:1,effects:14,calls:2},
    {kind:1,name:"native_vfs_user_stage_out",parameters:[6,7],result:3,effects:14,calls:1}
  ];
  const metadata=new Uint8Array(1952),md=new DataView(metadata.buffer);
  const mq=(p,v)=>md.setBigUint64(p,BigInt(v),true);
  metadata.set(Array.from("HIALVW01",c=>c.charCodeAt(0))); mq(8,1); mq(16,6); mq(24,320);
  records.forEach((r,i)=>{
    const p=32+320*i; mq(p,r.kind); mq(p+8,r.name.length); mq(p+16,r.parameters.length);
    mq(p+24,r.result); mq(p+32,r.effects); r.parameters.forEach((v,j)=>mq(p+40+8*j,v));
    metadata.set(Array.from(r.name,c=>c.charCodeAt(0)),p+168);
    mq(p+296,i+2); mq(p+304,r.calls); mq(p+312,1);
  });
  need(expected&&typeof expected.metadata_hex==="string"&&/^[0-9a-f]{3904}\n$/.test(expected.metadata_hex),"complete fixed metadata hex");
  const fixedMetadata=Uint8Array.from(expected.metadata_hex.trim().match(/../g).map(v=>parseInt(v,16)));
  need(same(metadata,fixedMetadata),"independent full typed metadata equals fixed source prediction");
  const metadataIdentity=identity(metadata,{bytes:1952,git_blob:"ae8f8b83f24de24f09087c3877f505f89a19d49b",
    sha256:"75ed53fdc0260c4dd1b2f3cfe88f4c5c5b6c5f63c1faf595647e2a3f2fa49a71"},"metadata");
  const o=elf(objectValues,1),objectIdentity=identity(o.b,expected.object,"actual original object");
  const sectionNames=["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"];
  need(same(o.sections.map(s=>s.name),sectionNames),"canonical section names and order");
  const text=o.sections[1],rela=o.sections[6],meta=o.sections[7],originalText=o.b.slice(text.offset,text.offset+text.bytes);
  need(text.bytes>0&&o.symbols.length===8,"canonical text and eight symbols");
  need(meta.bytes===1952&&same(o.b.slice(meta.offset,meta.offset+meta.bytes),metadata),"original entire metadata");
  const exportSpans=[],exports=[];
  records.forEach((r,i)=>{
    const z=o.symbols[i+2];
    need(z.name===r.name&&z.info===18&&z.other===0&&z.section===(r.kind===2?1:0),"fixed ordered typed symbol");
    if(r.kind===2) {
      need(z.bytes>0&&z.value<=text.bytes&&z.bytes<=text.bytes-z.value,"original export span");
      exportSpans.push([z.value,z.value+z.bytes]); exports.push(z);
    } else need(z.value===0&&z.bytes===0,"undefined import zero span");
  });
  exportSpans.sort((a,b)=>a[0]-b[0]); need(exportSpans[0][1]<=exportSpans[1][0],"original export spans disjoint");
  need(rela.type===4&&rela.stride===24&&rela.bytes===144&&rela.link===2&&rela.info===1,"six original RELA records");
  const calls=[],occupied=new Set(),importCounts=new Map(records.slice(2).map(r=>[r.name,0]));
  for(let i=0;i<6;++i) {
    const p=rela.offset+24*i,offset=o.u64(p),info=o.u64(p+8),type=info%4294967296,
      symbolIndex=Math.floor(info/4294967296),addend=o.i64(p+16),z=o.symbols[symbolIndex];
    need(type===4&&addend===-4&&symbolIndex>=4&&symbolIndex<=7&&z&&z.section===0&&
      offset>=1&&offset<=text.bytes-4&&originalText[offset-1]===0xe8,"original E8 PLT32 import form");
    for(let j=0;j<4;++j) {
      need(!occupied.has(offset+j)&&originalText[offset+j]===0,"unique zero four-byte CALL patch"); occupied.add(offset+j);
    }
    importCounts.set(z.name,importCounts.get(z.name)+1);
    calls.push({offset,symbol:z.name,symbol_index:symbolIndex,type,addend});
  }
  records.slice(2).forEach(r=>need(importCounts.get(r.name)===r.calls,"fixed 2/1/2/1 import call tally"));
  need(occupied.size===24,"exactly 24 mutable linked text bytes");
  // Rebuild every canonical byte, including zero padding and section headers.
  const ascii=s=>Uint8Array.from(Array.from(s,c=>c.charCodeAt(0))),align8=n=>Math.ceil(n/8)*8;
  const names=ascii("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0");
  const strings=ascii("\0"+records.map(r=>r.name+"\0").join(""));
  const symAt=align8(64+text.bytes),strAt=symAt+192,namesAt=strAt+strings.length,
    relaAt=align8(namesAt+names.length),metaAt=relaAt+144,shAt=metaAt+1952,total=shAt+512;
  need(total===o.b.length,"canonical exact EOF");
  const canonical=new Uint8Array(total),cv=new DataView(canonical.buffer);
  const cw=(p,v)=>cv.setUint16(p,v,true),cl=(p,v)=>cv.setUint32(p,v,true),cq=(p,v)=>cv.setBigUint64(p,BigInt(v),true);
  canonical.set([127,69,76,70,2,1,1]); cw(16,1); cw(18,62); cl(20,1); cq(40,shAt);
  cw(52,64); cw(58,64); cw(60,8); cw(62,4); canonical.set(originalText,64);
  canonical[symAt+24+4]=3; cw(symAt+24+6,1);
  let stringOffset=1;
  records.forEach((r,i)=>{
    const p=symAt+24*(i+2),z=o.symbols[i+2]; cl(p,stringOffset); canonical[p+4]=18;
    cw(p+6,r.kind===2?1:0); cq(p+8,z.value); cq(p+16,z.bytes); stringOffset+=r.name.length+1;
  });
  canonical.set(strings,strAt); canonical.set(names,namesAt);
  canonical.set(o.b.slice(rela.offset,rela.offset+144),relaAt); canonical.set(metadata,metaAt);
  const rows=[
    [0,0,0,0,0,0,0,0,0,0],[1,1,6,0,64,text.bytes,0,0,16,0],
    [7,2,0,0,symAt,192,3,2,8,24],[15,3,0,0,strAt,strings.length,0,0,1,0],
    [23,3,0,0,namesAt,names.length,0,0,1,0],[33,1,0,0,namesAt+names.length,0,0,0,1,0],
    [49,4,0,0,relaAt,144,2,1,8,24],[60,1,0,0,metaAt,1952,0,0,8,0]
  ];
  rows.forEach((r,i)=>{
    const p=shAt+64*i; cl(p,r[0]); cl(p+4,r[1]); cq(p+8,r[2]); cq(p+16,r[3]); cq(p+24,r[4]);
    cq(p+32,r[5]); cl(p+40,r[6]); cl(p+44,r[7]); cq(p+48,r[8]); cq(p+56,r[9]);
  });
  need(same(canonical,o.b),"entire original canonical ELF reconstruction");
  const objectResult={
    schema:"heptakernel.wait4-nochild-standalone-linked-saved-bytes.v1",
    status:"CANONICAL_OBJECT_PASS_NATIVE_NOT_SUPPLIED",scope:"fresh host standalone fixture only",
    object:objectIdentity,text:identityData(originalText),metadata:metadataIdentity,
    records:records.map((r,i)=>({...r,symbol_index:i+2,contract:1})),original_calls:calls,
    mutable_text_bytes:24,candidate_execution:false,old_subject_replay:false,default_kernel_or_guest_qualification:false
  };
  if(nativeValues===null)return objectResult;
  const n=elf(nativeValues,2),nativeIdentity=identity(n.b,expected.native,"actual linked native");
  const nt=n.named.get(".text"),nm=n.named.get(".hia.abi");
  need(nt&&nt.type===1&&nt.flags===6&&nt.bytes>0&&nm&&nm.type===1&&nm.flags===0&&
    nm.address===0&&nm.align===8&&nm.bytes===1952,"native text and full nonallocated metadata");
  need(same(n.b.slice(nm.offset,nm.offset+nm.bytes),metadata),"whole linked metadata exact");
  const phoff=n.u64(32),phnum=n.u16(56),phsize=n.u16(54),programs=[];
  need(phsize===56&&phnum>0&&phnum<=128,"native bounded program headers"); n.bounds(phoff,phnum*56);
  for(let i=0;i<phnum;++i) {
    const p=phoff+i*56,r={index:i,type:n.u32(p),flags:n.u32(p+4),offset:n.u64(p+8),
      address:n.u64(p+16),filesz:n.u64(p+32),memsz:n.u64(p+40)};
    need(r.filesz<=r.memsz,"segment file size not above memory size"); n.bounds(r.offset,r.filesz);
    r.file_end=add(r.offset,r.filesz,"segment file end"); r.end=add(r.address,r.memsz,"segment memory end");
    r.file_address_end=add(r.address,r.filesz,"segment file address end"); programs.push(r);
  }
  const stack=programs.filter(p=>p.type===0x6474e551),loads=programs.filter(p=>p.type===1);
  need(stack.length===1&&(stack[0].flags&1)===0,"exactly one nonexecutable GNU stack");
  need(loads.length>0,"native load segments");
  const sortedLoads=[...loads].sort((a,b)=>a.address-b.address);
  need(sortedLoads.every((v,i)=>!i||sortedLoads[i-1].end<=v.address),"unambiguous disjoint LOAD memory ranges");
  function mapped(section,label) {
    const end=add(section.address,section.bytes,label+" end");
    const matches=loads.filter(p=>section.address>=p.address&&end<=p.file_address_end&&
      section.offset===p.offset+section.address-p.address);
    need(matches.length===1,label+" unique complete file-backed LOAD mapping"); return matches[0];
  }
  const anchors=[];
  for(const a of exports) {
    const z=n.globals.get(a.name);
    need(z&&z.info===18&&z.other===0&&z.section===nt.index&&z.bytes===a.bytes&&z.value>=a.value,"exact native export definition");
    anchors.push({name:a.name,address:z.value,bytes:z.bytes,object_offset:a.value,base:z.value-a.value});
  }
  need(anchors[0].base===anchors[1].base,"both export anchors share one entire-text placement");
  const base=anchors[0].base,end=add(base,text.bytes,"whole HIA address end"),ntEnd=add(nt.address,nt.bytes,"native text end");
  need(base>=nt.address&&end<=ntEnd,"whole HIA inside native text");
  const start=nt.offset+base-nt.address,hiaMap=mapped({address:base,offset:start,bytes:text.bytes},"HIA text");
  need((hiaMap.flags&7)===5,"HIA full text LOAD read execute and nonwrite");
  const hiaFileEnd=add(start,text.bytes,"HIA file end"),metadataFileEnd=add(nm.offset,nm.bytes,"metadata file end");
  need(!intersects(start,hiaFileEnd,nm.offset,metadataFileEnd),"HIA text and metadata file ranges disjoint");
  const providers=new Map(),sentinels=[];
  for(const r of records.slice(2)) {
    const z=n.globals.get(r.name);
    need(z&&z.info===18&&z.other===0&&z.section===nt.index&&z.bytes>0,"exact global defined C sentinel");
    const zEnd=add(z.value,z.bytes,"C sentinel end");
    need(z.value>=nt.address&&zEnd<=ntEnd&&!intersects(z.value,zEnd,base,end),"whole sentinel span outside HIA");
    const m=mapped({address:z.value,offset:nt.offset+z.value-nt.address,bytes:z.bytes},"C sentinel");
    need((m.flags&7)===5,"C sentinel executable nonwrite load");
    providers.set(r.name,z); sentinels.push({name:r.name,address:z.value,bytes:z.bytes,end:zEnd});
  }
  const sortedSentinels=[...sentinels].sort((a,b)=>a.address-b.address);
  need(sortedSentinels.every((v,i)=>!i||sortedSentinels[i-1].end<=v.address),"four distinct nonoverlapping C sentinel definitions");
  const patched=originalText.slice(),pv=new DataView(patched.buffer),resolved=[];
  for(const c of calls) {
    const S=providers.get(c.symbol).value,A=c.addend,P=add(base,c.offset,"CALL place"),exact=BigInt(S)+BigInt(A)-BigInt(P);
    need(exact>=-2147483648n&&exact<=2147483647n,"signed 32-bit S+A-P");
    const value=Number(exact); pv.setInt32(c.offset,value,true);
    resolved.push({...c,S,A,P,value,little_endian:Array.from(patched.slice(c.offset,c.offset+4))});
  }
  const linked=n.b.slice(start,hiaFileEnd);
  need(same(linked,patched),"whole HIA text exact apart from the six proven four-byte relocations");
  // Bind loader-visible dynamic tables to the complete sections decoded below.
  const relocationSections=n.sections.filter(s=>(s.type===4||s.type===9)&&s.bytes);
  need(n.sections.every(s=>s.bytes===0||![19,0x60000001,0x60000002].includes(s.type)),
    "RELR and Android packed relocation sections unsupported");
  need(relocationSections.every(s=>(s.flags&2)!==0),"unexpected nonallocated native relocation table");
  const dynamicSections=n.sections.filter(s=>s.type===6),dynamicPrograms=programs.filter(p=>p.type===2),
    tags=new Map(),boundTables=[],dynamicBindings=[];
  const allowedTags=new Set([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,
    25,26,27,28,29,30,32,33,34,0x6ffffef5,0x6ffffff0,0x6ffffff9,0x6ffffffa,
    0x6ffffffb,0x6ffffffc,0x6ffffffd,0x6ffffffe,0x6fffffff]);
  let dynsym=null;
  if(dynamicSections.length===0&&dynamicPrograms.length===0) {
    need(relocationSections.length===0&&!n.sections.some(s=>s.type===11&&s.bytes),"no hidden loader tables in static native");
  } else {
    need(dynamicSections.length===1&&dynamicPrograms.length===1,"one complete dynamic section and program");
    const ds=dynamicSections[0],dp=dynamicPrograms[0];
    need(ds.stride===16&&ds.bytes>0&&ds.bytes%16===0&&ds.bytes/16<=4096&&(ds.flags&2)!==0&&
      ds.offset===dp.offset&&ds.address===dp.address&&ds.bytes===dp.filesz&&dp.filesz===dp.memsz,
      "PT_DYNAMIC and SHT_DYNAMIC exact whole range");
    mapped(ds,"dynamic table");
    let terminated=false;
    for(let i=0;i<ds.bytes;i+=16) {
      const tag=n.u64(ds.offset+i),value=n.u64(ds.offset+i+8);
      if(terminated) { need(tag===0&&value===0,"only zero padding after DT_NULL"); continue; }
      if(tag===0) { need(value===0,"DT_NULL value"); terminated=true; continue; }
      need(allowedTags.has(tag),"unsupported native dynamic tag "+tag);
      need(tag===1||!tags.has(tag),"unique dynamic singleton tag");
      if(!tags.has(tag))tags.set(tag,value);
      need(tag!==22,"DT_TEXTREL unsupported");
    }
    need(terminated,"complete dynamic DT_NULL terminator");
    need(!tags.has(30)||(tags.get(30)&4)===0,"DF_TEXTREL unsupported");
    const syms=n.sections.filter(s=>s.type===11&&s.bytes);
    need(syms.length===1,"one complete dynamic symbol table"); dynsym=syms[0];
    need(dynsym.stride===24&&dynsym.bytes%24===0&&dynsym.bytes>=24&&dynsym.bytes/24<=65536&&
      dynsym.link<n.sections.length,"dynamic symbol table bounds");
    const strings=n.sections[dynsym.link];
    need(strings.type===3&&(strings.flags&2)!==0&&(dynsym.flags&2)!==0&&tags.get(6)===dynsym.address&&
      tags.get(11)===24&&tags.get(5)===strings.address&&tags.get(10)===strings.bytes,"DT_SYMTAB SYMENT STRTAB STRSZ exact sections");
    need(ds.link===strings.index,"dynamic section linked string table"); mapped(dynsym,"dynamic symbols"); mapped(strings,"dynamic strings");
    for(let i=0;i<dynsym.bytes;i+=24) {
      const p=dynsym.offset+i,nameOffset=n.u32(p); need(nameOffset<strings.bytes,"dynamic symbol string offset");
      let j=nameOffset;
      while(j<strings.bytes&&n.b[strings.offset+j]) { need(j-nameOffset<4096,"bounded dynamic symbol name"); ++j; }
      need(j<strings.bytes,"terminated dynamic symbol name");
    }
    function bind(address,size,type,label) {
      const stride=type===4?24:16;
      need(Number.isSafeInteger(size)&&size>0&&size%stride===0,label+" positive complete table size");
      const matches=relocationSections.filter(s=>s.type===type&&s.address===address&&s.bytes===size);
      need(matches.length===1&&!boundTables.includes(matches[0]),label+" unique section and no duplicate loader span");
      const s=matches[0]; need(s.stride===stride&&s.link===dynsym.index,label+" exact dynamic symbol table");
      mapped(s,label); boundTables.push(s); dynamicBindings.push({kind:label,section:s.name,address,size,stride}); return s;
    }
    function triple(a,b,c,type,label) {
      const present=[a,b,c].filter(k=>tags.has(k)).length; need(present===0||present===3,label+" all three descriptor tags");
      if(!present)return null;
      need(tags.get(c)===(type===4?24:16),label+" exact entry size"); return bind(tags.get(a),tags.get(b),type,label);
    }
    const mainRela=triple(7,8,9,4,"DT_RELA"),mainRel=triple(17,18,19,9,"DT_REL");
    const pltPresent=[23,2,20].filter(k=>tags.has(k)).length; need(pltPresent===0||pltPresent===3,"all PLT relocation descriptor tags");
    if(pltPresent) {
      need(tags.get(20)===7||tags.get(20)===17,"DT_PLTREL supported kind");
      bind(tags.get(23),tags.get(2),tags.get(20)===7?4:9,"DT_JMPREL");
    }
    need(boundTables.length===relocationSections.length,"every complete native relocation section loader-bound");
    for(const [tag,section] of [[0x6ffffff9,mainRela],[0x6ffffffa,mainRel]]) if(tags.has(tag)) {
      const count=tags.get(tag); need(section&&count<=section.bytes/section.stride,"relative prefix count within main table");
      for(let i=0;i<count;++i)need(n.u64(section.offset+i*section.stride+8)===8,
        "optimized relative prefix is R_X86_64_RELATIVE with symbol zero");
    }
  }
  const dynamicWrites=[];
  for(const section of relocationSections) {
    const stride=section.type===4?24:16;
    need(section.stride===stride&&section.bytes%stride===0&&dynsym&&section.link===dynsym.index,"complete dynamic relocation records");
    for(let offset=0;offset<section.bytes;offset+=stride) {
      const p=section.offset+offset,target=n.u64(p),info=n.u64(p+8),type=info%4294967296,symbolIndex=Math.floor(info/4294967296);
      need(symbolIndex<dynsym.bytes/24,"dynamic relocation symbol index");
      let width;
      if(type===0)width=0;
      else if([1,6,7,8,37].includes(type))width=8;
      else if([2,4,10,11].includes(type))width=4;
      else if(type===5) {
        need(symbolIndex>0,"COPY named symbol");
        width=n.u64(dynsym.offset+symbolIndex*24+16); need(width>0,"COPY full nonempty st_size");
      } else throw Error("unsupported native relocation write width: "+type);
      if(type===8||type===37)need(symbolIndex===0,"relative relocation symbol zero");
      const writeEnd=add(target,width,"entire dynamic relocation write end");
      need(width===0||!intersects(target,writeEnd,base,end),"entire dynamic write disjoint from HIA text");
      const fileMappings=[];
      if(width>0) {
        const writable=loads.filter(s=>target>=s.address&&writeEnd<=s.end&&(s.flags&2)!==0);
        need(writable.length===1,"entire dynamic write inside one writable LOAD");
        for(const segment of loads) {
          const first=Math.max(target,segment.address),last=Math.min(writeEnd,segment.file_address_end);
          if(first<last) {
            const fileFirst=segment.offset+first-segment.address,fileLast=segment.offset+last-segment.address;
            need(!intersects(fileFirst,fileLast,nm.offset,metadataFileEnd),"entire mapped dynamic write disjoint from metadata");
            need(!intersects(fileFirst,fileLast,start,hiaFileEnd),"entire mapped dynamic write disjoint from HIA file bytes");
            fileMappings.push({first:fileFirst,end:fileLast});
          }
        }
      }
      dynamicWrites.push({section:section.name,type,symbol_index:symbolIndex,target,width,end:writeEnd,
        addend:section.type===4?n.i64(p+16):null,file_mappings:fileMappings});
    }
  }
  return {...objectResult,status:"CANONICAL_AND_COMPLETE_LINKED_BYTES_PASS",native:nativeIdentity,
    placement:{address:base,end,file_offset:start,bytes:text.bytes,anchors},sentinels,resolved_calls:resolved,
    linked_text:identityData(linked),complete_metadata:metadataIdentity,nonexecutable_stack:true,
    whole_HIA_load_read_execute_nonwrite:true,dynamic_table_bindings:dynamicBindings,
    dynamic_write_extents:dynamicWrites,dynamic_write_extent_count:dynamicWrites.length,
    all_dynamic_writes_disjoint_from_HIA_and_metadata:true};
}
