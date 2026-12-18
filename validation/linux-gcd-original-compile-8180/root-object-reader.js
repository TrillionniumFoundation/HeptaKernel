function reviewSavedGcdObject(values,expectedMetaHex,canonical,identity){
 const a=new Uint8Array(values),v=new DataView(a.buffer,a.byteOffset,a.byteLength),need=(b,m)=>{if(!b)throw Error(m);};
 const u16=p=>v.getUint16(p,true),u32=p=>v.getUint32(p,true),u64=p=>{const n=v.getBigUint64(p,true);need(n<=BigInt(Number.MAX_SAFE_INTEGER),"safe extent");return Number(n);};
 need(a.length===3888&&a[0]===127&&a[1]===69&&a[2]===76&&a[3]===70&&a[4]===2&&a[5]===1&&a[6]===1,"ELF64LE");
 need(u16(16)===1&&u16(18)===62&&u32(20)===1&&u16(52)===64&&u16(58)===64&&u16(60)===8&&u16(62)===4,"canonicalheader");
 const off=u64(40);need(off+8*64===a.length,"complete section table");
 const sections=Array.from({length:8},(_,i)=>{const p=off+i*64;return{nameOffset:u32(p),type:u32(p+4),flags:u64(p+8),address:u64(p+16),offset:u64(p+24),size:u64(p+32),link:u32(p+40),info:u32(p+44),align:u64(p+48),entsize:u64(p+56)};});
 const range=s=>{need(s.offset+s.size<=a.length,"range");return a.slice(s.offset,s.offset+s.size);};
 const name=(table,n)=>{need(n<table.length,"name extent");let out="";for(;n<table.length&&table[n]!==0;n++)out+=String.fromCharCode(table[n]);need(n<table.length,"terminated name");return out;};
 const shstr=range(sections[4]),names=sections.map(s=>name(shstr,s.nameOffset));
 need(JSON.stringify(names)===JSON.stringify(["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"]),"allsections");
 const text=range(sections[1]),meta=range(sections[7]);
 need(text.length===2803&&sections[1].flags===6&&sections[1].type===1,"text");
 need(meta.length===352&&sections[6].size===0&&sections[5].size===0&&sections[5].flags===0,"meta and emptyrels");
 const hex=Array.from(meta,x=>x.toString(16).padStart(2,"0")).join("");need(hex===expectedMetaHex.trim(),"whole metadata352");
 const syms=range(sections[2]),strs=range(sections[3]);need(syms.length===72&&sections[2].entsize===24&&sections[2].link===3&&sections[2].info===2,"onlyoneexport");
 const sv=new DataView(syms.buffer,syms.byteOffset,syms.byteLength);
 need(Array.from(syms.slice(0,24)).every(x=>x===0),"nullsymbol");
 need(sv.getUint32(24,true)===0&&syms[28]===3&&sv.getUint16(30,true)===1,"sectionsymbol");
 need(name(strs,sv.getUint32(48,true))==="gcd"&&syms[52]===18&&syms[53]===0&&sv.getUint16(54,true)===1,"gcdsymbol");
 const symoff=Number(sv.getBigUint64(56,true)),symsize=Number(sv.getBigUint64(64,true));need(symoff===2744&&symsize===59&&symoff+symsize===text.length,"wrapperextent");
 const ti=identity(text),mi=identity(meta);for(const k of ["bytes","sha256","git_blob"]){need(ti[k]===canonical.text[k],"textid");need(mi[k]===canonical.metadata[k],"metaid");}
 return{schema:"heptakernel.gcd-root-saved-object-data.v1",status:"COMPLETE_OBJECT_TEXT_METADATA_AND_SINGLE_EXPORT_PASS",object:identity(a),text:ti,metadata:mi,export:{name:"gcd",offset:symoff,bytes:symsize},external_relocations:0,new_subject_calls:0};
}
