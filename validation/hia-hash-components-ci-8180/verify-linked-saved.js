function verifyHashLinkedSavedBytes(objectValues, nativeValues, identityData, expected) {
  function need(v,m){if(!v)throw Error(m);}
  function elf(values,type){
    const b=Uint8Array.from(values),d=new DataView(b.buffer);
    const bounds=(p,n)=>need(Number.isSafeInteger(p)&&Number.isSafeInteger(n)&&p>=0&&n>=0&&p+n<=b.length,"bounds");
    const u16=p=>{bounds(p,2);return d.getUint16(p,true);},u32=p=>{bounds(p,4);return d.getUint32(p,true);},u64=p=>{bounds(p,8);const n=Number(d.getBigUint64(p,true));need(Number.isSafeInteger(n),"u64");return n;};
    need(b[0]===127&&b[1]===69&&b[2]===76&&b[3]===70&&b[4]===2&&b[5]===1&&b[6]===1&&u16(16)===type&&u16(18)===62&&u32(20)===1,"ELF");
    need(u16(52)===64&&u16(58)===64,"ELF sizes");
    const so=u64(40),sn=u16(60),ni=u16(62),ss=[];need(sn>0&&ni<sn,"sections");bounds(so,sn*64);
    for(let i=0;i<sn;i++){const p=so+i*64,s={index:i,no:u32(p),type:u32(p+4),flags:u64(p+8),address:u64(p+16),offset:u64(p+24),bytes:u64(p+32),link:u32(p+40),stride:u64(p+56)};if(s.type!==8)bounds(s.offset,s.bytes);ss.push(s);}
    function str(s,p){need(s.type===3&&p<s.bytes,"string offset");let out="",i=p;while(i<s.bytes&&b[s.offset+i])out+=String.fromCharCode(b[s.offset+i++]);need(i<s.bytes,"string end");return out;}
    const sections=new Map();for(const s of ss){s.name=str(ss[ni],s.no);need(!sections.has(s.name),"section uniqueness");sections.set(s.name,s);}
    const table=sections.get(".symtab"),symbols=new Map();need(table&&table.stride===24&&table.bytes%24===0&&table.link<sn,"symbols");
    for(let i=0;i<table.bytes/24;i++){const p=table.offset+i*24,name=str(ss[table.link],u32(p)),info=b[p+4],section=u16(p+6);if(name&&(info>>4)===1&&section!==0){need(!symbols.has(name),"global uniqueness");symbols.set(name,{name,info,section,value:u64(p+8),bytes:u64(p+16)});}}
    return{b,ss,sections,symbols,u16,u32,u64,bounds};
  }
  const o=elf(objectValues,1),n=elf(nativeValues,2),ot=o.sections.get(".text"),nt=n.sections.get(".text"),om=o.sections.get(".hia.abi"),nm=n.sections.get(".hia.abi");
  need(ot&&nt&&om&&nm&&ot.flags===6&&(nt.flags&7)===6,"text and metadata");
  const objectIdentity=identityData(o.b);
  need(["bytes","sha256","git_blob"].every(k=>objectIdentity[k]===expected.object[k]),"whole observed object identity");
  need(ot.bytes===expected.text.bytes,"complete original text size");
  const exports=expected.export_spans.map(x=>x.name),spans=expected.export_spans.map(x=>[x.offset,x.bytes]),bases=[];
  need(exports.length>0&&exports.length===new Set(exports).size&&o.symbols.size===exports.length,"exact object export set");
  for(let i=0;i<exports.length;i++){const name=exports[i],a=o.symbols.get(name),z=n.symbols.get(name);need(a&&z&&a.section===ot.index&&z.section===nt.index&&a.bytes===z.bytes,"export binding");need(a.value===spans[i][0]&&a.bytes===spans[i][1],"original export span");bases.push(z.value-a.value);}
  need(bases.every(x=>x===bases[0]),"one whole object placement");
  const start=nt.offset+bases[0]-nt.address;need(start>=nt.offset&&start+ot.bytes<=nt.offset+nt.bytes,"whole text bounds");
  const text=o.b.slice(ot.offset,ot.offset+ot.bytes),linked=n.b.slice(start,start+ot.bytes);need(text.every((v,i)=>v===linked[i]),"whole text equality");
  need(!o.ss.some(s=>(s.type===4||s.type===9)&&s.bytes!==0),"no relocations");
  need(om.bytes===expected.metadata.bytes&&nm.bytes===om.bytes&&om.flags===0&&nm.flags===0,"metadata dimensions");
  const metadata=o.b.slice(om.offset,om.offset+om.bytes),linkedMetadata=n.b.slice(nm.offset,nm.offset+nm.bytes);need(metadata.every((v,i)=>v===linkedMetadata[i]),"whole metadata equality");
  need(["bytes","sha256","git_blob"].every(k=>identityData(text)[k]===expected.text[k]&&identityData(metadata)[k]===expected.metadata[k]),"whole canonical text and independently predicted metadata identities");
  const po=n.u64(32),pn=n.u16(56),pe=n.u16(54);need(pe===56,"program header size");n.bounds(po,pn*pe);
  const stack=[];for(let i=0;i<pn;i++){const p=po+i*pe;if(n.u32(p)===0x6474e551)stack.push(n.u32(p+4));}need(stack.length===1&&(stack[0]&1)===0,"nonexecutable stack");
  return{schema:"heptakernel.hash-components-saved-linked-byte-review.v1",status:"COMPLETE_LINKED_TEXT_AND_METADATA_PASS",object:identityData(o.b),native:identityData(n.b),exports,whole_HIA_text:identityData(linked),complete_metadata:identityData(linkedMetadata),native_HIA_text_address:bases[0],external_relocations:0,nonexecutable_stack:true,new_subject_calls:0};
}
