function inspectElf(raw,I){
 const b=raw instanceof Uint8Array?raw:new Uint8Array(raw),d=new DataView(b.buffer,b.byteOffset,b.byteLength);
 function require(ok,label){if(!ok)throw Error("ELF: "+label);}
 function bounds(at,n){require(Number.isSafeInteger(at)&&Number.isSafeInteger(n)&&at>=0&&n>=0&&at+n<=b.length,"range "+at+"/"+n);}
 const u16=at=>{bounds(at,2);return d.getUint16(at,true);},u32=at=>{bounds(at,4);return d.getUint32(at,true);};
 const u64=at=>{bounds(at,8);const v=d.getBigUint64(at,true);require(v<=BigInt(Number.MAX_SAFE_INTEGER),"large scalar");return Number(v);};
 const signed64=at=>{bounds(at,8);const v=d.getBigInt64(at,true);require(v>=BigInt(Number.MIN_SAFE_INTEGER)&&v<=BigInt(Number.MAX_SAFE_INTEGER),"large signed scalar");return Number(v);};
 function asciiz(data,at){require(at>=0&&at<data.length,"string offset");let end=at;while(end<data.length&&data[end]!==0)end++;require(end<data.length,"unterminated name");let s="";for(let i=at;i<end;i++){require(data[i]<128,"non-ASCII name");s+=String.fromCharCode(data[i]);}return s;}
 bounds(0,64);require(Array.from(b.slice(0,7)).join(",")==="127,69,76,70,2,1,1","header");require(u16(18)===62&&u32(20)===1&&u16(52)===64,"machine/version/header width");
 const type=u16(16),entry=u64(24),shoff=u64(40),width=u16(58),count=u16(60),names=u16(62);
 require(width===64&&count>0&&count<=4096&&names>0&&names<count,"section census");bounds(shoff,count*width);
 const sections=[];
 for(let i=0;i<count;i++){const at=shoff+i*width;const x={index:i,nameOffset:u32(at),type:u32(at+4),flags:u64(at+8),address:u64(at+16),offset:u64(at+24),size:u64(at+32),link:u32(at+40),info:u32(at+44),alignment:u64(at+48),stride:u64(at+56)};if(x.type!==8)bounds(x.offset,x.size);else require(x.size===0,"nonempty NOBITS");x.data=b.slice(x.offset,x.offset+x.size);x.sha256=I.sha256(x.data);sections.push(x);}
 const stringData=sections[names].data;require(sections[names].type===3,"section string type");
 const seen=new Set();for(const x of sections){x.name=asciiz(stringData,x.nameOffset);require(!seen.has(x.name),"duplicate section");seen.add(x.name);}
 const byName=Object.fromEntries(sections.map(x=>[x.name,x])),symbolTables={};
 for(const x of sections.filter(s=>s.type===2||s.type===11)){
  require(x.stride===24&&x.size%24===0&&x.link<count&&sections[x.link].type===3,"symbol table shape");
  const rows=[],strings=sections[x.link].data;
  for(let at=x.offset;at<x.offset+x.size;at+=24){const nameOffset=u32(at);rows.push({index:rows.length,nameOffset,name:asciiz(strings,nameOffset),info:b[at+4],other:b[at+5],section:u16(at+6),value:u64(at+8),size:u64(at+16)});}
  symbolTables[x.name]=rows;
 }
 const programs=[],phoff=u64(32),phwidth=u16(54),phcount=u16(56);
 if(phcount){require(phwidth===56&&phcount<=32,"program table");bounds(phoff,phwidth*phcount);for(let i=0;i<phcount;i++){const at=phoff+i*phwidth;const x={type:u32(at),flags:u32(at+4),offset:u64(at+8),address:u64(at+16),physical:u64(at+24),size:u64(at+32),memory:u64(at+40),alignment:u64(at+48)};bounds(x.offset,x.size);require(x.size<=x.memory,"program file/memory");programs.push(x);}}
 const dynamic=[];if(byName[".dynamic"]){const s=byName[".dynamic"];require(s.stride===16&&s.size%16===0,"dynamic shape");for(let at=s.offset;at<s.offset+s.size;at+=16)dynamic.push({tag:signed64(at),value:u64(at+8)});}
 return {type,entry,sections,byName,symbolTables,programs,dynamic,bytes:b.length,sha256:I.sha256(b),git_blob:I.gitBlob(b)};
}

function verifyCapturedElf(p,I){
const parser=eval("("+load(p+"elf_parser_source")+")");
const raw=i=>{const v=load(p+"artifact_"+String(i).padStart(2,"0"));return new Uint8Array(v.data_base64!==undefined?I.base64Decode(v.data_base64):I.utf8(v.text));};
const e=Object.fromEntries([0,3,6,7].map(i=>[i,parser(raw(i),I)])),r=load(p+"report_object"),checks=[];
const check=(name,value,detail={})=>{checks.push({name,passed:!!value,...detail});store(p+"elf_checks",checks);if(!value)throw Error(name);};
const equal=(a,b)=>a.length===b.length&&Array.from(a).every((v,i)=>v===b[i]);
const u64=(b,o)=>Number(new DataView(b.buffer,b.byteOffset,b.byteLength).getBigUint64(o,true));
const u32=(b,o)=>new DataView(b.buffer,b.byteOffset,b.byteLength).getUint32(o,true);
const name="native_linux_reciprocal_scale_v1";
check("28 complete artifacts equal actual report",load(p+"artifact_plan").length===28&&load(p+"artifact_plan").every(x=>load(p+x.key+"_report_equal")));
check("both compiler outputs equal whole subject object",equal(raw(0),raw(1))&&equal(raw(0),raw(2)));
check("both compiler inputs equal whole frozen HIA",equal(raw(24),raw(27))&&I.gitBlob(raw(24))==="b75005dcdd41d26dab968134fe0eabc27253a79e");
check("whole subject text identical object/library/decoder",equal(e[0].byName[".text"].data,e[3].byName[".text"].data)&&equal(e[0].byName[".text"].data,raw(4))&&raw(4).length===271&&I.sha256(raw(4))===r.text_binding.text_sha256);
check("whole ABI352 identical object/library",e[0].byName[".hia.abi"].size===352&&equal(e[0].byName[".hia.abi"].data,e[3].byName[".hia.abi"].data));
const abi=new Uint8Array(352),av=new DataView(abi.buffer),put=(o,v)=>av.setBigUint64(o,BigInt(v),true);
abi.set(I.utf8("HIALVW01"));put(8,1);put(16,1);put(24,320);put(32,2);put(40,name.length);put(48,2);put(56,1);put(64,8);put(72,1);put(80,1);abi.set(I.utf8(name),200);put(328,2);put(336,0);put(344,1);
check("full ABI fixed scalar record and zero unused bytes",equal(abi,e[0].byName[".hia.abi"].data));
check("object export exact212/59",e[0].symbolTables[".symtab"].some(x=>x.name===name&&x.info===18&&x.other===0&&x.section===e[0].byName[".text"].index&&x.value===212&&x.size===59));
check("library export both tables exact4308/59",[".symtab",".dynsym"].every(t=>e[3].symbolTables[t].some(x=>x.name===name&&x.info===18&&x.other===0&&x.section===e[3].byName[".text"].index&&x.value===4308&&x.size===59)));
check("no subject nonempty relocation",[0,3].every(i=>e[i].sections.every(s=>![4,9].includes(s.type)||s.size===0)));
check("only executable section text",[0,3].every(i=>e[i].sections.filter(s=>(s.flags&4)&&s.size).map(s=>s.name).join()===".text"));
check("library ET_DYN entryzero",e[3].type===3&&e[3].entry===0);
check("only expected nonempty allocated library sections",e[3].sections.every(s=>!(s.flags&2)||!s.size||[".text",".dynamic",".dynsym",".dynstr",".gnu.hash"].includes(s.name)));
check("allowed program types and flags",e[3].programs.every(s=>[1,2,0x6474e551,0x6474e552].includes(s.type)&&[4,5,6].includes(s.flags)));
const loads=e[3].programs.filter(s=>s.type===1),execs=loads.filter(s=>s.flags&1);
check("one exact text executable segment",execs.length===1&&execs[0].offset===4096&&execs[0].address===4096&&execs[0].size===271&&execs[0].memory===271&&execs[0].flags===5);
check("load file/memory/physical exact spans and4096 alignment",loads.every(s=>s.offset===s.address&&s.address===s.physical&&s.size===s.memory&&s.alignment===4096));
const spans=loads.filter(s=>s.size).map(s=>[s.address,s.address+s.size]).sort((a,b)=>a[0]-b[0]);
check("no overlap among loaded spans",spans.every((s,i)=>i===0||spans[i-1][1]<=s[0]));
check("nonexecutable empty stack segment",e[3].programs.filter(s=>s.type===0x6474e551).length===1&&e[3].programs.filter(s=>s.type===0x6474e551).every(s=>s.flags===6&&s.size===0&&s.memory===0));
const dyn=e[3].dynamic,nonzero=dyn.filter(x=>x.tag!==0),tags=nonzero.map(x=>x.tag).sort((a,b)=>a-b);
check("exact dynamic tags exclude dependencies and initializers",JSON.stringify(tags)===JSON.stringify([5,6,10,11,16,30,0x6ffffef5].sort((a,b)=>a-b))&&new Set(tags).size===tags.length);
check("all terminal dynamic slots zero",dyn.findIndex(x=>x.tag===0)===nonzero.length&&dyn.slice(nonzero.length).every(x=>x.tag===0&&x.value===0));
const dv=Object.fromEntries(nonzero.map(x=>[x.tag,x.value])),secs=e[3].byName;
check("dynamic pointers and widths exact",dv[5]===secs[".dynstr"].address&&dv[6]===secs[".dynsym"].address&&dv[10]===secs[".dynstr"].size&&dv[11]===24&&dv[16]===0&&dv[30]===2&&dv[0x6ffffef5]===secs[".gnu.hash"].address);
for(const [n,t,f] of [[".dynstr",3,2],[".dynsym",11,2],[".gnu.hash",0x6ffffff6,2],[".dynamic",6,3]]){const s=secs[n],cover=loads.filter(x=>x.address<=s.address&&s.address+s.size<=x.address+x.size);check("loaded section "+n,s.type===t&&s.flags===f&&s.offset===s.address&&cover.length===1&&cover[0].flags===(f&1?6:4));}
check("dynamic program exact table span",e[3].programs.filter(s=>s.type===2).length===1&&e[3].programs.filter(s=>s.type===2).every(s=>s.offset===secs[".dynamic"].offset&&s.address===secs[".dynamic"].address&&s.size===secs[".dynamic"].size&&s.memory===s.size));
check("dynamic section links exact",secs[".dynamic"].link===secs[".dynstr"].index&&secs[".dynsym"].link===secs[".dynstr"].index&&secs[".gnu.hash"].link===secs[".dynsym"].index);
check("only one dynamic string and one export after zero symbol",equal(secs[".dynstr"].data,I.utf8("\0"+name+"\0"))&&secs[".dynsym"].size===48&&secs[".dynsym"].data.slice(0,24).every(x=>x===0));
const gh=secs[".gnu.hash"].data,nb=u32(gh,0),first=u32(gh,4),bc=u32(gh,8),shift=u32(gh,12);
check("GNUhash header",nb>0&&first===1&&bc>0&&bc<=4096&&(bc&(bc-1))===0&&shift<32&&gh.length===16+8*bc+4*nb+4);
let hash=5381;for(const octet of I.utf8(name))hash=(Math.imul(33,hash)+octet)>>>0;
const expectedHash=new Uint8Array(gh.length),hd=new DataView(expectedHash.buffer);[nb,first,bc,shift].forEach((x,i)=>hd.setUint32(i*4,x,true));
hd.setBigUint64(16+8*(Math.floor(hash/64)%bc),(1n<<BigInt(hash%64))|(1n<<BigInt((hash>>>shift)%64)),true);hd.setUint32(16+8*bc+4*(hash%nb),1,true);hd.setUint32(16+8*bc+4*nb,(hash|1)>>>0,true);
check("whole GNUhash recomputed",equal(gh,expectedHash));
check("no named undefined symbol subject object/library",[0,3].every(i=>Object.values(e[i].symbolTables).every(rows=>rows.every(x=>!x.name||x.section!==0))));
check("whole gate output object equal",equal(raw(6),raw(8)));
check("gate complete object text identical linked",equal(e[6].byName[".text"].data,e[7].byName[".text"].data)&&e[7].byName[".text"].sha256===r.graph.prelink.native_gate.loaded_complete_text_sha256);
check("gate onlyf0 export",e[7].symbolTables[".dynsym"].filter(x=>x.name).map(x=>x.name).join()==="f0");
check("gate no imports or nonempty relocations",[6,7].every(i=>Object.values(e[i].symbolTables).every(rows=>rows.every(x=>!x.name||x.section!==0))&&e[i].sections.every(s=>![4,9].includes(s.type)||s.size===0)));
const bundle=raw(11);check("full bundle exact one subject",equal(bundle.slice(0,8),I.utf8("HIALVS01"))&&u64(bundle,8)===1&&u64(bundle,16)===32&&u64(bundle,24)===raw(0).length&&equal(bundle.slice(32),raw(0)));
const gout=raw(10);check("full256 gate output exact census and padding",gout.length===256&&equal(gout.slice(0,8),I.utf8("HIALVO01"))&&u64(gout,8)===1&&u64(gout,16)===1&&u64(gout,24)===0&&u64(gout,32)===0&&gout.slice(40).every(x=>x===0));
check("whole gate HIA frozen source",load(p+"artifact_12").identity.git_blob==="1ad182d03e3d8433602a78024cf86f449e985597"&&load(p+"artifact_12").identity.sha256===r.graph.prelink.native_gate.source_sha256);
const summary={scope:"Pure JavaScript original-byte inspection; zero new compilers/decoders/subject executions",subject:{bytes:raw(0).length,git_blob:I.gitBlob(raw(0)),text_bytes:271,text_sha256:I.sha256(raw(4)),abi_bytes:352,abi_sha256:I.sha256(abi),export:name,object_offset:212,linked_offset:4308,export_bytes:59},gate:{object_bytes:raw(6).length,library_bytes:raw(7).length,text_bytes:e[6].byName[".text"].size,text_sha256:e[6].byName[".text"].sha256},checks:checks.length};
store(p+"elf_summary",summary);return summary;
}
