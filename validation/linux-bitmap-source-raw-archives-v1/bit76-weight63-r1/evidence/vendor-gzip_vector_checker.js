function replayBoundedGzipVerifier(T,I) {
 "use strict";
 const checks=[],ck=(name,ok)=>{if(!ok)throw Error("vector: "+name);checks.push({check:name,pass:true});};
 const pinned={pako:"e1bfb8f41b13481aee59177aa305b237ba7c296a",jssha:"65dc584be7ff14356dd2a9936c37605141b28283",consumer:"b4a03bca4c393fa869eaad394aab9f657985ef0c"};
 for(const [role,git] of Object.entries(pinned))ck(role+" exact source identity",I.identity(T[role]).git_blob===git);
 const loadUMD=text=>eval("(function(){const module={exports:{}};const exports=module.exports;const define=undefined;"+text+";return module.exports;})()");
 const pako=loadUMD(T.pako),JsSHA=loadUMD(T.jssha),make=eval("("+T.consumer+")");
 const hexBytes=s=>new Uint8Array(s.match(/../g)?.map(x=>parseInt(x,16))||[]);
 const bytes=s=>new Uint8Array(I.utf8(s));
 const id=b=>{const x=I.identity(b);return{bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob};};
 const expected=(gz,raw)=>({compressed:id(gz),raw:{...id(raw),newline_count:raw.reduce((s,b)=>s+(b===10),0),ends_with_newline:raw.length>0&&raw[raw.length-1]===10}});
 const decode=(gz,raw,step,custom)=>{
  const v=make(pako,JsSHA,custom||expected(gz,raw));
  for(let o=0;o<gz.length;o+=step)v.push(gz.subarray(o,Math.min(gz.length,o+step)),o);
  return v.finish();
 };
 const reject=(name,fn)=>{let rejected=false;try{fn();}catch{rejected=true;}ck(name,rejected);};
 const fixture=JSON.parse(T.vectors),joined=new Uint8Array(I.base64Decode(fixture.upstream.base64));
 ck("whole official binary fixture",I.identity(joined).git_blob==="ddafe9ed6903695c27a3abe68cb86ac1aba666c0");
 for(let k=0;k<2;k++){
  const f=fixture.members[k],gz=new Uint8Array(I.base64Decode(f.compressed_base64)),raw=bytes(Array.from({length:10},(_,i)=>String(k*10+i)).join("\n"));
  ck(f.name+" exact expected raw text",I.utf8Decode(raw)===f.raw_text);
  ck(f.name+" exact slice of official fixture",Array.from(gz).every((b,j)=>b===joined[f.source_offset+j]));
  ck(f.name+" independent frozen expectations",I.canonical(expected(gz,raw))===I.canonical(f.expected));
  const deflateOffset=16;ck(f.name+" original FNAME boundary",gz[10]===49+k&&gz[11]===46&&gz[12]===116&&gz[13]===120&&gz[14]===116&&gz[15]===0);ck(f.name+" declared Huffman block type",((gz[deflateOffset]>>>1)&3)===(k===0?1:2));
  for(const step of [1,2,7,13,64,65536]){const r=decode(gz,raw,step);ck(f.name+" chunk "+step,r.status==="PASS_COMPLETE_BYTES"&&r.maximum_output_chunk_bytes<=65536&&r.raw_bytes_retained===0);}
 }
 const crcSlow=a=>{let c=0xffffffff;for(const b of a){c^=b;for(let k=0;k<8;k++)c=(c&1)?0xedb88320^(c>>>1):c>>>1;}return(c^0xffffffff)>>>0;};
 ck("CRC32 known check string",crcSlow(bytes("123456789"))===0xcbf43926);
 const stored=raw=>{
  const blocks=Math.max(1,Math.ceil(raw.length/65535)),out=new Uint8Array(10+5*blocks+raw.length+8);
  out.set([31,139,8,0,0,0,0,0,0,255]);let p=10,q=0;
  for(let k=0;k<blocks;k++){const n=Math.min(65535,raw.length-q),inv=(~n)&65535;out.set([k===blocks-1?1:0,n&255,n>>>8,inv&255,inv>>>8],p);p+=5;out.set(raw.subarray(q,q+n),p);p+=n;q+=n;}
  const crc=crcSlow(raw);out.set([crc&255,crc>>>8&255,crc>>>16&255,crc>>>24,raw.length&255,raw.length>>>8&255,raw.length>>>16&255,raw.length>>>24],p);return out;
 };
 for(const n of [0,1,55,56,63,64,65,65535,65536,131073]){
  const raw=Uint8Array.from({length:n},(_,i)=>(i*131+7)&255),gz=stored(raw);
  for(const step of n<100?[1,7,65536]:[257,65536]){
   const r=decode(gz,raw,step);ck("RFC1951 stored blocks "+n+"/"+step,r.raw.sha256===I.sha256(raw)&&r.raw.git_blob===I.gitBlob(raw)&&r.compressed.git_blob===I.gitBlob(gz));
  }
 }
 const hashVectors=[["","da39a3ee5e6b4b0d3255bfef95601890afd80709","e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
 ["abc","a9993e364706816aba3e25717850c26c9cd0d89d","ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
 ["a".repeat(1000000),"34aa973cd4c4daa4f61eeb2bdbad27316534016f","cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"]];
 for(let k=0;k<hashVectors.length;k++){
  const [s,e1,e256]=hashVectors[k],raw=bytes(s);
  for(const step of [55,64,65536]){
   const h1=new JsSHA("SHA-1","UINT8ARRAY"),h256=new JsSHA("SHA-256","UINT8ARRAY");
   for(let o=0;o<raw.length;o+=step){const part=raw.subarray(o,Math.min(raw.length,o+step));h1.update(part);h256.update(part);}
   ck("SHA known vector "+k+"/"+step,h1.getHash("HEX")===e1&&h256.getHash("HEX")===e256);
  }
 }
 const raw=bytes("123456789\n"),gz=stored(raw),orig=expected(gz,raw);
 const corrupted=(at,xor)=>{const c=gz.slice();c[at]^=xor;return c;};
 for(const [name,at,xor]of [["CRC",gz.length-8,1],["ISIZE",gz.length-4,1],["magic",0,1],["compression method",2,1],["reserved flags",3,128],["reserved DEFLATE block",10,6]]){
  const c=corrupted(at,xor);reject("reject corrupt "+name,()=>decode(c,raw,7));
 }
 for(let cut=1;cut<=9;cut++){const c=gz.slice(0,-cut);reject("reject truncation "+cut,()=>decode(c,raw,7));}
 for(const extra of [new Uint8Array([0]),new Uint8Array([255]),gz]){
  const c=new Uint8Array(gz.length+extra.length);c.set(gz);c.set(extra,gz.length);
  reject("reject trailing "+extra.length+" bytes",()=>decode(c,raw,65536));
 }
 const allraw=bytes(fixture.members.map(f=>f.raw_text).join(""));
 reject("reject official concatenated gzip members",()=>decode(joined,allraw,65536));
 for(const [side,key,value]of [["raw","sha256","0".repeat(64)],["compressed","sha256","0".repeat(64)],["raw","git_blob","0".repeat(40)],["compressed","git_blob","0".repeat(40)],["raw","bytes",raw.length-1],["raw","bytes",raw.length+1],["raw","newline_count",0],["raw","ends_with_newline",false]]){
  const e=JSON.parse(JSON.stringify(orig));e[side][key]=value;reject("reject wrong "+side+"."+key,()=>decode(gz,raw,7,e));
 }
 reject("reject offset gap",()=>make(pako,JsSHA,orig).push(gz,1));
 reject("reject empty page",()=>make(pako,JsSHA,orig).push(new Uint8Array(0),0));
 reject("reject overlarge page",()=>make(pako,JsSHA,orig).push(new Uint8Array(65537),0));
 reject("reject premature finish",()=>make(pako,JsSHA,orig).finish());
 {const v=make(pako,JsSHA,orig);v.push(gz,0);v.finish();reject("reject second finalization",()=>v.finish());reject("reject bytes after EOF",()=>v.push(new Uint8Array([0]),gz.length));}
 return {schema:"heptakernel.pako-streaming-consumer-known-vector-review.v1",status:"PASS_KNOWN_VECTORS_ONLY",checks,check_count:checks.length,pako_version:"2.2.0",jssha_version:"3.3.1",actual_archive_decompression:"PENDING",whole_decompressed_data_retained:false,H_calls:0,producer_starts:0};
}
