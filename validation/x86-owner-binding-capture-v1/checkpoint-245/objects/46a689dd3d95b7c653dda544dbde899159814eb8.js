function createGzipVerifierWithRawCallback(pako,JsSHA,expected,onRawChunk) {
 "use strict";
 const check=(condition,label)=>{if(!condition)throw Error("gzip-byte-verifier: "+label);};
 const safe=n=>Number.isSafeInteger(n)&&n>=0;
 const hex=(s,n)=>typeof s==="string"&&new RegExp("^[0-9a-f]{"+n+"}$").test(s);
 check(pako&&typeof pako.Inflate==="function"&&typeof JsSHA==="function","fixed vendor APIs");
 check(typeof onRawChunk==="function","explicit synchronous raw-byte consumer");
 check(expected&&expected.compressed&&expected.raw,"two expected identities");
 const cp=expected.compressed,rp=expected.raw;
 check(safe(cp.bytes)&&cp.bytes>=18&&safe(rp.bytes)&&safe(rp.newline_count),"bounded byte and line counts");
 check(hex(cp.sha256,64)&&hex(rp.sha256,64),"SHA256 expectations");
 for(const x of [cp,rp])if(x.git_blob!==undefined)check(hex(x.git_blob,40),"optional Git expectation");
 check(typeof rp.ends_with_newline==="boolean","line termination expectation");
 const ascii=s=>{const a=new Uint8Array(s.length);for(let j=0;j<s.length;j++){check(s.charCodeAt(j)<128,"ASCII hash header");a[j]=s.charCodeAt(j);}return a;};
 const csha=new JsSHA("SHA-256","UINT8ARRAY"),cgit=new JsSHA("SHA-1","UINT8ARRAY");
 const rsha=new JsSHA("SHA-256","UINT8ARRAY"),rgit=new JsSHA("SHA-1","UINT8ARRAY");
 cgit.update(ascii("blob "+cp.bytes+"\0"));rgit.update(ascii("blob "+rp.bytes+"\0"));
 const table=new Uint32Array(256);for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=(c&1)?0xedb88320^(c>>>1):c>>>1;table[n]=c>>>0;}
 let inCount=0,outCount=0,lines=0,last=-1,crc=0xffffffff,endStatus=null,endCalls=0,finished=false,maxOutputChunk=0,pageCount=0;
 const first=new Uint8Array(3),tail=new Uint8Array(8);
 const inflator=new pako.Inflate({windowBits:31,chunkSize:65536});
 inflator.onData=function(chunk) {
  check(chunk instanceof Uint8Array&&chunk.length<=65536,"bounded byte-only output");
  check(safe(outCount+chunk.length)&&outCount+chunk.length<=rp.bytes,"output cannot exceed frozen raw size");
  rsha.update(chunk);rgit.update(chunk);outCount+=chunk.length;maxOutputChunk=Math.max(maxOutputChunk,chunk.length);
  for(let j=0;j<chunk.length;j++){const b=chunk[j];crc=table[(crc^b)&255]^(crc>>>8);if(b===10)lines++;last=b;}
  onRawChunk(chunk,outCount-chunk.length);
 };
 inflator.onEnd=function(status){endStatus=status;endCalls++;this.err=status;this.msg=this.strm.msg;};
 return {
  push:function(chunk,offset) {
   check(!finished&&endCalls===0,"no bytes after completed member");
   check(chunk instanceof Uint8Array&&chunk.length>0&&chunk.length<=65536,"bounded nonempty input page");
   check(offset===inCount&&inCount+chunk.length<=cp.bytes,"exact original byte order");
   for(let j=0;j<chunk.length;j++){const n=inCount+j;if(n<3)first[n]=chunk[j];tail[n&7]=chunk[j];}
   csha.update(chunk);cgit.update(chunk);inCount+=chunk.length;pageCount++;
   const final=inCount===cp.bytes,ok=inflator.push(chunk,final);
   check(ok===true,"inflate accepted complete page and checksum");
   if(!final)check(endCalls===0&&!inflator.ended,"member must cover entire compressed identity");
   if(final)check(inflator.ended&&endCalls===1&&endStatus===0,"one complete CRC-checked gzip member");
   return {input_bytes:inCount,output_bytes:outCount,pages:pageCount,complete:final};
  },
  finish:function() {
   check(!finished,"single finalization");finished=true;
   check(inCount===cp.bytes&&outCount===rp.bytes,"complete compressed and raw lengths");
   check(first[0]===31&&first[1]===139&&first[2]===8,"gzip DEFLATE header");
   check(inflator.ended&&endCalls===1&&endStatus===0,"successful full EOF");
   check(inflator.strm.avail_in===0&&inflator.strm.total_in===cp.bytes&&inflator.strm.total_out===rp.bytes,"no trailing bytes or additional member");
   const trailer=new Uint8Array(8);for(let j=0;j<8;j++)trailer[j]=tail[(inCount-8+j)&7];
   const u32=(a,o)=>(a[o]|a[o+1]<<8|a[o+2]<<16|a[o+3]<<24)>>>0;
   const crc32=(crc^0xffffffff)>>>0;
   check(u32(trailer,0)===crc32,"independent complete CRC32 equals gzip trailer");
   check(u32(trailer,4)===rp.bytes%4294967296,"complete ISIZE equals gzip trailer");
   const compressed={bytes:inCount,sha256:csha.getHash("HEX"),git_blob:cgit.getHash("HEX")};
   const raw={bytes:outCount,sha256:rsha.getHash("HEX"),git_blob:rgit.getHash("HEX"),crc32:crc32.toString(16).padStart(8,"0"),newline_count:lines,ends_with_newline:last===10};
   check(compressed.sha256===cp.sha256&&raw.sha256===rp.sha256,"both full SHA256 identities");
   if(cp.git_blob!==undefined)check(compressed.git_blob===cp.git_blob,"compressed Git identity");
   if(rp.git_blob!==undefined)check(raw.git_blob===rp.git_blob,"raw Git identity");
   check(lines===rp.newline_count&&(last===10)===rp.ends_with_newline,"all newline bytes and final byte");
   return {schema:"heptakernel.pako-independent-full-gzip-byte-verification.v1",status:"PASS_COMPLETE_BYTES",compressed,raw,input_pages:pageCount,maximum_output_chunk_bytes:maxOutputChunk,gzip_members:1,pako_crc_and_isize_checked:true,independent_crc_and_isize_checked:true,raw_bytes_retained:0,decompressed_content_evaluated:false,producer_starts:0};
  }
 };
}
