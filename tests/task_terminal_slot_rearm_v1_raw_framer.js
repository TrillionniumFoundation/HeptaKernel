function createBoundedAsciiJsonlFramer(maxLineBytes,maxRows,onLine){
 "use strict";
 const need=(v,s)=>{if(!v)throw Error("ascii-jsonl-framer: "+s);};
 need(Number.isSafeInteger(maxLineBytes)&&maxLineBytes>0&&maxLineBytes<=6971989&&Number.isSafeInteger(maxRows)&&maxRows>0&&typeof onLine==="function","fixed bounded framing contract");
 let pieces=[],pending=0,rows=0,total=0,last=-1,maximumLine=0,maximumChunk=0,done=false,failed=false;
 const text=a=>{let s="";for(let j=0;j<a.length;j+=8192)s+=String.fromCharCode(...a.subarray(j,j+8192));return s;};
 function protect(f){need(!done&&!failed,"single live stream");try{return f();}catch(e){failed=true;throw e;}}
 return{
  push:chunk=>protect(()=>{
   need(chunk instanceof Uint8Array&&chunk.length>0&&chunk.length<=65536,"bounded original byte chunk");need(Number.isSafeInteger(total+chunk.length),"bounded byte count");total+=chunk.length;maximumChunk=Math.max(maximumChunk,chunk.length);
   let start=0;
   for(let j=0;j<chunk.length;j++){
    const b=chunk[j];need(b===10||(b>=32&&b<=126),"canonical ASCII JSONL byte");last=b;
    if(b===10){
     const a=chunk.subarray(start,j);pieces.push(text(a));pending+=a.length;need(pending>0&&pending<=maxLineBytes,"nonempty bounded line");need(rows<maxRows,"original row bound");maximumLine=Math.max(maximumLine,pending);
     onLine(pieces.join(""),rows);rows++;pieces=[];pending=0;start=j+1;
    }
   }
   if(start<chunk.length){const a=chunk.subarray(start);pieces.push(text(a));pending+=a.length;need(pending<=maxLineBytes,"bounded pending line");}
   return{bytes:total,rows,pending_bytes:pending};
  }),
  finish:()=>protect(()=>{
   need(pending===0&&last===10&&rows===maxRows,"complete original rows and final LF");done=true;
   return{bytes:total,rows,maximum_line_bytes:maximumLine,maximum_chunk_bytes:maximumChunk,retained_bytes:0};
  })
 };
}
