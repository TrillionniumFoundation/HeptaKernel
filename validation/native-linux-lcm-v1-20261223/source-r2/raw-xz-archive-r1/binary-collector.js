async function collectBinaryOriginal(prefix,path,pin) {
 const h=eval("(()=>{"+load("restored-integrity-helper-source")+";return {base64_decode,base64_encode,sha256_bytes,git_blob_sha};})()");
 const parsed=r=>r.structuredContent??JSON.parse(r.content.filter(x=>x.type==="text").map(x=>x.text).join("\n"));
 const before=await tools.mcp__codex_apps__h_file_info({host:"desktop",path});
 store(prefix+"-before-response",before);
 if(before.isError)throw Error("binary before info "+path);
 const info=parsed(before);
 if(info.path!==path||info.size!==pin.bytes||info.sha256!==pin.sha256||info.mode!==pin.mode||info.version!==pin.version||info.metadata.link_count!==1)throw Error("binary original metadata mismatch "+path);
 let off=0;const pages=[],parts=[],checks=[];
 do {
  const r=await tools.mcp__codex_apps__h_binary_read({host:"desktop",path,expected_version:pin.version,offset:off,limit:65535});
  pages.push(r);store(prefix+"-pages",pages);
  if(r.isError)throw Error("binary page read "+path);
  const p=parsed(r),raw=h.base64_decode(p.data_base64);
  if(p.path!==path||p.version!==pin.version||p.size!==pin.bytes||p.offset!==off||
     !Number.isSafeInteger(p.next_offset)||p.next_offset!==off+raw.length||
     raw.length>65535||h.sha256_bytes(raw)!==p.chunk_sha256||
     p.eof!==(p.next_offset===pin.bytes)||(!p.eof&&raw.length===0))throw Error("binary page identity "+path);
  parts.push(raw);checks.push({offset:off,bytes:raw.length,next_offset:p.next_offset,chunk_sha256:p.chunk_sha256,version:p.version,eof:p.eof});
  store(prefix+"-page-checks",checks);
  off=p.next_offset;if(p.eof)break;
 }while(true);
 const bytes=new Uint8Array(pin.bytes);let pos=0;for(const part of parts){bytes.set(part,pos);pos+=part.length;}
 if(pos!==pin.bytes||h.sha256_bytes(bytes)!==pin.sha256)throw Error("binary whole identity "+path);
 const fullBase64=h.base64_encode(bytes);
 if(h.sha256_bytes(h.base64_decode(fullBase64))!==pin.sha256)throw Error("binary base64 roundtrip "+path);
 const id={bytes:pin.bytes,sha256:pin.sha256,git_blob_sha:h.git_blob_sha(bytes),path,mode:pin.mode,version:pin.version,link_count:1};
 const after=await tools.mcp__codex_apps__h_file_info({host:"desktop",path});
 store(prefix+"-after-response",after);if(after.isError)throw Error("binary after info "+path);
 const last=parsed(after);
 if(last.path!==path||last.size!==info.size||last.sha256!==info.sha256||last.mode!==info.mode||last.version!==info.version||last.metadata.link_count!==1)throw Error("binary changed after full read "+path);
 store(prefix+"-base64",fullBase64);store(prefix+"-identity",id);
 store(prefix+"-capture",{before,pages,after,identity:id,page_checks:checks});
 return id;
}
