async function captureAggregateBinaryArtifact(key,path,expected,expectedVersion){
 const I=eval(load("recovery-integrity-helpers").content),U=I.U,N=eval(load("collection-numeric-lexemes-text"));
 if(load(key+"-dispatched"))throw Error("binary capture was dispatched; inspect retained originals");
 store(key+"-dispatched",true);
 async function rec(kind,tool,request){const response=await tools[tool](request),s=JSON.stringify(response),r={kind,tool,state:"RETURNED",is_error:!!response.isError,request,request_text:JSON.stringify(request),original_response_text:s,original_response_identity:I.identity(s)};if(response.isError){store(key+"-failed-record",r);throw Error("binary capture original tool error");}return r;}
 const before=await rec("info","mcp__codex_apps__h_file_info",{host:"desktop",path});store(key+"-before",before);const b=U(JSON.parse(before.original_response_text));
 if(b.path!==path||b.size!==expected.bytes||b.sha256!==expected.sha256||b.mode!==384||b.metadata.link_count!==1||b.version!==expectedVersion)throw Error("gzip full expected metadata");
 const pages=[];let offset=0;const checkpoint=eval("("+load("root-capture-progress-checkpoint-source")+")");
 while(offset<b.size){const r=await rec("binary","mcp__codex_apps__h_binary_read",{host:"desktop",path,offset,limit:65536,expected_version:b.version}),v=U(JSON.parse(r.original_response_text)),bytes=I.base64Decode(v.data_base64);
 if(v.offset!==offset||v.next_offset!==offset+bytes.length||bytes.length===0||bytes.length>65536||v.path!==path||v.version!==b.version||v.size!==b.size||I.sha256(bytes)!==v.chunk_sha256||v.eof!==(v.next_offset===b.size))throw Error("gzip exact original page");
 pages.push(r);store(key+"-page-"+(pages.length-1),r);offset=v.next_offset;store(key+"-captured-offset",offset);if(pages.length%6===0||offset===b.size)await checkpoint(key,before,pages.slice(Math.floor((pages.length-1)/6)*6),expected,expectedVersion);if(pages.length%16===0)notify({artifact:path.split("/").pop(),captured_bytes:offset,total_bytes:b.size,pages:pages.length});
 }
 const after=await rec("info","mcp__codex_apps__h_file_info",{host:"desktop",path});store(key+"-after",after);
 if(before.original_response_text!==after.original_response_text||I.canonical(N(before.original_response_text,I))!==I.canonical(N(after.original_response_text,I)))throw Error("gzip metadata changed");
 const VB=eval("("+load("root-verify-complete-captured-binary-source")+")"),verified=VB(JSON.parse(before.original_response_text),JSON.parse(after.original_response_text),pages.map(x=>({original_response:JSON.parse(x.original_response_text)})),{path,...expected,mode:384});
 const capture={path,identity:verified.identity,version:b.version,before,pages,after,body_base64:I.base64Encode(verified.bytes),representation:"exact_complete_binary"};
 store(key+"-capture",capture);store(key+"-qualified",true);store(key+"-page-count",pages.length);return{identity:verified.identity,pages:pages.length,complete_bytes:true,original_responses:pages.length+2};
}