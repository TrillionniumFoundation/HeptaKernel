// SPDX-License-Identifier: GPL-2.0-only
// The function below was evaluated on the preserved log as data. H supplies
// identityData, utf8Data, encode64Data, decode64Data from immutable helper
// bundle 3298730f2e5fb844cbc9b0d877f0c02387c53bcc; no project methods run.
function decodeOriginalModelLog(log,H) {
  const required=["ci-report.json","models.stdout","models.stderr","binding-receipt.json","binding-readback.json","stream-summary.json","emitter-report.json","emitter-counters.json","execution-start.json","execution-terminal.json"];
  const need=(ok,m)=>{if(!ok)throw Error(m);};
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const keys=(x,names)=>need(x&&typeof x==="object"&&!Array.isArray(x)&&same(Object.keys(x).sort(),names.slice().sort()),"protocol fields");
  const whole=H.identityData(H.utf8Data(log));
  need(whole.bytes===244148&&whole.sha256==="ab36d8fca25e2f42167e87bc5a5cb63146aeba723cb76dfe47e9533c3ddd781f"&&whole.git_blob==="3bbb17a2c18f716e6ae71069e220d59ea6c4f447","fixed original decoded log");
  const rows=[];
  for(const [i,line] of log.split("\n").entries()) {
    const m=line.match(/^\uFEFF?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+Z) O32-MODEL-(SESSION-END|SESSION|BEGIN|PART|END) (\{.*\})$/);
    if(m)rows.push({line:i+1,time:m[1],tag:m[2],data:JSON.parse(m[3])});
    else need(!line.match(/^\uFEFF?\d{4}-.*Z O32-MODEL-/),"malformed protocol line");
  }
  need(rows.length===39&&rows[0].tag==="SESSION"&&rows.at(-1).tag==="SESSION-END","one complete39-record transport");
  need(rows.every((r,i)=>i===0||r.line===rows[i-1].line+1),"contiguous protocol records");
  const start=rows[0].data,end=rows.at(-1).data;
  need(start.context.run_id==="50426370868"&&start.context.run_attempt===1&&start.context.head_sha==="87212a441f610a90d4e29c797c0a1b911977ecf3"&&start.context.repository==="TrillionniumFoundation/HeptaKernel"&&start.context.ref==="refs/heads/codex/hia-shared-vm-8180"&&start.context.event==="push","original run context");
  need(same(end.context,start.context)&&start.mode==="READ_EXISTING_SAVED_OUTPUTS_ONLY"&&start.binder_invocations===0&&start.model_emitter_invocations===0&&end.binder_invocations===0&&end.model_emitter_invocations===0&&end.subject_calls===0,"export-only transport");
  need(start.request.git_blob==="f3306d8e51d060c57d3f8ad7131f68921b6af0a3"&&start.request.bytes===12578&&start.request.sha256==="b189863c7b5ada2f4c5d4804aaae5bd3fb8fb4e17db5d2dea3d656f29a6d0364","fixed request");
  need(start.runner_source.git_blob==="d8128293c66b5c794df8b86f1f5d9280f9176d29"&&start.runner_source.bytes===41718&&start.runner_source.sha256==="528be00bd73bfd55b6de5465c4da5e3c216db2e1f82180c3cec160a1beab1cf3","fixed controller");
  need(same(start.required_paths,required)&&same(start.optional_paths_present,[])&&start.prechecked_files===10&&start.prechecked_raw_bytes===157076,"full saved inventory");
  need(end.complete===true&&same(end.missing,[])&&same(end.failure_markers,[])&&end.native_qualified===false,"complete unqualified export");
  const inventory=start.saved_output_inventory;
  need(inventory.file_count===10&&inventory.bytes===157076&&inventory.case_root_archives_written===0&&same(Object.keys(inventory.files).sort(),required.slice().sort()),"scene inventory");
  let at=1,total=0,parts=0;
  const files=[],metas=[];
  for(const name of required) {
    need(rows[at].tag==="BEGIN","BEGIN order");
    const meta=rows[at++].data;
    keys(meta,["bytes","chunk_bytes","git_blob","parts","path","sha256"]);
    need(meta.path===name&&Number.isSafeInteger(meta.bytes)&&meta.bytes>=0&&meta.bytes<=131072&&meta.chunk_bytes===12288&&meta.parts===Math.ceil(meta.bytes/12288),"bounded file metadata");
    const content=new Uint8Array(meta.bytes);
    for(let j=0;j<meta.parts;j++) {
      need(rows[at].tag==="PART","PART order");
      const part=rows[at++].data;
      keys(part,["base64","bytes","offset","ordinal","path"]);
      const length=Math.min(12288,meta.bytes-j*12288);
      need(part.path===name&&part.ordinal===j&&part.offset===j*12288&&part.bytes===length&&typeof part.base64==="string"&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(part.base64),"ordered canonical chunk");
      const decoded=H.decode64Data(part.base64);
      need(decoded.length===length&&H.encode64Data(decoded)===part.base64,"canonical complete base64");
      content.set(decoded,part.offset);parts++;
    }
    need(rows[at].tag==="END"&&same(rows[at++].data,meta),"matching END");
    const id=H.identityData(content);
    for(const k of ["bytes","sha256","git_blob"])need(id[k]===meta[k]&&id[k]===inventory.files[name][k],"whole original file identity");
    need(inventory.files[name].mode===384,"recorded original mode0600");
    const text=decodeURIComponent(Array.from(content,b=>"%"+b.toString(16).padStart(2,"0")).join(""));
    need(same(H.identityData(H.utf8Data(text)),id),"lossless strict UTF8 roundtrip");
    files.push({path:name,text,...id,original_mode:384});metas.push(meta);total+=id.bytes;
  }
  need(at===rows.length-1&&same(end.files,metas)&&total===157076&&parts===17,"complete final inventory");
  return {files,session:start,session_end:end,transport_records:rows.length,base64_parts:parts,total_bytes:total,first_log_line:rows[0].line,last_log_line:rows.at(-1).line,body_JSON_reserialized:false};
}
