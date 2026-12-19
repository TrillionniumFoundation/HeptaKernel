// SPDX-License-Identifier: GPL-2.0-only
// Complete saved-byte transport reader. This never executes recovered artifacts.
function parseOrdinary32DataReadback(log, expected, H) {
  const need=(ok,message)=>{if(!ok)throw Error(message);};
  const paths=[
    "ci-report.json","restorer.stdout","restorer.stderr","recovery/restore-report.json",
    "recovery/restored/runtime-build/native/disk-exec/ordinary-admission/gate.o",
    "recovery/restored/runtime-build/native/disk-exec/ordinary-admission/gate.so"
  ];
  const keys=(value,names)=>value&&typeof value==="object"&&!Array.isArray(value)&&
    Object.keys(value).sort().join("\0")===[...names].sort().join("\0");
  const canonical=value=>JSON.stringify((function sort(x){
    if(Array.isArray(x))return x.map(sort);
    if(x&&typeof x==="object")return Object.fromEntries(Object.keys(x).sort().map(k=>[k,sort(x[k])]));
    return x;
  })(value));
  const identity=row=>keys(row,["bytes","sha256","git_blob"])&&Number.isSafeInteger(row.bytes)&&
    row.bytes>=0&&/^[0-9a-f]{64}$/.test(row.sha256)&&/^[0-9a-f]{40}$/.test(row.git_blob);
  const same=(a,b)=>canonical(a)===canonical(b);
  need(typeof log==="string"&&log.length<=16*1024*1024,"bounded complete job log");
  need(keys(expected,["context","request","runner_source","gates"]),"explicit transport expectations");
  need(identity(expected.request)&&identity(expected.runner_source),"whole request and reader-source pins");
  const contextKeys=["repository","ref","event","run_id","run_attempt","head_sha","scope"];
  need(keys(expected.context,contextKeys)&&expected.context.repository==="TrillionniumFoundation/HeptaKernel"&&
    expected.context.ref==="refs/heads/codex/hia-shared-vm-8180"&&expected.context.event==="push"&&
    typeof expected.context.run_id==="string"&&/^[1-9][0-9]*$/.test(expected.context.run_id)&&
    expected.context.run_attempt===1&&/^[0-9a-f]{40}$/.test(expected.context.head_sha),
    "original first-attempt context");
  need(keys(expected.gates,paths.slice(4)),"two exact original gate paths");
  for(const path of paths.slice(4)){
    const row=expected.gates[path];
    need(keys(row,["bytes","sha256"])&&Number.isSafeInteger(row.bytes)&&row.bytes>0&&
      row.bytes<=2*1024*1024&&/^[0-9a-f]{64}$/.test(row.sha256),"pinned whole gate data");
  }
  let session=null,terminal=null,current=null,ordinal=0,total=0,frames=0;
  const files=[],descriptors=[];
  for(const line of log.replace(/^\uFEFF/,"").split(/\r?\n/)){
    const plain=line.replace(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z /,"");
    if(!plain.startsWith("O32-DATA-"))continue;
    need(!terminal,"no protocol frames after session terminal");
    const match=/^O32-DATA-(SESSION-END|SESSION|MISSING|BEGIN|PART|END) (.+)$/.exec(plain);
    need(match,"complete known protocol line");
    const tag=match[1],value=JSON.parse(match[2]);
    need(canonical(value)===match[2],"canonical complete JSON frame; duplicate keys rejected");
    frames++;
    if(tag==="SESSION"){
      need(session===null&&frames===1&&current===null&&files.length===0,"one initial session");
      need(keys(value,["context","request","runner_source","mode","restorer_invocations","prechecked_files","prechecked_raw_bytes"])&&
        same(value.context,expected.context)&&same(value.request,expected.request)&&
        same(value.runner_source,expected.runner_source)&&value.mode==="READ_EXISTING_SAVED_OUTPUTS_ONLY"&&
        value.restorer_invocations===0&&value.prechecked_files===paths.length&&
        Number.isSafeInteger(value.prechecked_raw_bytes)&&value.prechecked_raw_bytes>=0&&
        value.prechecked_raw_bytes<=4*1024*1024,"exact prechecked saved-output session");
      session=value;
      continue;
    }
    need(session!==null,"session precedes every file");
    need(tag!=="MISSING","missing original saved file; not a complete handoff");
    if(tag==="BEGIN"){
      need(current===null&&files.length<paths.length,"one noninterleaved file");
      need(keys(value,["path","bytes","sha256","git_blob","parts","chunk_bytes"])&&
        value.path===paths[files.length]&&identity({bytes:value.bytes,sha256:value.sha256,git_blob:value.git_blob})&&
        value.bytes<=4*1024*1024&&value.chunk_bytes===12288&&
        value.parts===Math.ceil(value.bytes/12288),"exact ordered whole-file descriptor");
      if(value.path==="recovery/restore-report.json")need(value.bytes<=2*1024*1024,"bounded restoration receipt");
      if(expected.gates[value.path])need(value.bytes===expected.gates[value.path].bytes&&
        value.sha256===expected.gates[value.path].sha256,"original gate identity");
      need(total+value.bytes<=4*1024*1024,"whole exported-set raw-byte bound");
      current={descriptor:value,data:[]};ordinal=0;
      continue;
    }
    if(tag==="PART"){
      need(current&&keys(value,["path","ordinal","offset","bytes","base64"]),"part inside one file");
      const d=current.descriptor,remaining=d.bytes-current.data.length;
      need(value.path===d.path&&value.ordinal===ordinal&&value.offset===current.data.length&&
        value.bytes===Math.min(12288,remaining)&&value.bytes>0&&typeof value.base64==="string"&&
        value.base64.length===4*Math.ceil(value.bytes/3),"whole contiguous bounded part");
      const part=H.decode64Data(value.base64);
      need(part.length===value.bytes&&H.encode64Data(part)===value.base64,"canonical full base64");
      for(const byte of part)current.data.push(byte);
      ordinal++;
      continue;
    }
    if(tag==="END"){
      need(current&&same(value,current.descriptor)&&ordinal===value.parts&&
        current.data.length===value.bytes,"complete matching file terminal");
      const got=H.identityData(current.data);
      need(got.bytes===value.bytes&&got.sha256===value.sha256&&got.git_blob===value.git_blob,
        "whole original saved bytes match both digests");
      files.push({path:value.path,...got,data:current.data});
      descriptors.push(value);total+=value.bytes;current=null;
      continue;
    }
    need(tag==="SESSION-END"&&current===null&&files.length===paths.length,"complete six-file session");
    need(keys(value,["context","files","missing","complete","failure_markers","restorer_invocations","subject_calls","scope"])&&
      same(value.context,expected.context)&&same(value.files,descriptors)&&same(value.missing,[])&&
      value.complete===true&&same(value.failure_markers,[])&&value.restorer_invocations===0&&value.subject_calls===0&&
      value.scope==="Whole saved bytes only; server run/job terminal and API log completeness must be joined separately.",
      "whole session terminal without missing files or failure markers");
    need(total===session.prechecked_raw_bytes,"whole session raw-byte total");
    terminal=value;
  }
  need(session&&terminal&&!current&&files.length===paths.length,"complete original session required");
  return {schema:"heptakernel.ordinary32-data-readback.v1",status:"COMPLETE_SAVED_BYTES_ONLY",
    context:session.context,request:session.request,runner_source:session.runner_source,
    files,raw_bytes:total,protocol_frames:frames,restorer_invocations:0,subject_calls:0,
    server_terminal_qualification:false,archive_restoration_qualification:false,native_qualification:false};
}
