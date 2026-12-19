// SPDX-License-Identifier: GPL-2.0-only
// Reads complete saved O32-MODEL evidence, including explicitly reported failures.
// No binder, model, Python, native library or guest is executed here.
function parseOrdinary32ModelDataReadback(log, expected, H) {
  "use strict";
  const need=(ok,why)=>{if(!ok)throw Error(why);};
  const required=["ci-report.json","models.stdout","models.stderr","binding-receipt.json",
    "binding-readback.json","stream-summary.json","emitter-report.json","emitter-counters.json",
    "execution-start.json","execution-terminal.json"];
  const optional=["first-failure.txt","ci-failure.json"];
  const keys=(v,n)=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&
    Object.keys(v).sort().join("\0")===n.slice().sort().join("\0");
  const integer=v=>Number.isSafeInteger(v)&&v>=0;
  const quote=v=>JSON.stringify(v).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
  function canonical(v,depth=0){
    need(depth<=16,"bounded transport JSON nesting");
    if(v===null)return "null";
    if(typeof v==="string")return quote(v);
    if(typeof v==="boolean")return String(v);
    if(typeof v==="number"){need(Number.isSafeInteger(v),"integer transport JSON");return String(v);}
    if(Array.isArray(v))return "["+v.map(x=>canonical(x,depth+1)).join(",")+"]";
    need(v&&typeof v==="object","ordinary transport JSON");
    return "{"+Object.keys(v).sort().map(k=>quote(k)+":"+canonical(v[k],depth+1)).join(",")+"}";
  }
  const same=(a,b)=>canonical(a)===canonical(b);
  const exact=r=>({bytes:r.bytes,sha256:r.sha256,git_blob:r.git_blob});
  const identity=r=>keys(r,["bytes","sha256","git_blob"])&&integer(r.bytes)&&
    /^[0-9a-f]{64}$/.test(r.sha256)&&/^[0-9a-f]{40}$/.test(r.git_blob);
  need(typeof log==="string"&&log.length<=16*1024*1024,"bounded complete original model job log");
  need(keys(expected,["context","request","runner_source"])&&identity(expected.request)&&
    identity(expected.runner_source),"whole request and controller-source expectations");
  const ctx=expected.context;
  need(keys(ctx,["repository","ref","event","run_id","run_attempt","head_sha","scope"])&&
    ctx.repository==="TrillionniumFoundation/HeptaKernel"&&ctx.ref==="refs/heads/codex/hia-shared-vm-8180"&&
    ctx.event==="push"&&ctx.run_attempt===1&&typeof ctx.run_id==="string"&&/^[1-9][0-9]*$/.test(ctx.run_id)&&
    /^[0-9a-f]{40}$/.test(ctx.head_sha)&&
    ctx.scope==="GitHub env; ROOT joins original server run/job/head records.","original first push-attempt context");
  let session=null,terminal=null,current=null,parts=0,total=0,frames=0,filePhase=false,planned=[];
  const missing=[],files=[],descriptors=[];
  for(const raw of log.replace(/^\uFEFF/,"").split(/\r?\n/)){
    const line=raw.replace(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z /,"");
    if(!line.startsWith("O32-MODEL-"))continue;
    need(!terminal,"no protocol frames after model session terminal");
    const match=/^O32-MODEL-(SESSION-END|SESSION|MISSING|BEGIN|PART|END) (.+)$/.exec(line);
    need(match,"one complete known model protocol frame");
    const tag=match[1],value=JSON.parse(match[2]);
    need(canonical(value)===match[2],"canonical complete model JSON; duplicate keys rejected");
    frames++;
    if(tag==="SESSION"){
      need(!session&&frames===1&&!current,"one initial model data session");
      need(keys(value,["context","request","runner_source","mode","binder_invocations","model_emitter_invocations",
        "prechecked_files","prechecked_raw_bytes","required_paths","optional_paths_present","saved_output_inventory"])&&
        same(value.context,ctx)&&same(value.request,expected.request)&&same(value.runner_source,expected.runner_source)&&
        value.mode==="READ_EXISTING_SAVED_OUTPUTS_ONLY"&&value.binder_invocations===0&&value.model_emitter_invocations===0&&
        same(value.required_paths,required)&&Array.isArray(value.optional_paths_present)&&
        same(value.optional_paths_present,optional.filter(p=>value.optional_paths_present.includes(p)))&&
        integer(value.prechecked_files)&&integer(value.prechecked_raw_bytes)&&value.prechecked_raw_bytes<=4*1024*1024,
        "fixed saved model session");
      planned=required.concat(value.optional_paths_present);
      need(value.prechecked_files<=planned.length,"bounded prechecked file count");
      const inv=value.saved_output_inventory;
      need(keys(inv,["files","file_count","bytes","case_root_archives_written"])&&inv.files&&
        typeof inv.files==="object"&&!Array.isArray(inv.files)&&integer(inv.file_count)&&integer(inv.bytes)&&
        inv.case_root_archives_written===0&&inv.file_count===Object.keys(inv.files).length&&inv.file_count<=12,
        "complete bounded flat output inventory");
      let inventoryBytes=0;
      for(const [path,row] of Object.entries(inv.files)){
        need(planned.includes(path)&&keys(row,["mode","bytes","sha256","git_blob"])&&
          row.mode===384&&identity(exact(row))&&row.bytes<=8*1024*1024,"whole0600 inventory entry");
        inventoryBytes+=row.bytes;
      }
      need(inv.bytes===inventoryBytes&&inventoryBytes<=16*1024*1024&&
        same(optional.filter(p=>p in inv.files),value.optional_paths_present),"exact optional output inventory");
      session=value;continue;
    }
    need(session!==null,"model session before file evidence");
    if(tag==="MISSING"){
      need(!filePhase&&!current&&keys(value,["path","stage","type","message","message_identity","message_excerpt_limited"])&&
        planned.includes(value.path)&&!missing.some(m=>m.path===value.path)&&
        (!missing.length||planned.indexOf(value.path)>planned.indexOf(missing[missing.length-1].path))&&
        value.stage==="export-read"&&typeof value.type==="string"&&value.type.length<=128&&
        typeof value.message==="string"&&value.message.length<=512&&identity(value.message_identity)&&
        typeof value.message_excerpt_limited==="boolean","bounded ordered explicit missing output");
      missing.push(value);continue;
    }
    if(tag==="BEGIN"){
      filePhase=true;
      const selected=planned.filter(p=>!missing.some(m=>m.path===p));
      need(!current&&files.length<selected.length&&selected.length===session.prechecked_files,
        "complete missing-set and one noninterleaved model file");
      need(keys(value,["path","bytes","sha256","git_blob","parts","chunk_bytes"])&&
        value.path===selected[files.length]&&identity(exact(value))&&value.bytes<=4*1024*1024&&
        value.chunk_bytes===12288&&value.parts===Math.ceil(value.bytes/12288)&&
        (!value.path.endsWith(".json")||value.bytes<=2*1024*1024),"ordered bounded whole model file descriptor");
      need(same(session.saved_output_inventory.files[value.path],{mode:384,...exact(value)}),
        "whole exported file agrees with complete saved inventory");
      need(total+value.bytes<=4*1024*1024,"complete exported model raw-byte bound");
      current={descriptor:value,data:[]};parts=0;continue;
    }
    if(tag==="PART"){
      need(current&&keys(value,["path","ordinal","offset","bytes","base64"]),"part inside one model file");
      const d=current.descriptor,remaining=d.bytes-current.data.length;
      need(value.path===d.path&&value.ordinal===parts&&value.offset===current.data.length&&
        value.bytes===Math.min(12288,remaining)&&value.bytes>0&&typeof value.base64==="string"&&
        value.base64.length===4*Math.ceil(value.bytes/3),"contiguous complete model payload part");
      const bytes=H.decode64Data(value.base64);
      need(bytes.length===value.bytes&&H.encode64Data(bytes)===value.base64,"canonical model payload base64");
      for(const byte of bytes)current.data.push(byte);
      parts++;continue;
    }
    if(tag==="END"){
      need(current&&same(value,current.descriptor)&&parts===value.parts&&current.data.length===value.bytes,
        "complete matching model file terminal");
      const got=H.identityData(current.data);
      need(same(got,exact(value)),"whole model file length and both digests");
      files.push({path:value.path,...got,data:current.data});descriptors.push(value);
      total+=value.bytes;current=null;continue;
    }
    const selected=planned.filter(p=>!missing.some(m=>m.path===p));
    const markers=session.optional_paths_present.includes("ci-failure.json")?["ci-failure.json"]:[];
    need(tag==="SESSION-END"&&!current&&files.length===selected.length&&files.length===session.prechecked_files,
      "complete exported model file set");
    need(keys(value,["context","files","missing","complete","failure_markers","binder_invocations",
      "model_emitter_invocations","subject_calls","native_qualified","scope"])&&
      same(value.context,ctx)&&same(value.files,descriptors)&&same(value.missing,missing)&&
      value.complete===(missing.length===0)&&same(value.failure_markers,markers)&&
      value.binder_invocations===0&&value.model_emitter_invocations===0&&value.subject_calls===0&&
      value.native_qualified===false&&
      value.scope==="Whole saved data only; original server run/job terminal, input binding and complete log transport are required separately.",
      "complete original model export terminal and explicit failures");
    need(total===session.prechecked_raw_bytes,"complete model raw-byte total");terminal=value;
  }
  need(session&&terminal&&!current,"complete original model session required");
  const failure=missing.length>0||session.optional_paths_present.length>0||terminal.failure_markers.length>0;
  return {schema:"heptakernel.ordinary32-model-data-readback.v1",
    status:failure?"COMPLETE_SAVED_FAILURE_EVIDENCE_ONLY":"COMPLETE_SAVED_MODEL_BYTES_ONLY",
    context:ctx,request:session.request,runner_source:session.runner_source,
    files,missing,failure_markers:terminal.failure_markers,saved_output_inventory:session.saved_output_inventory,
    raw_bytes:total,protocol_frames:frames,binder_invocations:0,model_emitter_invocations:0,subject_calls:0,
    complete_required_saved_files:missing.length===0,original_server_terminal_qualified:false,
    model_result_qualified:false,native_qualified:false,
    scope:"Whole saved evidence only. Reports, input bindings and original server terminal require a separate semantic join."};
}

