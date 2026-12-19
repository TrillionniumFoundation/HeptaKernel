function testOrdinary32ModelReader(read, H) {
  const required=["ci-report.json","models.stdout","models.stderr","binding-receipt.json",
    "binding-readback.json","stream-summary.json","emitter-report.json","emitter-counters.json",
    "execution-start.json","execution-terminal.json"];
  const quote=s=>JSON.stringify(s).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0"));
  const canonical=x=>x===null?"null":typeof x==="string"?quote(x):Array.isArray(x)?
    "["+x.map(canonical).join(",")+"]":typeof x==="object"?
    "{"+Object.keys(x).sort().map(k=>quote(k)+":"+canonical(x[k])).join(",")+"}":String(x);
  const id=data=>H.identityData(data),utf=s=>Array.from(H.utf8Data(s));
  const expected={context:{repository:"TrillionniumFoundation/HeptaKernel",ref:"refs/heads/codex/hia-shared-vm-8180",
    event:"push",run_id:"1",run_attempt:1,head_sha:"a".repeat(40),
    scope:"GitHub env; ROOT joins original server run/job/head records."},
    request:id(utf("synthetic-request")),runner_source:id(utf("synthetic-runner"))};
  function fixture(failure=false){
    const missingPath=failure?"stream-summary.json":null,optional=failure?["first-failure.txt","ci-failure.json"]:[];
    const paths=required.concat(optional),data={},inventory={files:{},file_count:0,bytes:0,case_root_archives_written:0};
    for(const path of paths){
      if(path===missingPath)continue;
      const bytes=path==="models.stdout"?Array.from({length:12289},(_,i)=>(i*37)&255):
        path==="models.stderr"?[]:utf("synthetic complete saved file "+path+"\n");
      data[path]=bytes;inventory.files[path]={mode:384,...id(bytes)};inventory.file_count++;inventory.bytes+=bytes.length;
    }
    const frames=[["SESSION",{context:expected.context,request:expected.request,runner_source:expected.runner_source,
      mode:"READ_EXISTING_SAVED_OUTPUTS_ONLY",binder_invocations:0,model_emitter_invocations:0,
      prechecked_files:inventory.file_count,prechecked_raw_bytes:inventory.bytes,
      required_paths:required,optional_paths_present:optional,saved_output_inventory:inventory}]];
    const missing=[];
    if(failure){
      missing.push({path:missingPath,stage:"export-read",type:"FileNotFoundError",message:"synthetic 缺失",
        message_identity:id(utf("synthetic 缺失")),message_excerpt_limited:false});
      frames.push(["MISSING",missing[0]]);
    }
    const descriptors=[];
    for(const path of paths){
      if(path===missingPath)continue;
      const bytes=data[path],descriptor={path,...id(bytes),parts:Math.ceil(bytes.length/12288),chunk_bytes:12288};
      frames.push(["BEGIN",descriptor]);
      for(let offset=0,ordinal=0;offset<bytes.length;offset+=12288,ordinal++){
        const part=bytes.slice(offset,offset+12288);
        frames.push(["PART",{path,ordinal,offset,bytes:part.length,base64:H.encode64Data(part)}]);
      }
      frames.push(["END",descriptor]);descriptors.push(descriptor);
    }
    frames.push(["SESSION-END",{context:expected.context,files:descriptors,missing,complete:!failure,
      failure_markers:failure?["ci-failure.json"]:[],binder_invocations:0,model_emitter_invocations:0,
      subject_calls:0,native_qualified:false,
      scope:"Whole saved data only; original server run/job terminal, input binding and complete log transport are required separately."}]);
    return {frames,data};
  }
  const render=frames=>frames.map(([tag,value])=>"O32-MODEL-"+tag+" "+canonical(value)).join("\n")+"\n";
  const copy=x=>JSON.parse(JSON.stringify(x)),checks=[];
  const need=(x,name)=>{if(!x)throw Error(name);checks.push({name,pass:true});};
  const good=fixture(),success=read(render(good.frames),expected,H);
  need(success.status==="COMPLETE_SAVED_MODEL_BYTES_ONLY"&&success.files.length===10&&
    success.files.every(f=>H.encode64Data(f.data)===H.encode64Data(good.data[f.path])),
    "complete ten-file multipart binary and empty-stream readback");
  need(success.model_result_qualified===false&&success.native_qualified===false&&
    success.original_server_terminal_qualified===false,"complete saved bytes do not qualify model or native result");
  const decorated="\ufeffnoise\n"+render(good.frames).trimEnd().split("\n").map(l=>"2026-01-01T01:02:03.123Z "+l).join("\r\n")+"\r\nfooter\n";
  need(read(decorated,expected,H).raw_bytes===success.raw_bytes,"known timestamp CRLF BOM and unrelated-log handling");
  const bad=fixture(true),failed=read(render(bad.frames),expected,H);
  need(failed.status==="COMPLETE_SAVED_FAILURE_EVIDENCE_ONLY"&&failed.files.length===11&&failed.missing.length===1&&
    failed.failure_markers[0]==="ci-failure.json"&&!failed.complete_required_saved_files&&!failed.model_result_qualified,
    "complete explicit failure evidence and Unicode error preserved without success qualification");
  function reject(name,mutate){
    const frames=copy(good.frames);let log=mutate(frames);if(log===undefined)log=render(frames);
    let error;try{read(log,expected,H);}catch(e){error=e.message;}
    need(!!error,name);
  }
  reject("missing whole session terminal",f=>{f.pop();});
  reject("duplicate session",f=>{f.splice(1,0,copy(f[0]));});
  reject("frame after terminal",f=>{f.push(copy(f[1]));});
  reject("unknown protocol tag",f=>"O32-MODEL-UNKNOWN {}\n"+render(f));
  reject("noncanonical duplicate JSON key",f=>render(f).replace('{"binder_invocations":0,','{"binder_invocations":0,"binder_invocations":0,'));
  reject("wrong head",f=>{f[0][1].context.head_sha="b".repeat(40);});
  reject("wrong source identity",f=>{f[0][1].runner_source.sha256="0".repeat(64);});
  reject("replayed export claims binder invocation",f=>{f[0][1].binder_invocations=1;});
  reject("unknown optional file",f=>{f[0][1].optional_paths_present=["injected.py"];});
  reject("wrong saved data mode",f=>{f[0][1].saved_output_inventory.files["ci-report.json"].mode=493;});
  reject("wrong inventory byte sum",f=>{f[0][1].saved_output_inventory.bytes++;});
  reject("unexpected roots archive",f=>{f[0][1].saved_output_inventory.case_root_archives_written=1;});
  reject("wrong prechecked total",f=>{f[0][1].prechecked_raw_bytes++;});
  reject("wrong prechecked count",f=>{f[0][1].prechecked_files--;});
  reject("wrong first file order",f=>{f[1][1].path="models.stdout";});
  reject("wrong chunk unit",f=>{f[1][1].chunk_bytes=8192;});
  reject("wrong chunk ordinal",f=>{f.find(x=>x[0]==="PART")[1].ordinal=1;});
  reject("wrong chunk offset",f=>{f.find(x=>x[0]==="PART")[1].offset=1;});
  reject("modified payload bytes",f=>{const p=f.find(x=>x[0]==="PART")[1];p.base64=(p.base64[0]==="A"?"B":"A")+p.base64.slice(1);});
  reject("truncated base64",f=>{const p=f.find(x=>x[0]==="PART")[1];p.base64=p.base64.slice(0,-1);});
  reject("missing file part",f=>{f.splice(f.findIndex(x=>x[0]==="PART"),1);});
  reject("mismatched file terminal",f=>{f.find(x=>x[0]==="END")[1].sha256="0".repeat(64);});
  reject("unannounced terminal failure marker",f=>{f[f.length-1][1].failure_markers=["ci-failure.json"];});
  reject("terminal drops whole-file descriptor",f=>{f[f.length-1][1].files.pop();});
  reject("terminal reports native qualification",f=>{f[f.length-1][1].native_qualified=true;});
  reject("terminal contradicts complete saved set",f=>{f[f.length-1][1].complete=false;});
  return {schema:"heptakernel.ordinary32-model-reader-controls.v1",status:"SYNTHETIC_TRANSPORT_CONTROLS_PASS",
    checks:checks.length,results:checks,synthetic_saved_success_cases:1,synthetic_saved_failure_cases:1,
    original_model_receipts_decoded:0,model_calls:0,Python_calls:0,native_calls:0,
    scope:"Synthetic complete saved-byte transport only; no original run, model case or payload semantic result is asserted."};
}

