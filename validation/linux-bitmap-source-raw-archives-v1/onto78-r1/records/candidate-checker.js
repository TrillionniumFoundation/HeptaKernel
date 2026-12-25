function reviewOntoRaw6GzipCandidate(T,I,B) {
  const checks=[];
  const need=(ok,label)=>{checks.push({label,pass:!!ok});if(!ok)throw Error(label);};
  const same=(a,b,label)=>need(I.canonical(a)===I.canonical(b),label);
  const identity=(text,id,label)=>same(I.identity(text,id.mode),id,label);
  const P=eval(T.projector),F=eval("("+T.capture_factor+")")(I);
  const slots=Object.keys(B);
  need(slots.length===9,"exact nine private bindings");
  const W=B["<PRIVATE_ONTO_WORKSPACE>"],base=B["<PRIVATE_ONTO_BASE>"];
  const spec=JSON.parse(T.spec),proof=JSON.parse(T.program_inverse),pins=JSON.parse(T.stdin);
  identity(T.program,spec.program_identity,"complete new program");
  identity(T.stdin,spec.stdin_identity,"complete metadata stdin");
  need(I.utf8(T.stdin).length<=65536,"bounded exact metadata stdin");
  same(pins,spec.six_pins,"all six actual pins");
  need(pins.length===6,"exactly six streams");
  same(pins.map(p=>p.name),["corpus.jsonl","goldens.jsonl","properties.jsonl","mutants.jsonl","parser-refusals.jsonl","refusals.jsonl"],"fixed stream order");
  need(I.identity(base).sha256===spec.private_base_sha256,"private base digest");
  need(I.identity(W).sha256===spec.private_workspace_sha256,"private workspace digest");
  function restore(e,bindings,label) {
    const entries=Array.isArray(e.private_slots)?e.private_slots:Object.entries(e.private_slots).map(([marker,id])=>({marker,...id}));
    for(const x of entries){need(typeof bindings[x.marker]==="string",label+" supplied binding "+x.marker);const id=I.identity(bindings[x.marker]);need(id.bytes===x.bytes&&id.sha256===x.sha256,label+" binding identity "+x.marker);}
    const raw=P(e.projection,bindings,"restore",I).text;
    if(e.original_identity)identity(raw,e.original_identity,label+" full original");
    need(P(raw,bindings,"project",I).text===e.projection,label+" whole lexical roundtrip");
    return raw;
  }
  const oldBindings={
    "<PRIVATE_FOLD_RAW_ARCHIVE_WORKSPACE>":W,
    "<PRIVATE_FOLD_RAW_ARCHIVE_ACCOUNT_HOME>":B["<PRIVATE_ONTO_ACCOUNT_HOME>"],
    "<PRIVATE_FOLD_RAW_ARCHIVE_SSH_ENDPOINT>":B["<PRIVATE_ONTO_SSH_ENDPOINT>"]
  };
  const parentText=restore(JSON.parse(T.parent_request_projection),oldBindings,"actual parent request");
  const parentIssued=JSON.parse(restore(JSON.parse(T.parent_issued),oldBindings,"actual parent issued"));
  need(parentIssued.request_exact_text===parentText,"parent actual issued exact string");
  const parentReq=JSON.parse(parentText);
  identity(T.parent_program,spec.direct_parent.program,"whole actual program parent");
  need(parentReq.args[3]==="-c"&&parentReq.args[4]===T.parent_program,"actual parent exact embeds full driver");
  const parentSpec=JSON.parse(T.parent_spec),pub=JSON.parse(T.parent_publication),qualified=JSON.parse(T.parent_archive_final);
  identity(T.parent_archive_final,pub.root_final,"published parent complete archive final");
  need(pub.result.confirmed===true&&pub.result.commit===spec.direct_parent.published_archive_commit,"parent actual main publication");
  need(qualified.complete_original_streams===6&&qualified.source_reruns===0&&qualified.totals.original_bytes===46319143,"parent archived six originals");
  need(qualified.totals.byte_checks===696&&qualified.totals.binary_create_acks===15,"parent independent full binary checks");
  identity(T.parent_program,proof.parent,"inverse parent identity");
  identity(T.program,proof.child,"inverse child identity");
  need(proof.edits.length===4&&proof.intermediates.length===4,"four literal edits only");
  same(proof.edits.map(e=>e.label),["stdin_sha256","base_sha256","schema","source_report_sha256"],"four literal meanings");
  let forward=T.parent_program;
  proof.edits.forEach((e,i)=>{
    same(Object.keys(e).sort(),["count","label","new","old","position"],"edit schema "+i);
    need(Number.isInteger(e.position)&&e.position>=0&&e.count===1,"one exact occurrence "+i);
    need(forward.split(e.old).length===2&&forward.slice(e.position,e.position+e.old.length)===e.old,"unique full old literal "+i);
    identity(forward,proof.intermediates[i].before,"whole intermediate before "+i);
    forward=forward.slice(0,e.position)+e.new+forward.slice(e.position+e.old.length);
    identity(forward,proof.intermediates[i].after,"whole intermediate after "+i);
  });
  need(forward===T.program,"whole forward equals actual new program");
  let backward=T.program;
  for(const e of [...proof.edits].reverse()){
    need(backward.slice(e.position,e.position+e.new.length)===e.new,"exact reverse "+e.label);
    backward=backward.slice(0,e.position)+e.old+backward.slice(e.position+e.new.length);
  }
  need(backward===T.parent_program,"whole backward equals actual parent");
  function helper(src,name){
    const a=src.indexOf("def "+name+"(");need(a>=0,"helper exists "+name);
    let b=src.indexOf("\ndef ",a+1);if(b<0)b=src.indexOf("\nrequire(sys.flags",a+1);
    need(b>a,"complete helper boundary "+name);
    return src.slice(a,b+1);
  }
  for(const name of ["require","no_execution","info","digest_stream"]){
    const old=helper(T.parent_program,name),fresh=helper(T.program,name);
    need(old===fresh,"whole unchanged helper "+name);
    identity(fresh,parentSpec.whole_original_helpers_preserved[name],"actual parent helper identity "+name);
    identity(fresh,spec.whole_helpers[name],"new helper identity "+name);
  }
  const reportEnvelope=JSON.parse(T.source_report_capsule);
  const factoredText=P(reportEnvelope.projection,B,"restore",I).text;
  identity(factoredText,reportEnvelope.factored_original_identity,"actual factored report capsule");
  const reportCapture=F.restore(JSON.parse(factoredText)),reportText=reportCapture.body_text;
  identity(I.canonical(reportCapture),reportEnvelope.original_capture_identity,"whole restored actual report capture");
  identity(reportText,spec.actual_SOURCE.report_original_identity,"actual complete SOURCE report bytes");
  const report=JSON.parse(reportText);
  need(report.status==="PASS"&&report.tests===20&&report.errors===0&&report.failures===0&&report.source_input_count===78,"actual SOURCE20 result");
  const reportPins=Object.values(report.raw_observations);
  need(reportPins.length===6,"actual report six raw rows");
  const metadataFacts=[];
  for(const pin of pins){
    same(Object.keys(pin).sort(),["bytes","mode","name","rows","sha256","version"],"exact pin schema "+pin.name);
    need(Number.isSafeInteger(pin.bytes)&&pin.bytes>0&&Number.isSafeInteger(pin.rows)&&pin.rows>0,"bounded exact sizes "+pin.name);
    need(pin.mode===420&&/^[0-9a-f]{64}$/.test(pin.sha256)&&/^\d+:\d+:\d+:\d+:\d+$/.test(pin.version),"metadata field types "+pin.name);
    const e=JSON.parse(T["metadata_"+pin.name.slice(0,-6)]);
    const original=JSON.parse(restore(e,B,"metadata "+pin.name));
    need(original.body_read===false&&original.rows_independently_counted===false&&original.reported_git_blob_independently_recomputed===false,"metadata-only credit "+pin.name);
    need(original.observed_single_link===true&&original.path===base+"/source-controls-r1/suite/"+pin.name,"exact source path "+pin.name);
    const actualSides=[];
    for(const side of ["before","after"]){
      const a=original[side];
      need(a.kind==="info"&&a.is_error===false,"actual successful info "+pin.name+" "+side);
      need(a.tool==="mcp__codex_apps__h_file_info","info method "+pin.name+" "+side);
      identity(a.original_response_text,a.original_response_identity,"original response string "+pin.name+" "+side);
      same(JSON.parse(a.request_text),a.request,"original request string "+pin.name+" "+side);
      same(a.request,{host:"desktop",path:original.path},"exact readonly request "+pin.name+" "+side);
      const res=JSON.parse(a.original_response_text),u=I.U(res);
      need(res.isError===false&&u.path===original.path,"actual metadata path "+pin.name+" "+side);
      need(u.size===pin.bytes&&u.sha256===pin.sha256&&u.mode===pin.mode&&u.metadata.mode===pin.mode&&u.metadata.link_count===1,"actual complete metadata "+pin.name+" "+side);
      need(typeof u.version==="string"&&u.version===pin.version,"unrounded exact version string "+pin.name+" "+side);
      const words=u.version.split(":");need(words[2]===String(pin.bytes)&&words.every(w=>/^\d+$/.test(w)),"exact integer lexemes in version "+pin.name+" "+side);
      actualSides.push(a.original_response_text);
    }
    need(actualSides[0]===actualSides[1],"complete before after original response equality "+pin.name);
    same({bytes:original.observed_bytes,mode:original.observed_mode,sha256:original.observed_sha256,version:original.observed_version},{bytes:pin.bytes,mode:pin.mode,sha256:pin.sha256,version:pin.version},"collected pin "+pin.name);
    const reported=reportPins.filter(p=>p.path===original.path);need(reported.length===1,"unique actual report raw path "+pin.name);
    const {full_body_archive,...originalReportPin}=original.producer_reported_pin;
    need(full_body_archive==="PENDING","collector archive remains pending "+pin.name);
    same(reported[0],originalReportPin,"actual report full pin "+pin.name);
    same({bytes:reported[0].bytes,mode:reported[0].mode,rows:reported[0].rows,sha256:reported[0].sha256},{bytes:pin.bytes,mode:pin.mode,rows:pin.rows,sha256:pin.sha256},"actual report identity and rows "+pin.name);
    metadataFacts.push({name:pin.name,bytes:pin.bytes,rows:pin.rows,sha256:pin.sha256,version:pin.version,mode:pin.mode,original_before_after_equal:true,body_archive:"PENDING"});
  }
  need(pins.reduce((n,p)=>n+p.bytes,0)===40494573&&spec.reported_total_bytes===40494573,"exact total original bytes");
  need(pins.reduce((n,p)=>n+p.rows,0)===5415&&spec.reported_total_rows===5415,"actual reported rows");
  same(proof.edits.map(e=>e.new),[I.identity(T.stdin).sha256,spec.private_base_sha256,"heptakernel.bitmap-onto-SOURCE-original-jsonl-lossless-gzip-archive.v1",I.identity(reportText).sha256],"four new literal bindings");
  const requestText=restore(JSON.parse(T.request_projection),B,"exact new request"),request=JSON.parse(requestText);
  identity(requestText,spec.request_identity,"new computed request identity");
  function admitRequest(x) {
    const required=["args","cwd","executable","host","idempotency_key","memory_max_bytes","nice","stdin","timeout_seconds"];
    if(I.canonical(Object.keys(x).sort())!==I.canonical(required))throw Error("exact nine request keys");
    if(I.canonical(x.args)!==I.canonical(["-I","-S","-B",W+"/onto-raw-gzip-r1.py",base]))throw Error("exact installed script argv");
    if(x.cwd!==W||x.executable!=="/usr/bin/python3"||x.host!=="desktop")throw Error("exact normal interpreter location");
    if(x.idempotency_key!=="hepta-bitmap-onto-source-raw-gzip-r1-20261223")throw Error("unique fresh key");
    if(x.memory_max_bytes!==1073741824||x.nice!==10||x.timeout_seconds!==1200)throw Error("exact requested resources");
    if(x.stdin!==T.stdin)throw Error("full exact stdin");
    return true;
  }
  need(admitRequest(request),"complete current nine-field request");
  need(requestText===I.canonical(request),"exact request serialization");
  const inv=JSON.parse(restore(JSON.parse(T.request_inverse_projection),B,"complete request inverse"));
  need(inv.parent_exact_text===parentText&&inv.child_exact_text===requestText,"full exact parent child strings");
  same(inv.edits.map(e=>e.field),spec.request_field_changes,"six complete request field changes");
  let back=JSON.parse(requestText),forth=JSON.parse(parentText);
  for(const e of inv.edits){
    need(Object.hasOwn(forth,e.field)===e.old_present&&Object.hasOwn(back,e.field)===e.new_present,"original omission states "+e.field);
    if(e.old_present)same(forth[e.field],e.old,"complete old field "+e.field);
    if(e.new_present)same(back[e.field],e.new,"complete new field "+e.field);
    if(e.old_present)back[e.field]=e.old;else delete back[e.field];
    if(e.new_present)forth[e.field]=e.new;else delete forth[e.field];
  }
  need(I.canonical(back)===parentText&&I.canonical(forth)===requestText,"complete request whole bidirectional inverse");
  same(inv.unchanged_fields,["cwd","executable","host","memory_max_bytes","nice"],"five exact unchanged fields");
  need(parentReq.timeout_seconds===900&&parentReq.cpu_quota_percent===100&&Object.hasOwn(parentReq,"env"),"actual parent resource distinction");
  need(!Object.hasOwn(request,"cpu_quota_percent")&&!Object.hasOwn(request,"env"),"new omissions are not null or old fields");
  const negative=[
    ["cpu_null",x=>x.cpu_quota_percent=null],["cpu_parent100",x=>x.cpu_quota_percent=100],
    ["env_extra",x=>x.env={}],["timeout_parent900",x=>x.timeout_seconds=900],
    ["wrong_stdin",x=>x.stdin=x.stdin+" "],["missing_stdin",x=>delete x.stdin],
    ["inline_c",x=>x.args=["-I","-S","-B","-c",T.program,base]],
    ["wrong_script",x=>x.args[3]=W+"/other.py"],["wrong_base",x=>x.args[4]=W],
    ["wrong_key",x=>x.idempotency_key=parentReq.idempotency_key],
    ["wrong_nice",x=>x.nice=5],["wrong_memory",x=>x.memory_max_bytes=536870912]
  ];
  for(const[label,mutate]of negative){const x=JSON.parse(requestText);mutate(x);let rejected=false;try{admitRequest(x);}catch(e){rejected=true;}need(rejected,"request negative "+label);}
  const guardSpans=[
    'PIN_TEXT = sys.stdin.read(65537)','len(PIN_TEXT.encode("utf-8")) > 65536',
    'require(not OUT.exists(), "fresh archive output required")','OUT.mkdir(mode=0o700)',
    'with source.open("rb") as inp, target.open("xb") as raw:',
    'os.fchmod(raw.fileno(), 0o600)','compresslevel=6,','fileobj=raw, mtime=0)',
    'require(info(source) == before, "original changed while archiving")',
    'with gzip.open(target, "rb") as replay:','require(recovered == observed, "complete lossless decompression mismatch")',
    'require(info(target) == archive_before and archived == compressed_before,',
    'require(info(source) == before, "original changed during saved archive verification")',
    'with path.open("xb") as stream:','require(path.read_bytes() == raw_report, "report complete byte readback")'
  ];
  guardSpans.forEach(x=>need(T.parent_program.includes(x)&&T.program.includes(x),"preserved guard "+x));
  same(T.program.match(/^(?:import .+|from .+ import .+)$/gm),["import gzip","import hashlib","import json","import os","from pathlib import Path","import stat","import sys","import time"],"unchanged standard library imports");
  need(spec.installation.required_mode===384&&spec.installation.root_create_only_write_and_complete_fixed_version_readback_required===true,"root complete installation gate");
  need(spec.collection.critical.length===7&&spec.collection.durables.length===13&&spec.collection.durables.includes("stdin.bin"),"future exact collection shape");
  need(spec.state==="UNEXECUTED_DATA_ONLY_CANDIDATE"&&spec.execution_boundary.new_archive_qualification===false,"no speculative archive outcome");
  for(const[k,v]of Object.entries(spec.execution_boundary)){if(typeof v==="number")need(v===0,"zero current action "+k);}
  for(const[role,text]of Object.entries(T))for(const[marker,value]of Object.entries(B))need(!text.includes(value),"public literal exclusion "+role+" "+marker);
  return {
    schema:"heptakernel.onto-raw6-gzip.static-candidate-review.v1",
    state:"STATIC_PASS_UNEXECUTED_DATA_ONLY",
    check_count:checks.length,checks,
    program_identity:I.identity(T.program),stdin_identity:I.identity(T.stdin),
    request_identity:I.identity(requestText),whole_program_literal_changes:4,
    whole_request_field_changes:6,request_fields:9,negative_cases:negative.length,
    source_report_identity:I.identity(reportText),actual_metadata:metadataFacts,
    original_total_bytes:40494573,producer_reported_rows:5415,
    raw_body_read:false,full_original_archive:"PENDING",
    H_calls:0,process_starts:0,staging_writes:0,main_writes:0,
    original_performance_contract:"65536/8192 remains BLOCKED; data archival adds no execution qualification"
  };
}
