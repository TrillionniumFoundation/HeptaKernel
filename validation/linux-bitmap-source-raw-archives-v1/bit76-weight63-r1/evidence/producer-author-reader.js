function prepareSourceRawGzipCandidates(T,I,bindings) {
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b),id=I.identity,U=I.U;
 const need=(name,ok)=>{if(!ok)throw Error(name);checks.push({check:name,pass:true});};
 const P=eval("("+T.projector+")"),RF=eval("("+T.file_restorer+")");
 const known=[...new Set(Object.values(bindings))];
 function slots(e){const out={};for(const s of e.private_slots){const v=known.find(x=>id(x).bytes===s.bytes&&id(x).sha256===s.sha256);need("complete private binding "+s.marker,v!==undefined);out[s.marker]=v;}return out;}
 function plain(text){const e=JSON.parse(text),raw=P(e.projection,slots(e),"restore",I).text;need("whole projected original "+e.original_identity.git_blob,same(id(raw),e.original_identity));return{text:raw,value:JSON.parse(raw)};}
 function factored(text){const e=JSON.parse(text),r=RF(e,slots(e),I,P);need("whole factored original "+e.original_identity.git_blob,same(id(r.text),e.original_identity));return r;}
 const parent=plain(T.parent_issued),pq=JSON.parse(parent.value.request_exact_text),ps=JSON.parse(T.parent_spec),pb=T.parent_driver,pa=T.parent_assembler;
 need("actual parent whole issued request",same(id(parent.value.request_exact_text),parent.value.request_identity));
 need("actual parent original job",U(parent.value.original_start).job.id==="1a2ad834b20-d253-26f36");
 need("actual parent exact driver body",pq.args[4]===pb&&same(id(pb),ps.driver_identity));
 need("actual parent canonical request and spec",I.canonical(pq)===parent.value.request_exact_text&&I.canonical(ps)===T.parent_spec);
 need("actual parent assembler request replay",eval("("+pa+")")(ps,pb,pq.stdin,pq.cwd,I).request_text===parent.value.request_exact_text);
 const br=JSON.parse(T.bit_root),wr=JSON.parse(T.weight_final),bcap=factored(T.bit_report),wcap=factored(T.weight_critical),wm=plain(T.weight_raw);
 const bt=bcap.value.files.report.body_text,wt=wcap.value.files.report.body_text,bro=JSON.parse(bt),wro=JSON.parse(wt);
 need("Bit report actual original identity",same(id(bt,bcap.value.files.report.identity.mode),br.actual_critical.report.identity));
 need("Weight report actual original identity",same(id(wt,wcap.value.files.report.identity.mode),wcap.value.files.report.identity));
 need("Bit SOURCE16 actual qualification",br.exit_code===0&&br.source_tests_executed===16&&br.source_files===76&&br.raw_complete_body_archive==="PENDING");
 need("Weight SOURCE20 actual collector qualification",wr.exit_code===0&&wr.actual_source_tests===20&&wr.source_count===63&&wr.raw_scope.raw_full_body_archive==="PENDING");
 const bc=[],wc=[];
 for(const role of ["bit_raw_domain","bit_raw_goldens","bit_raw_observations","bit_raw_refusals"]){
  const r=plain(T[role]),v=r.value,p=v.original_report_identity;
  need(role+" actual source report exact raw identity",same(p,bro.raw_observations[v.name]));
  need(role+" original paired metadata count",v.records.length===2&&v.complete_body_transferred===false&&v.full_body_archive==="PENDING");
  const info=v.records.map((row,n)=>{const m=JSON.parse(row.original_response_text),x=U(m);need(role+" original metadata record "+n,same(id(row.original_response_text),row.original_response_identity)&&row.request_text===JSON.stringify(row.request)&&row.kind==="info"&&!m.isError&&same(row.request,{host:"desktop",path:p.path})&&x.path===p.path&&x.size===p.bytes&&x.sha256===p.sha256&&x.mode===p.mode&&x.metadata.link_count===1&&x.version===v.version);return x;});
  need(role+" whole before/after strings equal",v.records[0].original_response_text===v.records[1].original_response_text);
  bc.push({name:p.path.slice(p.path.lastIndexOf("/")+1),path:p.path,bytes:info[0].size,mode:info[0].mode,rows:p.rows,sha256:info[0].sha256,version:info[0].version,reported_git_blob:p.git_blob,metadata_capsule:id(T[role])});
 }
 for(const [name,v] of Object.entries(wm.value.files)){
  const p=v.producer_reported,matched=Object.values(wro.raw_observations).filter(x=>x.path===v.path);
  need(name+" actual outer SOURCE report raw identity",matched.length===1&&["bytes","rows","sha256","git_blob"].every(k=>matched[0][k]===p[k]));
  const metas=[v.before,v.after].map((row,n)=>{const m=JSON.parse(row.original_response_text),x=U(m);need(name+" original metadata record "+n,same(id(row.original_response_text),row.original_response_identity)&&same(id(row.request_text),row.original_request_identity)&&row.request_text===JSON.stringify(row.request)&&row.kind==="info"&&!m.isError&&same(row.request,{host:"desktop",path:v.path})&&x.path===v.path&&x.size===p.bytes&&x.sha256===p.sha256&&x.mode===matched[0].mode&&x.metadata.link_count===1);return x;});
  need(name+" whole before/after strings equal",v.before.original_response_text===v.after.original_response_text);
  wc.push({name:v.path.slice(v.path.lastIndexOf("/")+1),path:v.path,bytes:metas[0].size,mode:metas[0].mode,rows:p.rows,sha256:metas[0].sha256,version:metas[0].version,reported_git_blob:p.git_blob,metadata_capsule:id(T.weight_raw)});
 }
 need("exact four and six original streams",bc.length===4&&wc.length===6);
 function substitute(parentBody,changes){
  let body=parentBody;const edits=[];
  for(const [label,oldText,newText]of changes){const at=body.indexOf(oldText);need(label+" unique whole span",at>=0&&body.indexOf(oldText,at+1)<0);const before=id(body);const after=body.slice(0,at)+newText+body.slice(at+oldText.length);edits.push({label,character_offset:at,byte_offset:I.utf8(body.slice(0,at)).length,old_text:oldText,new_text:newText,before_state:before,after_state:id(after)});body=after;}
  let undo=body;for(const edit of [...edits].reverse()){need(edit.label+" exact inverse after state",same(id(undo),edit.after_state)&&undo.slice(edit.character_offset,edit.character_offset+edit.new_text.length)===edit.new_text);undo=undo.slice(0,edit.character_offset)+edit.old_text+undo.slice(edit.character_offset+edit.new_text.length);need(edit.label+" exact inverse before state",same(id(undo),edit.before_state));}
  need("complete whole-text inverse",undo===parentBody);return{body,inverse:{parent_body:parentBody,child_body:body,parent_identity:id(parentBody),child_identity:id(body),edits}};
 }
 function fields(parentText,childText,label){
  const before=JSON.parse(parentText),after=JSON.parse(childText),keys=[...new Set([...Object.keys(before),...Object.keys(after)])].sort(),edits=[];
  let state=JSON.parse(parentText);need(label+" exact canonical parent",I.canonical(state)===parentText);
  for(const key of keys){const op=Object.prototype.hasOwnProperty.call(before,key),np=Object.prototype.hasOwnProperty.call(after,key);if(op===np&&(!op||same(before[key],after[key])))continue;const prior=I.canonical(state);if(np)state[key]=after[key];else delete state[key];edits.push({key,old_present:op,new_present:np,...(op?{old_value:before[key]}:{}),...(np?{new_value:after[key]}:{}),before_state:id(prior),after_state:id(I.canonical(state))});}
  need(label+" all field changes reconstruct child",I.canonical(state)===childText);
  for(const edit of [...edits].reverse()){need(label+" reverse field "+edit.key,same(id(I.canonical(state)),edit.after_state));if(edit.old_present)state[edit.key]=edit.old_value;else delete state[edit.key];need(label+" restored field state "+edit.key,same(id(I.canonical(state)),edit.before_state));}
  need(label+" whole field inverse",I.canonical(state)===parentText);return{parent_body:parentText,child_body:childText,parent_identity:id(parentText),child_identity:id(childText),edits};
 }
 function helpers(text){const out={};for(const name of ["require","no_execution","info","digest_stream"]){const start=text.indexOf("def "+name+"(");need(name+" parent helper exists",start>=0);const tail=text.slice(start),next=tail.slice(1).search(/\n(?=\S)/);const end=next<0?text.length:start+1+next+1;out[name]=text.slice(start,end);}return out;}
 const parentHelpers=helpers(pb),output={};
 for(const c of [
  {key:"bit76",component:"bitmap-bitremap",count:4,countWord:"four",sourceRelative:"source-controls-r1",entries:bc,reportText:bt,sourceRoot:id(T.bit_root).git_blob,sourceJob:br.actual_job,sourceCount:76,sourceTests:16,baseSuffix:"/linux-bitmap-bitremap-native-adapter-source-r1",operation:"hepta-bitmap-bitremap-source76-raw4-gzip-r1-90f0f2562443"},
  {key:"weight63",component:"bitmap-weight-and",count:6,countWord:"six",sourceRelative:"source-controls-r1/suite",entries:wc,reportText:wt,sourceRoot:id(T.weight_final).git_blob,sourceJob:wr.actual_job,sourceCount:63,sourceTests:20,baseSuffix:"/linux-bitmap-weight-and-v1-source-r1",operation:"hepta-bitmap-weight-and-source63-raw6-gzip-r1-d399f741aa4c"}
 ]){
  const base=c.entries[0].path.slice(0,-("/"+c.sourceRelative+"/"+c.entries[0].name).length);
  need(c.key+" exact frozen canonical base suffix",base.endsWith(c.baseSuffix)&&c.entries.every(x=>x.path===base+"/"+c.sourceRelative+"/"+x.name));
  need(c.key+" exact unique safe basenames",new Set(c.entries.map(x=>x.name)).size===c.count&&c.entries.every(x=>/^[a-z][a-z0-9-]*\.jsonl$/.test(x.name)));
  const pins=c.entries.map(({name,bytes,mode,rows,sha256,version})=>({bytes,mode,name,rows,sha256,version})),pinText=I.canonical(pins),reportIdentity=id(c.reportText,420),outputRelative="source-raw-gzip-archive-r1";
  need(c.key+" bounded nonempty original metadata stdin",id(pinText).bytes>0&&id(pinText).bytes<=65536);
  const sourceExpression='BASE / '+c.sourceRelative.split("/").map(x=>JSON.stringify(x)).join(" / ")+' / pin["name"]';
  const program=substitute(pb,[
   [c.key+" output directory",'OUT = BASE / "host-raw-gzip-archive-r1"','OUT = BASE / "'+outputRelative+'"'],
   [c.key+" exact pin hash",ps.private_pin_text_identity.sha256,id(pinText).sha256],
   [c.key+" exact pin diagnostic","exact private two-stream metadata required","exact private "+c.countWord+"-stream metadata required"],
   [c.key+" exact base hash",ps.private_base_sha256,id(base).sha256],
   [c.key+" actual source directory",'source = BASE / "host-r1" / pin["name"]',"source = "+sourceExpression],
   [c.key+" report schema","heptakernel.bitmap-replace-HOST-original-jsonl-lossless-gzip-archive.v1","heptakernel."+c.component+"-SOURCE-original-jsonl-lossless-gzip-archive.v1"],
   [c.key+" source report provenance",'"original_host_report_sha256": "'+ps.original_host_report_identity.sha256+'"','"original_source_report_sha256": "'+reportIdentity.sha256+'"']
  ]);
  const assembler=substitute(pa,[[c.key+" exact input census",'pins.length === 2, "two fixed inputs"','pins.length === '+c.count+', "'+c.countWord+' fixed inputs"']]);
  const newHelpers=helpers(program.body);for(const name of Object.keys(parentHelpers))need(c.key+" full unchanged "+name+" helper",newHelpers[name]===parentHelpers[name]);
  const req=JSON.parse(parent.value.request_exact_text);req.args=[...pq.args.slice(0,4),program.body,base];req.cwd=base;req.idempotency_key=c.operation;req.stdin=pinText;
  const requestText=I.canonical(req),spec=JSON.parse(T.parent_spec);
  for(const k of ["actual_HOST_case_count","actual_HOST_completed_calls","actual_HOST_root_final","actual_SAVED_root_final","actual_original_metadata_unmodified_after_SAVED","original_HOST_complete_root_and_guard_bytes","original_host_report_identity","no_qualification_from_unexecuted_arr64_archive","parent_successful_archive"])delete spec[k];
  Object.assign(spec,{schema:"heptakernel."+c.component+"-source-raw"+c.count+"-gzip.assembly-spec.v1",status:"UNEXECUTED_ARCHIVE_ONLY",actual_input_total_bytes:pins.reduce((n,p)=>n+p.bytes,0),complete_original_input_binding:c.entries.map(x=>x.metadata_capsule),computed_exact_request_identity:id(requestText),current_qualification:"Actual SOURCE"+c.sourceTests+" result and original metadata only. No new archive execution, no native qualification.",driver_identity:id(program.body),expected_original_rows:pins.reduce((n,p)=>n+p.rows,0),frozen_inputs:pins.map(({version,...p})=>({...p,version_sha256:id(version).sha256})),idempotency_key:c.operation,new_candidate_qualification:"UNEXECUTED; root alone may release one exact data-only request.",output_relative:outputRelative,outputs:[...pins.map(p=>outputRelative+"/"+p.name+".gz"),outputRelative+"/report.json"],private_base_sha256:id(base).sha256,private_pin_text_identity:id(pinText),readonly_original_files:pins.map(p=>c.sourceRelative+"/"+p.name),source_relative:c.sourceRelative,actual_SOURCE_evidence:c.sourceRoot,actual_source_job:c.sourceJob,actual_source_count:c.sourceCount,actual_source_tests:c.sourceTests,original_source_report_identity:reportIdentity,source_report_binding_scope:"Frozen original SOURCE report digest recorded as provenance. Parent program does not reread report.json; runtime independently verifies every exact raw input byte/hash/row count and stable metadata.",actual_original_metadata_unmodified_in_collected_before_after:true,parent_actual_issued:id(T.parent_issued),parent_actual_job:"1a2ad834b20-d253-26f36",parent_actual_program:id(pb),parent_actual_exact_request:id(parent.value.request_exact_text),whole_original_helpers_preserved:Object.fromEntries(Object.entries(parentHelpers).map(([n,t])=>[n,id(t)])),original_raw_Git_identities_provenance:"SOURCE auditor reported full-file Git identities retained in input binding evidence; no claim these raw bodies have been newly created in Git.",collection_contract:{authority:"Actual issued job directory only; status, complete stdout+stderr dual EOF, and final terminal state.",critical_files:[...pins.map(p=>outputRelative+"/"+p.name+".gz"),outputRelative+"/report.json"],durable_files:["exit.json","exit.witness.json","request.json","owner-intent.json","launch.json","started.json","runner.py","child.json","stdout.log","stderr.log","stdin.bin","launch.lock","owner.lock"],gzip_capture:"Opaque complete original binary responses; fixed 65536-byte version-pinned pages and complete before/after original metadata. Preserve every base64 payload. No UTF8 transformation of gzip bytes.",gzip_mode:384,report_mode:384,source_raw_metadata:"Original before and after metadata only; source body is read by this data-only producer. Compare bytes, SHA, mode, version, and link1 to frozen pins.",independent_archive_check:"Actual complete compressed byte SHA/Git and full gzip CRC32/ISIZE decompression must be checked from collected bytes; verify decompressed bytes/SHA/Git/newlines against original source identities.",body_archive_before_actual_collection:"PENDING",root_only_start:true}});
  const specText=I.canonical(spec),assembled=eval("("+assembler.body+")")(spec,program.body,pinText,base,I);
  need(c.key+" new assembler exact whole request",assembled.request_text===requestText&&same(assembled.request,req));
  const requestInverse=fields(parent.value.request_exact_text,requestText,c.key+" request");
  need(c.key+" exact four whole changed request fields",same(requestInverse.edits.map(x=>x.key),["args","cwd","idempotency_key","stdin"]));
  need(c.key+" exact original eleven request fields no omission change",same(Object.keys(req).sort(),Object.keys(pq).sort())&&["cpu_quota_percent","env","executable","host","memory_max_bytes","nice","timeout_seconds"].every(k=>same(req[k],pq[k])));
  const specInverse=fields(T.parent_spec,specText,c.key+" spec");
  output[c.key]={program_text:program.body,assembler_text:assembler.body,pin_text:pinText,spec_text:specText,request_text:requestText,private_base:base,original_input_provenance:c.entries,program_inverse:program.inverse,assembler_inverse:assembler.inverse,spec_inverse:specInverse,request_inverse:requestInverse,unchanged_helpers:spec.whole_original_helpers_preserved};
 }
 need("two exact fresh operations distinct",JSON.parse(output.bit76.request_text).idempotency_key!==JSON.parse(output.weight63.request_text).idempotency_key);
 return{schema:"heptakernel.source-raw-four-plus-six-gzip-author-replay.v1",status:"PASS_STATIC_UNEXECUTED",checks,check_count:checks.length,outputs:output,producer_starts:0,H_calls:0,main_writes:0};
}