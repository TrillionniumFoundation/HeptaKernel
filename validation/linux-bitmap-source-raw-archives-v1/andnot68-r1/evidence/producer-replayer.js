function prepareWeightAndNotSourceRawGzipCandidate(T,I,bindings) {
 "use strict";
 const checks=[],id=(x,m=420)=>I.identity(x,m),same=(a,b)=>I.canonical(a)===I.canonical(b),need=(label,ok)=>{if(!ok)throw Error(label);checks.push({check:label,pass:true});};
 const P=eval("("+T.projector+")"),known=[...new Set(Object.values(bindings))];
 const pins={
  parent_program:"a5b76758f84aa3b5f0399f524126df68f47643c9",
  parent_assembler:"fc86b69fdc8d1d8b0fa5c7212299d6f4e5314b20",
  parent_spec:"3a57c69cc596b6a41411ae86fbfac9f1048cddb3",
  parent_issued:"0f41ce557724a7d25100f1c81e621b3931835146",
  parent_critical:"9d8c788ea847c6d7c0954bb7ec8193ca4d493a5b",
  parent_byte_root:"cf0ef654062d185d5875090a87eaf305f9c893d5",
  source_root:"cd9eb8a6fda895895fd4fb92d1d3a9129eb381f1",
  source_final:"580ced270e96761ac7a3daa0019c8d43193b449f",
  raw_metadata:"59645d0facc9480501571476ee1ea17a288c64cf",
  publication_proof:"17d7f02c02251a52c30a452929e6cd54e7022433",
  projector:"f0cfdfd1a847e8675155e5630b46c32377364d97",
  report_reader:"9f2f5d156def3c5a59a7c7a61ec80ddd58f6fca5"
 };
 for(const [role,pin] of Object.entries(pins))need("whole actual input "+role,typeof T[role]==="string"&&id(T[role]).git_blob===pin);
 function restore(text){
  const e=JSON.parse(text),B={};
  for(const s of e.private_slots){const x=known.find(x=>id(x).bytes===s.bytes&&id(x).sha256===s.sha256);need("exact known private binding "+s.marker,x!==undefined);B[s.marker]=x;}
  const raw=P(e.projection,B,"restore",I).text;
  need("whole original projected identity "+e.original_identity.git_blob,same(id(raw),e.original_identity));
  return {text:raw,value:JSON.parse(raw)};
 }
 function original(row){
  need("entire original request representation",typeof row.request_text==="string"&&same(JSON.parse(row.request_text),row.request));
  if(row.original_request_identity)need("entire original request identity",same(id(row.request_text),row.original_request_identity));
  need("entire original response identity",same(id(row.original_response_text),row.original_response_identity));
  const m=JSON.parse(row.original_response_text);
  need("actual successful original response",m.isError!==true&&row.is_error!==true);
  return I.U(m);
 }
 function gitRecord(row){
  need("publication whole original GET response",same(id(row.original_response_text),row.original_response_identity));
  const m=JSON.parse(row.original_response_text);need("publication GET success",!m.isError);
  return JSON.parse(I.U(m).content);
 }
 const pub=JSON.parse(T.publication_proof),commit=gitRecord(pub.commit_record);
 need("exact actual published commit",pub.publication_commit==="c66341e697843e1ffff61b3db4deabf142c9ba26"&&commit.sha===pub.publication_commit);
 need("original commit GET route",pub.commit_record.request.url==="https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/commits/"+commit.sha);
 let treeSha=commit.tree.sha;const components=["validation","native-linux-bitmap-weight-andnot-v1-20261223","source-r1"];
 need("complete four publication tree records",pub.tree_records.length===4);
 for(let n=0;n<4;n++){
  const row=pub.tree_records[n],tree=gitRecord(row);
  need("complete original tree "+n,row.request.url==="https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/trees/"+treeSha&&tree.sha===treeSha&&tree.truncated===false&&Array.isArray(tree.tree));
  if(n<3){const found=tree.tree.filter(x=>x.path===components[n]);need("single canonical component tree "+n,found.length===1&&found[0].type==="tree"&&found[0].mode==="040000");treeSha=found[0].sha;}
  else for(const [path,pin]of [["root-result.json",pins.source_root],["root-final.json",pins.source_final]]){const found=tree.tree.filter(x=>x.path===path);need("actual published "+path,found.length===1&&found[0].type==="blob"&&found[0].mode==="100644"&&found[0].sha===pin);}
 }
 const issued=restore(T.parent_issued),parent=issued.value,q=JSON.parse(parent.request_exact_text),spec0=JSON.parse(T.parent_spec);
 need("actual successful parent start",I.U(parent.original_start).job.id==="1a2ae3af102-d253-28424");
 need("complete actual parent request",same(id(parent.request_exact_text),parent.request_identity)&&I.canonical(q)===parent.request_exact_text);
 need("parent actual program/spec equality",q.args.length===6&&q.args[4]===T.parent_program&&same(id(T.parent_program),spec0.driver_identity));
 need("parent exact eleven request fields",same(Object.keys(q).sort(),["args","cpu_quota_percent","cwd","env","executable","host","idempotency_key","memory_max_bytes","nice","stdin","timeout_seconds"]));
 need("parent unchanged bounded resources",q.cpu_quota_percent===100&&q.memory_max_bytes===1073741824&&q.nice===10&&q.timeout_seconds===900);
 need("parent exact isolated Python launch",q.host==="desktop"&&q.executable==="/usr/bin/python3"&&same(q.args.slice(0,4),["-I","-S","-B","-c"])&&same(q.env,{LC_ALL:"C.UTF-8",TZ:"UTC"})&&q.cwd===q.args[5]);
 const assemble=eval("("+T.parent_assembler+")");
 need("parent exact assembly replay",assemble(spec0,T.parent_program,q.stdin,q.cwd,I).request_text===parent.request_exact_text);
 const pc=restore(T.parent_critical).value,bytes=[];
 need("actual parent critical job",pc.job_id==="1a2ae3af102-d253-28424");
 const before=original(pc.file.before),after=original(pc.file.after);
 need("parent complete report metadata stable",same(before,after)&&before.mode===384);
 let off=0;
 for(const page of pc.file.pages){const u=original(page),b=I.base64Decode(u.data_base64);need("parent exact original report page",page.kind==="binary"&&page.request.expected_version===before.version&&page.request.offset===off&&page.request.limit===65536&&u.path===before.path&&u.version===before.version&&u.size===before.size&&u.offset===off&&u.next_offset===off+b.length&&I.sha256(b)===u.chunk_sha256&&I.base64Encode(b)===u.data_base64&&u.eof===(off+b.length===before.size));bytes.push(...b);off+=b.length;}
 const reportText=I.utf8Decode(bytes),parentReport=JSON.parse(reportText);
 need("whole original parent report",off===before.size&&same(id(reportText,384),pc.file.original_identity));
 const parentReview=eval("("+T.report_reader+")")(I,reportText,spec0,q.stdin,q.cwd);
 need("actual parent report reader58",parentReview.check_count===58&&parentReview.status==="PASS_REPORTED_LOSSLESS_ONLY");
 const status=original(pc.authority.status),streams=original(pc.authority.streams);
 need("parent original successful complete durable status",status.state==="succeeded"&&status.exit_code===0&&status.output_complete===true&&status.output_durable===true);
 need("parent original status job id",status.job_id==="1a2ae3af102-d253-28424");
 need("parent original streams job id",streams.job_id==="1a2ae3af102-d253-28424");
 for(const name of ["stdout","stderr"]){const s=streams[name];need("parent complete original "+name,s.offset===0&&s.eof===true&&s.next_offset===s.size&&s.size===status.log_bytes[name].stored&&status.log_bytes[name].seen===status.log_bytes[name].stored&&I.utf8(s.text).map(b=>b.toString(16).padStart(2,"0")).join("")===s.bytes_hex);}
 const printed=JSON.parse(streams.stdout.text);
 need("parent original stdout binds whole report",printed.report===before.path&&printed.report_sha256===id(reportText,384).sha256&&printed.original_total_bytes===parentReport.original_total_bytes&&streams.stderr.size===0);
 const parentByteRoot=JSON.parse(T.parent_byte_root),parentRows=parentByteRoot.rows.filter(x=>x.phase==="weight63");
 need("actual parent complete independent byte root",parentByteRoot.status==="PASS_ALL_TEN_COMPLETE_RAW_BYTE_IDENTITIES"&&parentByteRoot.all_ten_entire_results_byte_equal_independent_peer===true&&parentRows.length===6);
 for(const f of parentReport.files){const rows=parentRows.filter(x=>x.name===f.original_identity.name);need("parent full raw and compressed bytes "+f.original_identity.name,rows.length===1&&rows[0].byte_verification.raw.bytes===f.original_identity.bytes&&rows[0].byte_verification.raw.sha256===f.original_identity.sha256&&rows[0].byte_verification.raw.newline_count===f.original_identity.rows&&rows[0].byte_verification.compressed.bytes===f.archive_identity.bytes&&rows[0].byte_verification.compressed.sha256===f.archive_identity.sha256&&rows[0].byte_verification.status==="PASS_COMPLETE_BYTES");}
 const root=JSON.parse(T.source_root),rootFinal=JSON.parse(T.source_final),metadataOriginal=restore(T.raw_metadata),meta=metadataOriginal.value;
 need("actual SOURCE20 qualification",root.status==="PASS_ACTUAL_SOURCE20_WITH_READER_PHYSICAL_MODE_CORRECTION"&&root.exit_code===0&&root.actual_source_tests===20&&root.source_files===68&&root.errors===0&&root.failures===0&&root.native_executions===0);
 need("actual root final complete result identity",same(rootFinal.root_result,id(T.source_root))&&rootFinal.source_files===68&&rootFinal.actual_source_tests===20);
 need("original report exact provenance",same(meta.actual_report_identity,root.critical.report.identity)&&meta.actual_report_identity.sha256==="f34c522e56919f4a5827a2bc6f22cc036bd7d7f2de2e13b2f1bdfe7736a3e9a4");
 need("original source job and metadata record",meta.job_id===root.actual_job&&same(root.raw_metadata_capsule,id(T.raw_metadata))&&meta.raw_body_reads===0);
 const names=["boundaries","corpus","domain-refusals","fuel-and-shift","goldens","parser-refusals"];
 need("six exact original source stream roles",same(Object.keys(meta.files).sort(),names));
 const entries=[];
 for(const name of names){
  const v=meta.files[name],p=v.producer_reported,rb=original(v.before),ra=original(v.after),rr=root.raw_metadata[name];
  need(name+" exact before/after original strings",v.before.original_response_text===v.after.original_response_text&&same(rb,ra));
  for(const row of [v.before,v.after])need(name+" actual original metadata request",row.kind==="info"&&row.tool==="mcp__codex_apps__h_file_info"&&same(row.request,{host:"desktop",path:v.path}));
  need(name+" exact source body provenance",v.full_body_archive==="PENDING"&&rr.full_body_archive==="PENDING"&&rr.actual_single_link===true&&same(rr.reported_identity,{bytes:p.bytes,git_blob:p.git_blob,mode:p.mode,sha256:p.sha256})&&rr.reported_rows===p.rows);
  need(name+" exact physical metadata",rb.path===v.path&&p.path===v.path&&rb.size===p.bytes&&rb.sha256===p.sha256&&rb.mode===420&&p.mode===420&&rb.metadata.link_count===1&&rb.metadata.mode===420&&rb.version===rr.version);
  need(name+" bounded exact source fields",Number.isSafeInteger(p.bytes)&&p.bytes>0&&Number.isSafeInteger(p.rows)&&p.rows>0&&/^[0-9a-f]{64}$/.test(p.sha256)&&/^[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$/.test(rb.version));
  const leaf=name+".jsonl";need(name+" original basename",v.path.endsWith("/"+leaf));
  entries.push({name:leaf,path:v.path,bytes:p.bytes,mode:rb.mode,rows:p.rows,sha256:p.sha256,version:rb.version,reported_git_blob:p.git_blob});
 }
 const sourceRelative="source-controls-r1/suite",base=entries[0].path.slice(0,-("/"+sourceRelative+"/"+entries[0].name).length);
 need("exact complete canonical new source base",base.endsWith("/linux-bitmap-weight-andnot-v1-source-r1")&&entries.every(x=>x.path===base+"/"+sourceRelative+"/"+x.name)&&base!==q.cwd);
 const pinRows=entries.map(({name,bytes,mode,rows,sha256,version})=>({bytes,mode,name,rows,sha256,version})),pinText=I.canonical(pinRows);
 need("exact totals from six original metadata",pinRows.reduce((s,x)=>s+x.bytes,0)===19740201&&pinRows.reduce((s,x)=>s+x.rows,0)===2471&&root.raw_total_actual_bytes===19740201&&root.raw_reported_rows===2471);
 need("bounded complete explicit metadata stdin",id(pinText).bytes>0&&id(pinText).bytes<=65536);
 function edits(parentBody,changes){
  let body=parentBody;const changeset=[];
  for(const [label,oldText,newText]of changes){const at=body.indexOf(oldText);need(label+" unique exact span",at>=0&&body.indexOf(oldText,at+1)<0&&oldText!==newText);const before=id(body),out=body.slice(0,at)+newText+body.slice(at+oldText.length);changeset.push({label,character_offset:at,byte_offset:I.utf8(body.slice(0,at)).length,old_text:oldText,new_text:newText,before_state:before,after_state:id(out)});body=out;}
  let undo=body;for(const e of [...changeset].reverse()){need(e.label+" whole child state",same(id(undo),e.after_state)&&undo.slice(e.character_offset,e.character_offset+e.new_text.length)===e.new_text);undo=undo.slice(0,e.character_offset)+e.old_text+undo.slice(e.character_offset+e.new_text.length);need(e.label+" whole parent state",same(id(undo),e.before_state));}
  need("entire actual parent program restored",undo===parentBody);
  return{body,inverse:{parent_body:parentBody,child_body:body,parent_identity:id(parentBody),child_identity:id(body),edits:changeset}};
 }
 const program=edits(T.parent_program,[
  ["six original metadata hash",spec0.private_pin_text_identity.sha256,id(pinText).sha256],
  ["exact new original source-base hash",spec0.private_base_sha256,id(base).sha256],
  ["component report schema","heptakernel.bitmap-weight-and-SOURCE-original-jsonl-lossless-gzip-archive.v1","heptakernel.bitmap-weight-andnot-SOURCE-original-jsonl-lossless-gzip-archive.v1"],
  ["actual source report provenance",spec0.original_source_report_identity.sha256,meta.actual_report_identity.sha256]
 ]);
 const helperBodies={},helperIds={};
 for(const name of ["require","no_execution","info","digest_stream"]){
  const cut=text=>{const a=text.indexOf("def "+name+"(");need("whole helper start "+name,a>=0);const tail=text.slice(a),next=tail.slice(1).search(/\n(?=\S)/);return text.slice(a,next<0?text.length:a+1+next+1);};
  const old=cut(T.parent_program),now=cut(program.body);
  need("whole actual helper unchanged "+name,old===now&&same(id(old),spec0.whole_original_helpers_preserved[name]));
  helperBodies[name]={parent:old,child:now};helperIds[name]=id(now);
 }
 const request=JSON.parse(parent.request_exact_text);
 request.args=[...q.args.slice(0,4),program.body,base];request.cwd=base;request.stdin=pinText;
 request.idempotency_key="hepta-bitmap-weight-andnot-source68-raw6-gzip-r1-59645d0facc9";
 const requestText=I.canonical(request),spec=JSON.parse(T.parent_spec),out="source-raw-gzip-archive-r1";
 Object.assign(spec,{
  schema:"heptakernel.bitmap-weight-andnot-source-raw6-gzip.assembly-spec.v1",
  actual_SOURCE_evidence:id(T.source_root).git_blob,actual_SOURCE_root_final:id(T.source_final),
  actual_source_count:68,actual_source_job:root.actual_job,actual_source_tests:20,
  actual_source_publication:{commit:pub.publication_commit,tree:commit.tree.sha,root_result:id(T.source_root),root_final:id(T.source_final),original_GET_path_proof:id(T.publication_proof)},
  actual_input_total_bytes:19740201,expected_original_rows:2471,
  complete_original_input_binding:entries.map(()=>id(T.raw_metadata)),
  computed_exact_request_identity:id(requestText),driver_identity:id(program.body),
  frozen_inputs:pinRows.map(({version,...p})=>({...p,version_sha256:id(version).sha256})),
  idempotency_key:request.idempotency_key,original_source_report_identity:meta.actual_report_identity,
  outputs:[...pinRows.map(p=>out+"/"+p.name+".gz"),out+"/report.json"],
  private_base_sha256:id(base).sha256,private_pin_text_identity:id(pinText),
  readonly_original_files:pinRows.map(p=>sourceRelative+"/"+p.name),source_relative:sourceRelative,
  parent_actual_exact_request:id(parent.request_exact_text),parent_actual_issued:id(T.parent_issued),
  parent_actual_job:"1a2ae3af102-d253-28424",parent_actual_program:id(T.parent_program),
  parent_successful_original_report_identity:pc.file.original_identity,parent_successful_archive_root:id(T.parent_byte_root),
  whole_original_helpers_preserved:helperIds
 });
 spec.collection_contract.critical_files=[...spec.outputs];
 const specText=I.canonical(spec),assembled=assemble(spec,program.body,pinText,base,I);
 need("unchanged parent assembler exact request",assembled.request_text===requestText&&same(assembled.request,request));
 need("same eleven request keys",same(Object.keys(request).sort(),Object.keys(q).sort()));
 for(const key of ["cpu_quota_percent","env","executable","host","memory_max_bytes","nice","timeout_seconds"])need("unchanged original request "+key,same(request[key],q[key]));
 function fields(parentText,childText,label){
  let state=JSON.parse(parentText),after=JSON.parse(childText),ed=[];
  need(label+" canonical original parent",I.canonical(state)===parentText);
  for(const key of [...new Set([...Object.keys(state),...Object.keys(after)])].sort()){
   const oldPresent=Object.hasOwn(state,key),newPresent=Object.hasOwn(after,key);
   if(oldPresent===newPresent&&(!oldPresent||same(state[key],after[key])))continue;
   const before=id(I.canonical(state)),old=state[key];
   if(newPresent)state[key]=after[key];else delete state[key];
   ed.push({key,old_present:oldPresent,new_present:newPresent,...oldPresent?{old_value:old}:{},...newPresent?{new_value:after[key]}:{},before_state:before,after_state:id(I.canonical(state))});
  }
  need(label+" complete child fields",I.canonical(state)===childText);
  for(const e of [...ed].reverse()){need(label+" reverse before "+e.key,same(id(I.canonical(state)),e.after_state));if(e.old_present)state[e.key]=e.old_value;else delete state[e.key];need(label+" reverse after "+e.key,same(id(I.canonical(state)),e.before_state));}
  need(label+" entire parent restored",I.canonical(state)===parentText);
  return{parent_body:parentText,child_body:childText,parent_identity:id(parentText),child_identity:id(childText),edits:ed};
 }
 const requestInverse=fields(parent.request_exact_text,requestText,"request"),specInverse=fields(T.parent_spec,specText,"spec");
 need("only four actual request fields differ",same(requestInverse.edits.map(x=>x.key),["args","cwd","idempotency_key","stdin"]));
 need("whole assembler unchanged",id(T.parent_assembler).git_blob===pins.parent_assembler);
 need("same future output leaf and input directory",spec.output_relative===spec0.output_relative&&spec.source_relative===spec0.source_relative);
 return{schema:"heptakernel.weight-andnot-source-raw6-gzip-static-candidate-replay.v1",status:"PASS_STATIC_UNEXECUTED",checks,check_count:checks.length,outputs:{program_text:program.body,assembler_text:T.parent_assembler,pin_text:pinText,spec_text:specText,request_text:requestText,private_base:base,original_input_provenance:entries,program_inverse:program.inverse,assembler_inverse:{parent_body:T.parent_assembler,child_body:T.parent_assembler,parent_identity:id(T.parent_assembler),child_identity:id(T.parent_assembler),edits:[]},spec_inverse:specInverse,request_inverse:requestInverse,whole_helpers:helperBodies,unchanged_helpers:helperIds},parent_actual_report_review:parentReview,source_provenance:{report_identity:meta.actual_report_identity,metadata_original_identity:id(metadataOriginal.text),source_root:id(T.source_root),source_final:id(T.source_final),publication_commit:pub.publication_commit},H_calls:0,producer_starts:0,main_writes:0};
}