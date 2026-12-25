function reviewAndNotRawGzipPeer(T,I,bindings) {
return (function reviewAndNotRawGzipPeerImpl(T,I,values,expected){
 const checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b),need=(label,ok)=>{checks.push({check:label,pass:!!ok});if(!ok)throw Error(label);};
 for(const [role,pin]of Object.entries(expected))need("full original input "+role,typeof T[role]==="string"&&eq(I.identity(T[role]),pin));
 const P=eval("("+T.projector+")"),known=[...new Set(Object.values(values))];
 function restore(text,label){
  const e=JSON.parse(text),B={};
  for(const slot of e.private_slots){const v=known.find(x=>I.identity(x).bytes===slot.bytes&&I.identity(x).sha256===slot.sha256);need(label+" slot "+slot.marker,v!==undefined);B[slot.marker]=v;}
  const raw=P(e.projection,B,"restore",I).text;need(label+" full original identity",eq(I.identity(raw),e.original_identity));return {raw,value:JSON.parse(raw)};
 }
 function original(row,label){
  if(Object.hasOwn(row,"original_request_identity"))need(label+" exact request identity",eq(I.identity(row.request_text),row.original_request_identity));
  else need(label+" actual authority request-identity omission",["status","streams"].includes(row.kind)&&["mcp__codex_apps__h_process_status","mcp__codex_apps__h_process_read"].includes(row.tool)&&typeof row.request_text==="string");
  need(label+" original request object",eq(JSON.parse(row.request_text),row.request));
  need(label+" exact response identity",eq(I.identity(row.original_response_text),row.original_response_identity));
  const r=JSON.parse(row.original_response_text);need(label+" original successful response",r.isError!==true&&row.is_error!==true);return I.U(r);
 }
 const request=restore(T.request,"request"),ri=restore(T.request_whole_inverse_projection,"request inverse"),mi=restore(T.raw_metadata,"raw metadata"),pi=restore(T.parent_issued,"parent issued"),pc=restore(T.parent_critical,"parent critical"),ar=restore(T.author_result,"author result");
 const q=request.value,parent=JSON.parse(pi.value.request_exact_text),spec=JSON.parse(T.spec),parentSpec=JSON.parse(T.parent_spec),root=JSON.parse(T.source_root),sourceFinal=JSON.parse(T.source_final),contract=JSON.parse(T.collection_contract),meta=mi.value,pins=JSON.parse(T.metadata_stdin);
 need("candidate canonical exact request",I.canonical(q)===request.raw&&eq(I.identity(request.raw),spec.computed_exact_request_identity));
 need("parent actual canonical request",I.canonical(parent)===pi.value.request_exact_text&&eq(I.identity(pi.value.request_exact_text),pi.value.request_identity));
 need("parent actual issued program unchanged",parent.args[4]===T.parent_program&&I.U(pi.value.original_start).job.id==="1a2ae3af102-d253-28424");
 need("candidate full actual program",q.args[4]===T.program&&eq(I.identity(T.program),spec.driver_identity));
 need("same eleven exact request fields",eq(Object.keys(q).sort(),Object.keys(parent).sort())&&eq(Object.keys(q).sort(),["args","cpu_quota_percent","cwd","env","executable","host","idempotency_key","memory_max_bytes","nice","stdin","timeout_seconds"]));
 for(const k of ["cpu_quota_percent","cwd","env","executable","host","memory_max_bytes","nice","timeout_seconds","stdin","args","idempotency_key"])need("request inverse contains complete field "+k,Object.hasOwn(q,k)&&Object.hasOwn(parent,k));
 for(const [k,v]of Object.entries({cpu_quota_percent:100,memory_max_bytes:1073741824,nice:10,timeout_seconds:900}))need("fixed parent resource "+k,q[k]===v&&parent[k]===v&&spec.resources[k]===v);
 for(const k of ["cpu_quota_percent","env","executable","host","memory_max_bytes","nice","timeout_seconds"])need("unchanged parent field "+k,eq(q[k],parent[k]));
 need("fixed isolated interpreter and environment",q.host==="desktop"&&q.executable==="/usr/bin/python3"&&eq(q.env,{LC_ALL:"C.UTF-8",TZ:"UTC"})&&q.args.length===6&&eq(q.args.slice(0,4),["-I","-S","-B","-c"]));
 need("exact explicit bounded stdin",q.stdin===T.metadata_stdin&&eq(I.identity(q.stdin),spec.private_pin_text_identity)&&I.identity(q.stdin).bytes===1536);
 need("new source base hash and cwd",q.args[5]===q.cwd&&q.cwd!==parent.cwd&&I.identity(q.cwd).sha256===spec.private_base_sha256&&q.cwd.endsWith("/linux-bitmap-weight-andnot-v1-source-r1"));
 need("fresh operation key",q.idempotency_key==="hepta-bitmap-weight-andnot-source68-raw6-gzip-r1-59645d0facc9"&&q.idempotency_key!==parent.idempotency_key&&q.idempotency_key===spec.idempotency_key);
 const inv=JSON.parse(T.program_whole_inverse);
 need("four exact program spans",inv.edits.length===4&&inv.parent_body===T.parent_program&&inv.child_body===T.program);
 need("whole program endpoints",eq(I.identity(inv.parent_body),inv.parent_identity)&&eq(I.identity(inv.child_body),inv.child_identity));
 const expectedSpans=[
  [parentSpec.private_pin_text_identity.sha256,I.identity(T.metadata_stdin).sha256],
  [parentSpec.private_base_sha256,I.identity(q.cwd).sha256],
  ["heptakernel.bitmap-weight-and-SOURCE-original-jsonl-lossless-gzip-archive.v1","heptakernel.bitmap-weight-andnot-SOURCE-original-jsonl-lossless-gzip-archive.v1"],
  [parentSpec.original_source_report_identity.sha256,meta.actual_report_identity.sha256]
 ];
 let body=inv.parent_body;
 for(let n=0;n<inv.edits.length;n++){
  const e=inv.edits[n];need("program span"+n+" explicit intended values",eq([e.old_text,e.new_text],expectedSpans[n]));
  need("program span"+n+" full before and byte offset",eq(I.identity(body),e.before_state)&&I.utf8(body.slice(0,e.character_offset)).length===e.byte_offset);
  need("program span"+n+" original exact unique slice",body.slice(e.character_offset,e.character_offset+e.old_text.length)===e.old_text&&body.split(e.old_text).length===2);
  body=body.slice(0,e.character_offset)+e.new_text+body.slice(e.character_offset+e.old_text.length);
  need("program span"+n+" full after",eq(I.identity(body),e.after_state));
 }
 need("whole forward program equals actual",body===T.program);
 for(let n=inv.edits.length-1;n>=0;n--){
  const e=inv.edits[n];need("program reverse"+n+" full child",eq(I.identity(body),e.after_state)&&body.slice(e.character_offset,e.character_offset+e.new_text.length)===e.new_text);
  body=body.slice(0,e.character_offset)+e.old_text+body.slice(e.character_offset+e.new_text.length);
  need("program reverse"+n+" full parent",eq(I.identity(body),e.before_state));
 }
 need("whole inverse program equals actual qualified parent",body===T.parent_program);
 function fields(iv,parentText,childText,label,count){
  need(label+" complete endpoints",iv.parent_body===parentText&&iv.child_body===childText&&eq(I.identity(parentText),iv.parent_identity)&&eq(I.identity(childText),iv.child_identity)&&iv.edits.length===count);
  let x=JSON.parse(parentText);
  for(const e of iv.edits){
   need(label+" field "+e.key+" whole before",eq(I.identity(I.canonical(x)),e.before_state)&&Object.hasOwn(x,e.key)===e.old_present&&(!e.old_present||eq(x[e.key],e.old_value)));
   if(e.new_present)x[e.key]=e.new_value;else delete x[e.key];
   need(label+" field "+e.key+" whole after",eq(I.identity(I.canonical(x)),e.after_state));
  }
  need(label+" forward full equality",I.canonical(x)===childText);
  for(const e of [...iv.edits].reverse()){
   need(label+" reverse "+e.key+" whole child",eq(I.identity(I.canonical(x)),e.after_state)&&Object.hasOwn(x,e.key)===e.new_present&&(!e.new_present||eq(x[e.key],e.new_value)));
   if(e.old_present)x[e.key]=e.old_value;else delete x[e.key];
   need(label+" reverse "+e.key+" whole parent",eq(I.identity(I.canonical(x)),e.before_state));
  }
  need(label+" reverse full equality",I.canonical(x)===parentText);
 }
 fields(ri.value,pi.value.request_exact_text,request.raw,"request",4);
 need("only four request changes",eq(ri.value.edits.map(e=>e.key),["args","cwd","idempotency_key","stdin"]));
 fields(JSON.parse(T.spec_whole_inverse),T.parent_spec,T.spec,"spec",25);
 function helper(text,name){
  const lines=text.split(/(?<=\n)/),a=lines.findIndex(s=>s.startsWith("def "+name+"("));if(a<0)throw Error("missing helper");let last=a;
  for(let n=a+1;n<lines.length;n++){if(lines[n].trim()==="")continue;if(!/^[ \t]/.test(lines[n]))break;last=n;}
  need("whole helper exact separator "+name,lines[last+1]==="\n");
  return lines.slice(a,last+2).join("");
 }
 const helpers={};
 for(const n of ["require","no_execution","info","digest_stream"]){
  const old=helper(T.parent_program,n),now=helper(T.program,n);
  need("entire original helper "+n,old===now&&eq(I.identity(now),spec.whole_original_helpers_preserved[n])&&eq(I.identity(old),parentSpec.whole_original_helpers_preserved[n]));helpers[n]=I.identity(now);
 }
 need("assembler unchanged and whole actual identity",I.identity(T.parent_assembler).git_blob==="fc86b69fdc8d1d8b0fa5c7212299d6f4e5314b20");
 const assemble=eval("("+T.parent_assembler+")");
 need("same assembler exact parent",assemble(parentSpec,T.parent_program,parent.stdin,parent.cwd,I).request_text===pi.value.request_exact_text);
 need("same assembler exact child",assemble(spec,T.program,T.metadata_stdin,q.cwd,I).request_text===request.raw);
 need("actual source20 job and complete qualification",root.actual_job==="1a2ae44d94f-d253-28534"&&meta.job_id===root.actual_job&&root.status==="PASS_ACTUAL_SOURCE20_WITH_READER_PHYSICAL_MODE_CORRECTION"&&root.exit_code===0&&root.actual_source_tests===20&&root.source_files===68&&root.errors===0&&root.failures===0&&root.native_executions===0);
 need("source final full result identity",eq(sourceFinal.root_result,I.identity(T.source_root))&&sourceFinal.actual_source_tests===20&&sourceFinal.source_files===68);
 need("exact original report provenance",eq(meta.actual_report_identity,root.critical.report.identity)&&eq(meta.actual_report_identity,spec.original_source_report_identity));
 need("exact raw capsule source binding",eq(root.raw_metadata_capsule,I.identity(T.raw_metadata))&&meta.raw_body_reads===0);
 const names=["boundaries.jsonl","corpus.jsonl","domain-refusals.jsonl","fuel-and-shift.jsonl","goldens.jsonl","parser-refusals.jsonl"];
 need("exact unique ordered six pins",pins.length===6&&new Set(pins.map(p=>p.name)).size===6&&eq(pins.map(p=>p.name),names)&&eq(Object.keys(meta.files).sort(),names.map(n=>n.slice(0,-6))));
 const rows=[];
 for(let n=0;n<names.length;n++){
  const pin=pins[n],name=pin.name.slice(0,-6),f=meta.files[name],rr=root.raw_metadata[name],reported=f.producer_reported;
  const before=original(f.before,name+" before"),after=original(f.after,name+" after");
  need(name+" exact physical response equality",f.before.original_response_text===f.after.original_response_text&&eq(before,after));
  for(const [phase,row]of [["before",f.before],["after",f.after]])need(name+" "+phase+" actual info request",row.kind==="info"&&row.tool==="mcp__codex_apps__h_file_info"&&eq(row.request,{host:"desktop",path:f.path}));
  need(name+" exact source pathname",f.path===q.cwd+"/source-controls-r1/suite/"+pin.name&&reported.path===f.path&&before.path===f.path);
  need(name+" actual single regular link and mode0644",before.mode===420&&before.metadata.mode===420&&before.metadata.link_count===1&&pin.mode===420&&reported.mode===420&&rr.actual_single_link===true);
  need(name+" full metadata and report content identity",before.size===pin.bytes&&before.sha256===pin.sha256&&reported.bytes===pin.bytes&&reported.sha256===pin.sha256&&reported.rows===pin.rows);
  need(name+" exact full version string",before.version===pin.version&&before.version===rr.version&&/^[0-9]+:[0-9]+:[0-9]+:[0-9]+:[0-9]+$/.test(pin.version));
  need(name+" root reported identity",eq(rr.reported_identity,{bytes:pin.bytes,git_blob:reported.git_blob,mode:420,sha256:pin.sha256})&&rr.reported_rows===pin.rows);
  need(name+" body pending boundary",f.full_body_archive==="PENDING"&&rr.full_body_archive==="PENDING");
  const compact={bytes:pin.bytes,mode:pin.mode,name:pin.name,rows:pin.rows,sha256:pin.sha256,version_sha256:I.identity(pin.version).sha256};
  need(name+" spec exact pin",eq(compact,spec.frozen_inputs[n]));
  need(name+" collection exact raw provenance",eq({...compact,source_reported_computed_git:reported.git_blob},contract.paths.sources[n]));
  need(name+" original metadata pointer",eq(spec.complete_original_input_binding[n],I.identity(T.raw_metadata)));
  rows.push({...compact,source_reported_computed_git:reported.git_blob});
 }
 need("six input byte and row totals",pins.reduce((a,p)=>a+p.bytes,0)===19740201&&pins.reduce((a,p)=>a+p.rows,0)===2471&&root.raw_total_actual_bytes===19740201&&root.raw_reported_rows===2471);
 const pub=JSON.parse(T.publication_proof);
 function gitValue(row,label){need(label+" exact raw GET response",eq(I.identity(row.original_response_text),row.original_response_identity));const r=JSON.parse(row.original_response_text);need(label+" successful GET",r.isError!==true);return JSON.parse(I.U(r).content);}
 const commit=gitValue(pub.commit_record,"published commit");
 need("actual source publication commit",commit.sha==="c66341e697843e1ffff61b3db4deabf142c9ba26"&&pub.publication_commit===commit.sha&&pub.commit_record.request.url==="https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/commits/"+commit.sha);
 let ts=commit.tree.sha;const dirs=["validation","native-linux-bitmap-weight-andnot-v1-20261223","source-r1"];
 need("four actual complete publication trees",pub.tree_records.length===4);
 for(let n=0;n<4;n++){const row=pub.tree_records[n],tree=gitValue(row,"tree"+n);need("actual complete tree chain"+n,tree.sha===ts&&tree.truncated===false&&row.request.url==="https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/trees/"+ts);if(n<3){const items=tree.tree.filter(x=>x.path===dirs[n]);need("exact publication directory"+n,items.length===1&&items[0].type==="tree"&&items[0].mode==="040000");ts=items[0].sha;}else for(const [path,role]of [["root-result.json","source_root"],["root-final.json","source_final"]]){const items=tree.tree.filter(x=>x.path===path);need("actual published "+path,items.length===1&&items[0].type==="blob"&&items[0].mode==="100644"&&items[0].sha===I.identity(T[role]).git_blob);}}
 need("spec full publication tree proof",eq(spec.actual_source_publication.original_GET_path_proof,I.identity(T.publication_proof))&&spec.actual_source_publication.commit===commit.sha&&spec.actual_source_publication.tree===commit.tree.sha);
 const stat=original(pc.value.authority.status,"qualified parent archive status"),streams=original(pc.value.authority.streams,"qualified parent archive streams");
 need("actual parent archive succeeded",stat.job_id==="1a2ae3af102-d253-28424"&&stat.state==="succeeded"&&stat.exit_code===0&&stat.output_complete===true&&stat.output_durable===true);
 for(const name of ["stdout","stderr"])need("parent full EOF "+name,streams.job_id===stat.job_id&&streams[name].offset===0&&streams[name].eof===true&&streams[name].next_offset===streams[name].size&&streams[name].size===stat.log_bytes[name].stored&&stat.log_bytes[name].seen===stat.log_bytes[name].stored);
 const byteRoot=JSON.parse(T.parent_byte_root);
 need("actual parent independent bytes qualification",byteRoot.status==="PASS_ALL_TEN_COMPLETE_RAW_BYTE_IDENTITIES"&&byteRoot.all_ten_entire_results_byte_equal_independent_peer===true&&byteRoot.rows.filter(x=>x.phase==="weight63").length===6);
 const imports=T.program.split("\n").filter(s=>/^(import|from) /.test(s));
 need("only fixed standard library imports",eq(imports,["import gzip","import hashlib","import json","import os","from pathlib import Path","import stat","import sys","import time"]));
 for(const fragment of [
 'PIN_TEXT = sys.stdin.read(65537)',
 'OUT = BASE / "source-raw-gzip-archive-r1"',
 'require(not OUT.exists(), "fresh archive output required")',
 'sys.addaudithook(no_execution)\nOUT.mkdir(mode=0o700)',
 'source = BASE / "source-controls-r1" / "suite" / pin["name"]',
 'with source.open("rb") as inp, target.open("xb") as raw:',
 'os.fchmod(raw.fileno(), 0o600)',
 'with gzip.GzipFile(filename="", mode="wb", compresslevel=6,\n                           fileobj=raw, mtime=0) as sink:',
 'require(info(source) == before, "original changed while archiving")',
 'compressed_before = digest_stream(inp)',
 'with gzip.open(target, "rb") as replay:',
 'require(recovered == observed, "complete lossless decompression mismatch")',
 'require(info(target) == archive_before and archived == compressed_before,',
 'require(info(source) == before, "original changed during saved archive verification")',
 'with path.open("xb") as stream:',
 'require(path.read_bytes() == raw_report, "report complete byte readback")'
 ])need("fixed data-only program "+fragment.split("\n")[0],T.program.includes(fragment));
 need("source read mode only rb",(T.program.match(/source\.open\([^)]*\)/g)||[]).join("")==='source.open("rb")');
 need("exact fresh seven output leaves",eq(spec.outputs,[...names.map(n=>"source-raw-gzip-archive-r1/"+n+".gz"),"source-raw-gzip-archive-r1/report.json"])&&eq(spec.outputs,contract.paths.outputs));
 need("output report digest provenance only",T.program.includes('"original_source_report_sha256": "'+meta.actual_report_identity.sha256+'"')&&spec.source_report_binding_scope.includes("does not reread report.json")&&contract.provenance_scope.includes("does not open"));
 need("fixed collection contract resources and explicit stdin",eq(contract.request.resources,spec.resources)&&eq(contract.request.explicit_stdin,I.identity(T.metadata_stdin))&&contract.request.root_only_start===true);
 need("fixed13 durable contract including explicit stdin",contract.collection.durable_names.length===13&&contract.collection.durable_names.includes("stdin.bin"));
 need("opaque gzip full-byte check remains future",contract.readers.bytes.no_new_process===true&&contract.readers.bytes.additional_binding.includes("raw Git")&&spec.original_raw_body_transfer_completed===false&&spec.independent_raw_line_enumeration_completed===false);
 need("author result complete frozen material identities",ar.value.check_count===285&&ar.value.checks.length===285&&ar.value.checks.every(x=>x.pass)&&ar.value.outputs.program_text===T.program&&ar.value.outputs.spec_text===T.spec&&ar.value.outputs.pin_text===T.metadata_stdin&&ar.value.outputs.request_text===request.raw&&eq(ar.value.outputs.program_inverse,inv)&&eq(ar.value.outputs.request_inverse,ri.value));
 const diag=JSON.parse(T.diagnostics);need("author diagnostics retained and producer0",diag.entries.length===4&&diag.H_calls===0&&diag.producer_starts===0&&diag.main_writes===0);
 return {schema:"heptakernel.andnot-source-raw6-gzip-independent-peer-review.v1",status:"PASS_STATIC_NO_CONCRETE_BLOCKER",scope:"Independent full-original binding and transformation review. No H or Python/gzip/source/VM/compiler/native execution.",inputs:expected,check_count:checks.length,checks,raw_files:rows,totals:{bytes:19740201,reported_rows:2471,files:6},program:{identity:I.identity(T.program),parent:I.identity(T.parent_program),edits:4,whole_helpers:helpers},request:{identity:I.identity(request.raw),parent:I.identity(pi.value.request_exact_text),changed_fields:["args","cwd","idempotency_key","stdin"],resources:spec.resources,field_count:11},spec_edits:25,source_job:root.actual_job,source_publication:commit.sha,parent_archive_job:stat.job_id,author_285_result:"Original full result and produced materials checked; root's285 replay was not reexecuted by this independent checker.",boundaries:["Raw original bodies remain PENDING before the new archive actually runs; original Git values are SOURCE-report computed identities, not new Git CREATEs.","The frozen SOURCE report SHA is provenance; this program does not reread that report.","The producer compares full decompressed SHA256/bytes/newlines/final-newline with the original stream observations. It is not a simultaneous chunk-by-chunk original byte comparator.","Collected gzip bytes must still pass independent CRC32/ISIZE inflate and raw SHA/Git checks using the frozen collection contract.","Fresh output directory existence is checked by the future producer, not by this H0 peer.","No parent execution result is transferred to this new candidate."],H_calls:0,producer_starts:0,staging_writes:0,main_writes:0};
})(T,I,bindings,{"final":{"bytes":10099,"sha256":"626fa5402362ae195052055bcb0a3cd137fdafc64b8de480b578e9498d4c3f5c","git_blob":"9f66ab8454d3f4ea74e077bbd1b231b32d0d3844","mode":420},"index":{"bytes":4788,"sha256":"33777071bd5efb3fa9911d1849f820394b6ea0cae1191e7f8324b4d2cdd55057","git_blob":"0905000ed09e22c42bc1d09695ccc99a8c551a0d","mode":420},"replayer":{"bytes":18854,"sha256":"433dff60ba46d908a4ca6d82c8d0368d5a8a5a0d7e11d24303aa39118986b7d2","git_blob":"c2c7e9cf43770b10d77be80e282883c7d7a7ec1c","mode":420},"author_result":{"bytes":219023,"sha256":"462b17f36818bbdeb9694782b73eb8ab6567df2a714fadd254a70c2b839eaca7","git_blob":"bb70f2889c477046b9f06de4e0757f4a5ab5c11d","mode":420},"request":{"bytes":11147,"sha256":"0da3bd377b5f8249acf03805e28b0c1cb1f8361d8b77d041c09b5a60c6ff5616","git_blob":"ce6a59a9b55f62cfb048ed5de0bea846a01ab5f9","mode":420},"parent_assembler":{"bytes":1985,"sha256":"890dfb40c3f6bbae136650291fa1ad21a3d0065d11d78c707a24187c000e9d8a","git_blob":"fc86b69fdc8d1d8b0fa5c7212299d6f4e5314b20","mode":420},"parent_byte_root":{"bytes":18303,"sha256":"81eb759fd4a457c76afd158ee63ef02078187aa57704f9a0fa1321196a27b7a1","git_blob":"cf0ef654062d185d5875090a87eaf305f9c893d5","mode":420},"parent_critical":{"bytes":34780,"sha256":"9379e81f52760c0d404b4c74f0087926c8511833a5dc739872f7db82fba56e35","git_blob":"9d8c788ea847c6d7c0954bb7ec8193ca4d493a5b","mode":420},"parent_issued":{"bytes":23800,"sha256":"e79065d9bda83e3ebfcac2869cb9c523e0675e10e3867111f7dd5d5b8ea1dffc","git_blob":"0f41ce557724a7d25100f1c81e621b3931835146","mode":420},"parent_program":{"bytes":6418,"sha256":"a78f90b94c288a32d01428983533e089df855ece2d3036d0444dc2fdc4bb33cc","git_blob":"a5b76758f84aa3b5f0399f524126df68f47643c9","mode":420},"parent_spec":{"bytes":9599,"sha256":"ae5be3ea10f67006f541d1d0b3abafc2c13267a103119f1e44638721356dfca5","git_blob":"3a57c69cc596b6a41411ae86fbfac9f1048cddb3","mode":420},"projector":{"bytes":1828,"sha256":"505fa632e4fa6966be8b875aa9ba999bbf3ca1847506caf24cd2c8b45d1e431c","git_blob":"f0cfdfd1a847e8675155e5630b46c32377364d97","mode":420},"publication_proof":{"bytes":515646,"sha256":"cc6c5e3366de85b7f1c35f248bce9a10f289cf13055d824c156a2cc802bf5fb8","git_blob":"17d7f02c02251a52c30a452929e6cd54e7022433","mode":420},"raw_metadata":{"bytes":27270,"sha256":"33b649f42250f63c7dccd1d6fa476cc010079d24a01b574b189abe32721157eb","git_blob":"59645d0facc9480501571476ee1ea17a288c64cf","mode":420},"report_reader":{"bytes":3830,"sha256":"e2a2c621e6079b432db4a1df239ea4f8c1d27e504feec228866c3d77a56d0d54","git_blob":"9f2f5d156def3c5a59a7c7a61ec80ddd58f6fca5","mode":420},"source_final":{"bytes":1529,"sha256":"277dc64072854252dbe62e7f0504914e51b0b988338ba33eaf63a50de6be4fe6","git_blob":"580ced270e96761ac7a3daa0019c8d43193b449f","mode":420},"source_root":{"bytes":59980,"sha256":"73f4de13b77ae87c959ecf31bbbad85bc1d21c27806b714e6f4424fc5ae250a5","git_blob":"cd9eb8a6fda895895fd4fb92d1d3a9129eb381f1","mode":420},"program":{"bytes":6421,"sha256":"cf4a82b0a3d2353e32a352f7407ceec1a013f093ee901f85d308a32bd53705b5","git_blob":"a628b9403571d108570fa21b7e792d07ed501190","mode":420},"program_whole_inverse":{"bytes":17089,"sha256":"f834853540589160620ff7c02cb798451579f33f09be3057a9fabf6d4efba885","git_blob":"473721a08b645dc210bdcf6df947f4c713284e7a","mode":420},"spec":{"bytes":11042,"sha256":"b1b0d1906b68260b8da12c71a15aabec68acbc7dee1848e2a54ff290b71f6ae9","git_blob":"8b6d2c85c8dd18711f0b1043084d02769226ab22","mode":420},"spec_whole_inverse":{"bytes":54090,"sha256":"acf4c154f20c33688f18aa9a588133960e5a69881b8d0559d998d74f0ba9112e","git_blob":"4d3dad906e0d4ec865fe0b68ce2cc82f58c3f7fa","mode":420},"request_whole_inverse_projection":{"bytes":47847,"sha256":"bc3c2b9cdf79c97f630bcd5da43aa9887f2437da4bcdc8557569d64c9d4142d5","git_blob":"65974e8b6ede004dc12754576bad648cc3263ec9","mode":420},"metadata_stdin":{"bytes":1536,"sha256":"2d2643b21d0ed512f60fadf0b07c2057fa3b3022a55d38831d090b179cb37fcb","git_blob":"7bce54fe61f0a348f3cbab7eac792a134eac3c92","mode":420},"collection_contract":{"bytes":6960,"sha256":"4ef6a55cb491552c9336fb0bf917674e3d8ecb0218f51b568b6344cc8f0a6559","git_blob":"5cb66e6c2562b27dcb87a40db5f66432b288eaf6","mode":420},"diagnostics":{"bytes":3235,"sha256":"e510056a8cdaae05a4fb8bca30556b188af315a85887608e2fbe47d24ad9db25","git_blob":"2ee65f00527bd598a1c10bc214a5860bf59c4b97","mode":420}});
}
