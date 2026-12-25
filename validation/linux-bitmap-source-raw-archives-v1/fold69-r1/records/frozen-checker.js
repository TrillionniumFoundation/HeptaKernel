function reviewFoldSourceRawGzipCandidate(T,I,privateBindings){
 "use strict";
 const PINS={
  "assembler": {
    "bytes": 2174,
    "git_blob": "11f51fd95adb77b43bbd04882bb6e59d19bd5701",
    "mode": 420,
    "sha256": "419cc4c7562fed0c602c03d0bc4a848e9f3cab623ad5e0bac395b259b05f5ae2"
  },
  "assembler_inverse": {
    "bytes": 4246,
    "git_blob": "598d7e70e8151dbf3797be829e118bfc3f2bf504",
    "mode": 420,
    "sha256": "505c3716e5511d2a857b88cf7edd67ca1e8aaca9f1c58a31d759810fa7273fd5"
  },
  "capture_factoring": {
    "bytes": 3019,
    "git_blob": "e4e214b95ce540d5052b010ecfb7bcdcf6bbf829",
    "mode": 420,
    "sha256": "325423ecccea3c6bfba648299c6403974b065efbed298d6d1ab2968b2322d18a"
  },
  "collection_contract": {
    "bytes": 7918,
    "git_blob": "a8ffcb3d7e360580f4dbb326c01558852baff373",
    "mode": 420,
    "sha256": "bc56dfe0c21771a7154ac5c3620de695d5f821be6e2b15a1bde25a843f82ebcc"
  },
  "collection_inverse": {
    "bytes": 23629,
    "git_blob": "a1fb685631cead9261fe449748b370a3b1292573",
    "mode": 420,
    "sha256": "c58346fb9907b176c7d1d519d045603c28edd6c45c93b5ea4776bc12004099eb"
  },
  "diagnostic": {
    "bytes": 388,
    "git_blob": "59acf18d6c40436ae7ee5f249c629e411db02613",
    "mode": 420,
    "sha256": "a75117930cf98a2795722ea0108acd41f39fddb6367233ae33f9791246769f45"
  },
  "metadata_stdin": {
    "bytes": 1536,
    "git_blob": "e73f6ea73eaedcc3d3e0a09279c8f11af37cbf7d",
    "mode": 420,
    "sha256": "f4dc82f2ac5bc7b48ea23c39635a7a9d379dfaa8ccc8777ccd2208407979b4fd"
  },
  "parent_actual_final": {
    "bytes": 15401,
    "git_blob": "a82c5398010e22f7338e6a778ef3ddfd60526f33",
    "mode": 420,
    "sha256": "4d40ed0d05bc571d045d5f5372be59cb7c7544ab3b15cd71c148a242446032d8"
  },
  "parent_assembler": {
    "bytes": 1985,
    "git_blob": "fc86b69fdc8d1d8b0fa5c7212299d6f4e5314b20",
    "mode": 420,
    "sha256": "890dfb40c3f6bbae136650291fa1ad21a3d0065d11d78c707a24187c000e9d8a"
  },
  "parent_issued": {
    "bytes": 23861,
    "git_blob": "187f6dbc243e8ed9115930030c95264e310d29a9",
    "mode": 420,
    "sha256": "d9628777a26923a43ba681ff98388574099b7bb57a90d6db1648d8a553385706"
  },
  "parent_program": {
    "bytes": 6421,
    "git_blob": "a628b9403571d108570fa21b7e792d07ed501190",
    "mode": 420,
    "sha256": "cf4a82b0a3d2353e32a352f7407ceec1a013f093ee901f85d308a32bd53705b5"
  },
  "parent_request_projection": {
    "bytes": 11147,
    "git_blob": "ce6a59a9b55f62cfb048ed5de0bea846a01ab5f9",
    "mode": 420,
    "sha256": "0da3bd377b5f8249acf03805e28b0c1cb1f8361d8b77d041c09b5a60c6ff5616"
  },
  "parent_spec": {
    "bytes": 11042,
    "git_blob": "8b6d2c85c8dd18711f0b1043084d02769226ab22",
    "mode": 420,
    "sha256": "b1b0d1906b68260b8da12c71a15aabec68acbc7dee1848e2a54ff290b71f6ae9"
  },
  "parent_stdin": {
    "bytes": 1536,
    "git_blob": "7bce54fe61f0a348f3cbab7eac792a134eac3c92",
    "mode": 420,
    "sha256": "2d2643b21d0ed512f60fadf0b07c2057fa3b3022a55d38831d090b179cb37fcb"
  },
  "program": {
    "bytes": 6412,
    "git_blob": "bddf7e1398c70cb064aceadbbb724d215736dad7",
    "mode": 420,
    "sha256": "70a171d0203284cb8f3dad93dfab44378fcb3e7411e9bccc160524daed6e26c6"
  },
  "program_inverse": {
    "bytes": 10392,
    "git_blob": "b97359b350b0a3240690121dfe8fae2c6f598bad",
    "mode": 420,
    "sha256": "9f916b5a2d92432cd9570df4b0c976cddec69f1a30e2d20f0e750d44d1cbd5b4"
  },
  "projector": {
    "bytes": 1828,
    "git_blob": "f0cfdfd1a847e8675155e5630b46c32377364d97",
    "mode": 420,
    "sha256": "505fa632e4fa6966be8b875aa9ba999bbf3ca1847506caf24cd2c8b45d1e431c"
  },
  "report_reader": {
    "bytes": 3830,
    "git_blob": "9f2f5d156def3c5a59a7c7a61ec80ddd58f6fca5",
    "mode": 420,
    "sha256": "e2a2c621e6079b432db4a1df239ea4f8c1d27e504feec228866c3d77a56d0d54"
  },
  "request_inverse": {
    "bytes": 48290,
    "git_blob": "9554d5c01f7cb39a60608fd2460d9de9ad6b4157",
    "mode": 420,
    "sha256": "bea3724c7d00451861d9490b89206488c9bbee60c46cf888a4df1461c994e2a7"
  },
  "request_projection": {
    "bytes": 10906,
    "git_blob": "68c4a7bb92f89039277c304f75881cc004568368",
    "mode": 420,
    "sha256": "8d2c85a5b7ec1dff50dcbb1ebb5e974ba0ec898b2f35223d4aa7266018ec5788"
  },
  "source_metadata": {
    "bytes": 24946,
    "git_blob": "d7c4c801c8e1bc88cad7eb570981334803150976",
    "mode": 420,
    "sha256": "b1c9fc0df2bb629f6adfb578000c7094b1b7f93c09cf276bc0cf4432e13fed04"
  },
  "source_report_capsule": {
    "bytes": 89551,
    "git_blob": "5a44e0e0b1f876a9c8760decd4e023b6695c8378",
    "mode": 420,
    "sha256": "7eedbdb8f2f7da750e28f212163dc04d26217d6f43e598b7ea27cf1c862ef6a5"
  },
  "source_root_review": {
    "bytes": 44508,
    "git_blob": "48260dd9bcd4cd159c17d9197f9a075d04a6ebe5",
    "mode": 420,
    "sha256": "b193edb5f1c1471727040c762585317d61f962cff54ae1036b31ea2dae45eed1"
  },
  "spec": {
    "bytes": 12268,
    "git_blob": "7ccdcedf14bd96408c314bec5831fbfab0217e6e",
    "mode": 420,
    "sha256": "0d58e0fc2c3425362c29431648c4a5ca677e3cd3c35ad38f1ee514ba1cb8b8d5"
  },
  "spec_inverse": {
    "bytes": 51026,
    "git_blob": "d34f96d2bcfe25ac0abd9660008413a09e442794",
    "mode": 420,
    "sha256": "74585f5a478e2026f7d084b285c59fa009ea83b132de89b4d3cbe668330a79fe"
  }
},checks=[],refusals=[],same=(a,b)=>I.canonical(a)===I.canonical(b),clone=x=>JSON.parse(JSON.stringify(x));
 const ck=(check,pass)=>{if(!pass)throw Error(check);checks.push({check,pass:true});};
 ck("exact full public input role set",same(Object.keys(T).sort(),Object.keys(PINS).sort()));
 for(const [role,pin]of Object.entries(PINS))ck("whole actual public source "+role,same(I.identity(T[role]),pin));
 const spec=JSON.parse(T.spec),parentSpec=JSON.parse(T.parent_spec),root=JSON.parse(T.source_root_review),parentFinal=JSON.parse(T.parent_actual_final),contract=JSON.parse(T.collection_contract);
 const F=eval("("+T.projector+")"),values=Object.values(privateBindings),workspace=values.find(v=>typeof v==="string"&&I.identity(v).sha256===spec.private_workspace_sha256);
 ck("explicit workspace identity",typeof workspace==="string");
 const base=values.find(v=>typeof v==="string"&&I.identity(v).sha256===spec.private_base_sha256)||workspace+"/linux-bitmap-fold-v1-source-r1";
 ck("exact existing Fold base identity",I.identity(base).sha256===spec.private_base_sha256);
 const known=[...new Set([...values,base,workspace])];
 function restore(role){
  const envelope=JSON.parse(T[role]),slots=Array.isArray(envelope.private_slots)?envelope.private_slots:Object.entries(envelope.private_slots).map(([marker,row])=>({marker,...row})),bindings={};
  ck(role+" exact reversible projector",typeof envelope.lexical_projector==="string"?envelope.lexical_projector===PINS.projector.git_blob:same(envelope.lexical_projector,PINS.projector));
  for(const row of slots){
   if(!envelope.projection.includes(row.marker))continue;
   const value=known.find(v=>typeof v==="string"&&I.identity(v).bytes===row.bytes&&I.identity(v).sha256===row.sha256);
   ck(role+" present exact private slot "+row.marker,value!==undefined);bindings[row.marker]=value;
  }
  const text=F(envelope.projection,bindings,"restore",I).text;
  ck(role+" complete original bytes",same(I.identity(text),envelope.original_identity));
  return{text,value:JSON.parse(text)};
 }
 const parentIssued=restore("parent_issued"),parentRequest=JSON.parse(parentIssued.value.request_exact_text),parentStart=I.U(parentIssued.value.original_start),parentProjection=restore("parent_request_projection");
 ck("actual parent request original bytes and projection",parentProjection.text===parentIssued.value.request_exact_text&&same(I.identity(parentProjection.text),parentSpec.computed_exact_request_identity));
 ck("parent original program and complete stdin",parentRequest.args[4]===T.parent_program&&parentRequest.stdin===T.parent_stdin&&same(I.identity(T.parent_stdin),parentSpec.private_pin_text_identity));
 ck("actual successful parent job binding",parentStart.job.id==="1a2ae87d784-d253-28cd4"&&parentStart.job.request_digest===parentFinal.actual_job.digest&&parentFinal.actual_job.state==="succeeded"&&parentFinal.actual_job.exit_code===0&&parentFinal.actual_job.full_EOF&&parentFinal.status==="PASS_COMPLETE_ORIGINALS_AND_INDEPENDENT_GZIP_BYTES");
 ck("direct parent exact source identity",same(spec.parent_actual_program,PINS.parent_program)&&same(spec.parent_actual_exact_request,I.identity(parentProjection.text))&&same(spec.parent_actual_issued,PINS.parent_issued));
 const metadata=restore("source_metadata").value,reportCapsule=restore("source_report_capsule").value,factoring=eval("("+T.capture_factoring+")")(I),capturedReport=factoring.restore(reportCapsule.report),report=JSON.parse(capturedReport.body_text);
 ck("complete actual SOURCE report identity",same(capturedReport.identity,spec.original_source_report_identity)&&same(metadata.actual_report_original_identity,capturedReport.identity));
 ck("root result pins the same whole original evidence",same(root.critical_captures.report,PINS.source_report_capsule)&&same(root.raw_metadata.public,PINS.source_metadata)&&root.state==="SOURCE20_PASS_COMPLETE_PHASE_ORIGINALS_RAW_BODY_ARCHIVE_PENDING");
 ck("actual SOURCE qualification is sixty-nine and twenty tests",root.source_files===69&&root.tests===20&&root.errors===0&&root.failures===0&&root.functional.checks===130&&root.job===spec.actual_source_job&&report.source_input_count===69&&report.tests===20&&report.errors===0&&report.failures===0&&report.status==="PASS");
 ck("six stable metadata streams remain unarchived before this candidate",Object.keys(metadata.streams).length===6&&metadata.full_body_archive==="PENDING"&&root.raw_metadata.full_body_archive==="PENDING");
 const rawPins=[];
 for(const [stem,row]of Object.entries(metadata.streams).sort(([a],[b])=>a.localeCompare(b))){
  for(const [phase,record]of [["before",row.before],["after",row.after]]){
   ck(stem+" "+phase+" exact original MCP response",same(I.identity(record.original_response_text),record.original_response_identity)&&JSON.parse(record.original_response_text).isError===false);
   ck(stem+" "+phase+" original file_info request",record.kind==="info"&&record.tool==="mcp__codex_apps__h_file_info"&&record.state==="RETURNED"&&!record.is_error&&same(JSON.parse(record.request_text),record.request)&&same(record.request,{host:"desktop",path:base+"/source-controls-r1/suite/"+stem+".jsonl"}));
  }
  const before=I.U(JSON.parse(row.before.original_response_text)),actual=Object.values(report.raw_observations).find(x=>x.path===before.path),name=stem+".jsonl";
  ck(stem+" complete original metadata stable",row.before.original_response_text===row.after.original_response_text&&before.metadata.link_count===1&&before.mode===420&&before.version===row.version);
  ck(stem+" metadata exactly bound to original SOURCE report",!!actual&&actual.bytes===before.size&&actual.sha256===before.sha256&&actual.mode===before.mode&&same(row.producer_reported_identity,{bytes:actual.bytes,sha256:actual.sha256,git_blob:actual.git_blob,mode:actual.mode})&&row.producer_reported_rows===actual.rows);
  ck(stem+" original body and row enumeration remain pending",!row.body_transferred&&row.body_archive==="PENDING"&&!row.row_count_independent_body_enumeration);
  const pin={name,bytes:before.size,sha256:before.sha256,mode:before.mode,version:before.version,rows:actual.rows};
  rawPins.push(pin);
  const rootPin=root.raw_metadata.pins.find(x=>x.name===name);
  ck(stem+" root pins identical bytes mode version rows and SHA",!!rootPin&&["name","bytes","sha256","mode","version","rows"].every(k=>rootPin[k]===pin[k])&&rootPin.git_blob===actual.git_blob);
 }
 const pinText=I.canonical(rawPins);
 ck("exact complete frozen metadata stdin",pinText===T.metadata_stdin&&same(I.identity(pinText),spec.private_pin_text_identity)&&I.utf8(pinText).length<=65536);
 ck("exact total bytes and reported rows",rawPins.reduce((n,p)=>n+p.bytes,0)===46319143&&rawPins.reduce((n,p)=>n+p.rows,0)===3978&&spec.actual_input_total_bytes===46319143&&spec.expected_original_rows===3978&&metadata.total_producer_reported_bytes===46319143&&metadata.total_producer_reported_rows===3978);
 rawPins.forEach((p,i)=>ck("frozen ordered pin "+p.name,same(spec.frozen_inputs[i],Object.fromEntries([...Object.entries(p).filter(([k])=>k!=="version"),["version_sha256",I.identity(p.version).sha256]]))));
 function spans(proof,parent,child,label,count){
  ck(label+" whole endpoints",same(I.identity(parent),proof.parent_identity)&&same(I.identity(child),proof.child_identity)&&proof.complete_parent_text===parent&&proof.edits.length===count);
  let text=parent;
  for(const [n,e]of proof.edits.entries()){
   ck(label+" original intermediate "+n,same(I.identity(text),e.state_before)&&e.count===1&&text.split(e.old).length===2);
   text=text.replace(e.old,e.new);
  }
  ck(label+" complete forward",text===child);
  for(const [n,e]of proof.edits.slice().reverse().entries()){
   ck(label+" unique inverse "+n,text.split(e.new).length===2);text=text.replace(e.new,e.old);
   ck(label+" complete restored intermediate "+n,same(I.identity(text),e.state_before));
  }
  ck(label+" complete parent restored",text===parent);
 }
 spans(JSON.parse(T.program_inverse),T.parent_program,T.program,"four program literal edits",4);
 spans(JSON.parse(T.assembler_inverse),T.parent_assembler,T.assembler,"workspace-aware assembler",3);
 function fields(proof,parentText,childText,label){
  ck(label+" whole endpoints",same(I.identity(parentText),proof.parent_identity)&&same(I.identity(childText),proof.child_identity)&&proof.complete_parent_text===parentText);
  let o=JSON.parse(parentText);ck(label+" original serialization",I.canonical(o)===parentText);
  for(const [n,e]of proof.edits.entries()){
   const op=e.old_present===undefined?true:e.old_present,np=e.new_present===undefined?true:e.new_present;
   ck(label+" original field "+n,same(I.identity(I.canonical(o)),e.state_before)&&Object.hasOwn(o,e.key)===op&&(!op||same(o[e.key],e.old)));
   if(np)o[e.key]=e.new;else delete o[e.key];
   ck(label+" new intermediate "+n,same(I.identity(I.canonical(o)),e.state_after));
  }
  ck(label+" entire forward",I.canonical(o)===childText);
  for(const [n,e]of proof.edits.slice().reverse().entries()){
   if(e.old_present===false)delete o[e.key];else o[e.key]=e.old;
   ck(label+" restored complete intermediate "+n,same(I.identity(I.canonical(o)),e.state_before));
  }
  ck(label+" entire inverse",I.canonical(o)===parentText);
 }
 fields(JSON.parse(T.spec_inverse),T.parent_spec,T.spec,"complete spec field inverse");
 fields(JSON.parse(T.collection_inverse),JSON.parse(T.collection_inverse).complete_parent_text,T.collection_contract,"complete collection field inverse");
 function body(text,name){const start=text.indexOf("def "+name+"(");if(start<0)throw Error(name);const lines=text.slice(start).split("\n");let end=1;while(end<lines.length&&(lines[end]===""||/^[ \t]/.test(lines[end])))end++;return lines.slice(0,end).join("\n")+"\n";}
 for(const name of ["require","no_execution","info","digest_stream"]){
  const old=body(T.parent_program,name),child=body(T.program,name);
  ck("entire original helper "+name,old===child&&same(I.identity(old),parentSpec.whole_original_helpers_preserved[name])&&same(I.identity(child),spec.whole_original_helpers_preserved[name]));
 }
 for(const text of ['OUT = BASE / "source-raw-gzip-archive-r1"','PIN_TEXT = sys.stdin.read(65537)','require(not OUT.exists(), "fresh archive output required")','sys.addaudithook(no_execution)','OUT.mkdir(mode=0o700)','with source.open("rb") as inp, target.open("xb") as raw:','compresslevel=6,','fileobj=raw, mtime=0','require(recovered == observed, "complete lossless decompression mismatch")','and compressed_before["bytes"] == archive_before["bytes"]','archived == compressed_before','with path.open("xb") as stream:','require(path.read_bytes() == raw_report, "report complete byte readback")'])ck("complete retained data-only guard "+text,T.program.includes(text)&&T.parent_program.includes(text));
 ck("program source directory unchanged",T.program.includes('source = BASE / "source-controls-r1" / "suite" / pin["name"]'));
 ck("four exact program constants",T.program.includes(spec.private_pin_text_identity.sha256)&&T.program.includes(spec.private_base_sha256)&&T.program.includes(spec.original_source_report_identity.sha256)&&T.program.includes("heptakernel.bitmap-fold-SOURCE-original-jsonl-lossless-gzip-archive.v1"));
 const assembled=eval("("+T.assembler+")")(spec,T.program,T.metadata_stdin,base,workspace,I),request=assembled.request,requestRaw=restore("request_projection"),inverse=restore("request_inverse").value;
 ck("exact full request independent assembler and projection",requestRaw.text===assembled.request_text&&same(requestRaw.value,request)&&same(assembled.computed_request_identity,spec.computed_exact_request_identity));
 const keys=Object.keys(parentRequest).sort(),changed=keys.filter(k=>!same(parentRequest[k],request[k]));
 ck("all eleven actual parent request keys preserved",keys.length===11&&same(keys,Object.keys(request).sort())&&same(keys,inverse.all_eleven_keys));
 ck("only args cwd idempotency and stdin differ",same(changed,["args","cwd","idempotency_key","stdin"])&&same(changed,inverse.changed_fields)&&same(inverse.args_changed_positions,[4,5]));
 for(const key of keys.filter(k=>!changed.includes(k)))ck("entire original request field "+key,same(parentRequest[key],request[key]));
 ck("root-requested workspace cwd and separate source base",request.cwd===workspace&&request.args[5]===base&&parentRequest.cwd===parentRequest.args[5]&&request.args[4]===T.program&&same(request.args.slice(0,4),["-I","-S","-B","-c"]));
 ck("fixed original resources and explicit stdin",same(spec.resources,{cpu_quota_percent:100,memory_max_bytes:1073741824,nice:10,timeout_seconds:900})&&Object.entries(spec.resources).every(([k,v])=>request[k]===v)&&request.stdin===T.metadata_stdin&&request.host==="desktop"&&request.executable==="/usr/bin/python3"&&same(request.env,{LC_ALL:"C.UTF-8",TZ:"UTC"}));
 ck("exact new idempotency key",request.idempotency_key==="hepta-bitmap-fold-69-source-raw-gzip-r1-20261223");
 let req=clone(parentRequest);
 ck("request inverse whole original text",inverse.complete_parent_exact_text===parentProjection.text&&inverse.complete_child_exact_text===assembled.request_text);
 for(const [i,e]of inverse.edits.entries()){ck("request full intermediate "+i,same(I.identity(I.canonical(req)),e.state_before)&&same(req[e.key],e.old));req[e.key]=e.new;ck("request full next intermediate "+i,same(I.identity(I.canonical(req)),e.state_after));}
 ck("whole request forward",I.canonical(req)===assembled.request_text);
 for(const e of inverse.edits.slice().reverse())req[e.key]=e.old;
 ck("whole actual parent request inverse",I.canonical(req)===parentProjection.text);
 ck("exact six input and seven output topology",same(spec.readonly_original_files,rawPins.map(p=>"source-controls-r1/suite/"+p.name))&&same(spec.outputs,rawPins.map(p=>"source-raw-gzip-archive-r1/"+p.name+".gz").concat("source-raw-gzip-archive-r1/report.json"))&&same(contract.paths.outputs,spec.outputs));
 ck("thirteen actual durables required with explicit stdin",contract.collection.durable_names.length===13&&new Set(contract.collection.durable_names).size===13&&contract.collection.durable_names.includes("stdin.bin"));
 ck("original source SHA is provenance not a new report read",spec.source_report_binding_scope.includes("does not reread report.json")&&T.program.split("original_source_report_sha256").length===2&&!T.program.includes('source-controls-r1/report.json'));
 const reader=eval("("+T.report_reader+")"),synthetic={schema:"heptakernel.bitmap-fold-SOURCE-original-jsonl-lossless-gzip-archive.v1",status:"LOSSLESS_ARCHIVE_PASS",scope:"Archive existing raw bytes only",original_source_report_sha256:spec.original_source_report_identity.sha256,elapsed_seconds:0,project_imports:0,project_tests:0,compiler:0,decoder:0,library_loads:0,subject_calls:0,guest:0,files:rawPins.map((p,n)=>({source:base+"/"+spec.source_relative+"/"+p.name,archive:base+"/"+spec.output_relative+"/"+p.name+".gz",original_identity:p,source_before:{bytes:p.bytes,mode:p.mode,version:p.version},source_after:{bytes:p.bytes,mode:p.mode,version:p.version},observed_complete_original:{bytes:p.bytes,sha256:p.sha256,newline_count:p.rows,ends_with_newline:true},decompressed_complete_original:{bytes:p.bytes,sha256:p.sha256,newline_count:p.rows,ends_with_newline:true},archive_identity:{bytes:20+n,mode:384,sha256:"1".repeat(64),version:"1:"+(n+1)+":"+(20+n)+":2:3"},gzip:{format:"gzip",check:"CRC32_AND_ISIZE",compresslevel:6,mtime:0,filename:""}})),original_total_bytes:46319143,archive_total_bytes:135};
 const syntheticResult=reader(I,I.canonical(synthetic),spec,T.metadata_stdin,base);
 ck("unchanged future report interface only",syntheticResult.check_count===58&&syntheticResult.native_qualified===false&&syntheticResult.complete_original_gzip_capture_and_independent_decompression==="REQUIRED_SEPARATELY");
 const reject=(label,action)=>{let error=null;try{action();}catch(e){error=String(e.message||e);}ck("reject "+label,error!==null);refusals.push({label,error});};
 for(const [label,mutate]of [
 ["wrong component report schema",x=>x.schema="heptakernel.bitmap-weight-andnot-SOURCE-original-jsonl-lossless-gzip-archive.v1"],
 ["new project tests",x=>x.project_tests=1],
 ["wrong source metadata version",x=>x.files[0].source_after.version+="0"],
 ["archive wrong mode",x=>x.files[0].archive_identity.mode=420],
 ["wrong original source path",x=>x.files[0].source+="-changed"],
 ["wrong decompressed digest",x=>x.files[0].decompressed_complete_original.sha256="0".repeat(64)],
 ["wrong original row count",x=>x.files[0].observed_complete_original.newline_count++],
 ["archive size-version mismatch",x=>x.files[0].archive_identity.version="1:1:99:2:3"]
 ]){const copy=clone(synthetic);mutate(copy);reject(label,()=>reader(I,I.canonical(copy),spec,T.metadata_stdin,base));}
 const assemble=eval("("+T.assembler+")");
 reject("wrong private workspace",()=>assemble(spec,T.program,T.metadata_stdin,base,workspace+"/other",I));
 reject("wrong private base",()=>assemble(spec,T.program,T.metadata_stdin,base+"/other",workspace,I));
 reject("wrong full metadata stdin",()=>assemble(spec,T.program,T.metadata_stdin+" ",base,workspace,I));
 reject("wrong complete driver",()=>assemble(spec,T.parent_program,T.metadata_stdin,base,workspace,I));
 reject("resource relaxation",()=>assemble({...spec,resources:{...spec.resources,memory_max_bytes:2147483648}},T.program,T.metadata_stdin,base,workspace,I));
 return{schema:"heptakernel.fold-source-raw6-gzip-static-review.v1",status:"UNEXECUTED_CANDIDATE_STATIC_PASS",checks,check_count:checks.length,refusals,negative_cases:refusals.length,input_roles:Object.keys(PINS).length,input_bytes:Object.values(PINS).reduce((n,p)=>n+p.bytes,0),exact_request_identity:assembled.computed_request_identity,metadata_stdin_identity:I.identity(T.metadata_stdin),program_identity:I.identity(T.program),original_raw_total_bytes:46319143,original_reported_rows:3978,original_input_names:rawPins.map(p=>p.name),changed_request_fields:changed,unchanged_request_fields:keys.filter(k=>!changed.includes(k)),unchanged_helpers:Object.keys(spec.whole_original_helpers_preserved),program_span_count:4,assembler_span_count:3,spec_field_count:JSON.parse(T.spec_inverse).edits.length,collection_field_count:JSON.parse(T.collection_inverse).edits.length,synthetic_report_interface:{checks:syntheticResult.check_count,scope:"SYNTHETIC_INTERFACE_ONLY_NO_GZIP_OR_PROCESS"},source_report_digest_scope:"Pinned provenance; no candidate report reread.",actual_candidate_execution:false,actual_archive_output:false,new_H_calls:0,new_process_calls:0,new_source_tests:0,new_native_calls:0,main_writes:0};
}
