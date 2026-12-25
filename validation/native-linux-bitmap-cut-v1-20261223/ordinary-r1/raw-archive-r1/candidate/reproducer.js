function reviewBitmapCutRawArchive(publicTexts, privateBindings, I) {
 "use strict";
 const pins = {
 "ancestor_program": {
  "bytes": 9226,
  "sha256": "40a717730e309d00f00a2061bf6d2ac4d1ab7473774a8407a4ae7723947bc68e",
  "git_blob": "f34645296cc23cc4c7a5075a8511efd54170e326",
  "mode": 420
 },
 "parent_program": {
  "bytes": 9439,
  "sha256": "90851ea55c6a377e4f26c6cc799311a0ed4c2ff83b0ed768f40ae11096413204",
  "git_blob": "acc947cc9fc0781925fe54bf8d5b24a8121e06be",
  "mode": 420
 },
 "parent_inverse": {
  "bytes": 1603,
  "sha256": "7e4e8e789c506ccea936b37553506bd29953d6233fcc3b954f66b8c4134d1550",
  "git_blob": "81902f87ce4fdb918fd641f841a0eb5bf19318e9",
  "mode": 420
 },
 "parent_root_result": {
  "bytes": 25151,
  "sha256": "bf052bdcf66159bc1e00cc67c2c31f45122a6b503b3d088013f2c92f37389d26",
  "git_blob": "5214d3d44f47c34394c33d33d5fa2fe049191a00",
  "mode": 420
 },
 "parent_root_rowmap": {
  "bytes": 81824,
  "sha256": "730cf5f156b873a29e679ce0a47a26286923193bc080af89c5c7c7cbd767d369",
  "git_blob": "9202ea6c056c8b57bbc859ffe367951508769e4c",
  "mode": 420
 },
 "parent_root_final": {
  "bytes": 897,
  "sha256": "6568ccf658bdbfa934b674f962add1b79179ca44b059d1f18d6264f6cffe5623",
  "git_blob": "5cc8099716db424d138db4a7247a2f5259271d3f",
  "mode": 420
 },
 "parent_authority": {
  "bytes": 3213,
  "sha256": "e970c7450b8aeceff7c25f8fdf669ca8e898b5ede96ac74f39450e3bbcef81ba",
  "git_blob": "a93f8a364f17d37a7a31e9979852674b8e486ac3",
  "mode": 420
 },
 "parent_issued": {
  "bytes": 30577,
  "sha256": "d1678fc827f04251782ca07a92e36b3f3e8cba20a8e5efac0f434ce6849d1668",
  "git_blob": "6cf647dc2f547c18a971a09b850463e2f6ecc29c",
  "mode": 420
 },
 "parent_release": {
  "bytes": 3192,
  "sha256": "6d915e2e4abf52f4ef165342b436118c2b5f97a306b4e7f2d7b6e9994b445128",
  "git_blob": "d4feab0e0fecfa690b10338844c7efc31b0f722d",
  "mode": 420
 },
 "host_raw": {
  "bytes": 5303,
  "sha256": "cdc1a7c9213fabd07dc499acf476d984e5f8d251412e455547eac9664a8a0f6d",
  "git_blob": "c107789da06406d677c320049100d04ed2ef0996",
  "mode": 420
 },
 "saved_critical": {
  "bytes": 17678,
  "sha256": "0f7907d550d83ce21cb59fa59d960c3d721872d82aa147a254fb266332be8179",
  "git_blob": "29fd8cf768d2312637644dfea5da2a84260db475",
  "mode": 420
 },
 "cut_program": {
  "bytes": 9846,
  "sha256": "d064c11215d3db404ffcccda411906189b0e4b5f9dea8820a49c0ceafb8859a9",
  "git_blob": "7cc98cecd3572974ab902b267fa5215fc1618512",
  "mode": 420
 },
 "cut_program_inverse": {
  "bytes": 4437,
  "sha256": "07314142fdbe41163d01934bd62345e58a7a12f671f6fe0403c923ac63f99b18",
  "git_blob": "76c0e62d0d274324a69c8c6b02a1a1be85fb3dc2",
  "mode": 420
 },
 "cut_manifest_projection": {
  "bytes": 2311,
  "sha256": "98f44615a004f86e932e447c4434f6520ce85d40d96fa8d6de68f796f30335ae",
  "git_blob": "e7bc3304b682b34bd5f96abf4bb722e3d4fc1f2c",
  "mode": 420
 },
 "cut_manifest_inverse_projection": {
  "bytes": 12727,
  "sha256": "cbe536a252301f6643075aec8e8e974abb2bbdf812de66d9e894c2884607fe62",
  "git_blob": "f7919dc44462e178e265d00642245e6af49998d6",
  "mode": 420
 },
 "cut_request_projection": {
  "bytes": 14098,
  "sha256": "84c32dd91050a68899344df74f4124d1e049a87c75b0041455d53cc0f21061a8",
  "git_blob": "9edae9f34b06a5b95bb77e56f06c4cd1873b8115",
  "mode": 420
 },
 "cut_request_inverse_projection": {
  "bytes": 32642,
  "sha256": "83e489335d88feea49ada8b5aa569e3b2b2db32a232db6ca7715d324f9399fb2",
  "git_blob": "6b31b912caa97be4537590796bf66d0bf5c3db07",
  "mode": 420
 },
 "projector": {
  "bytes": 1828,
  "sha256": "505fa632e4fa6966be8b875aa9ba999bbf3ca1847506caf24cd2c8b45d1e431c",
  "git_blob": "f0cfdfd1a847e8675155e5630b46c32377364d97",
  "mode": 420
 },
 "integrity": {
  "bytes": 7936,
  "sha256": "54da7b488d030f07e9e67078c2052ce04f939e8538c8bc38d071bed4d2577038",
  "git_blob": "e3fce2ddefb4d92e48a816e32f253bef925b810d",
  "mode": 420
 }
};
 const checks = [];
 const check = (name, ok) => { if (!ok) throw Error("Cut archive review: " + name); checks.push({check:name,pass:true}); };
 const eq = (a,b) => I.canonical(a) === I.canonical(b);
 const slots = ["<PRIVATE_WORKSPACE>","<PRIVATE_ACCOUNT_HOME>","<PRIVATE_SSH_ENDPOINT>"];
 check("exact three private binding slots", eq(Object.keys(privateBindings).sort(), slots.slice().sort()));
 for (const [role,pin] of Object.entries(pins)) {
  check("complete original public Git body " + role, typeof publicTexts[role] === "string" && eq(I.identity(publicTexts[role]),pin));
  check("public source privacy " + role, slots.every(k=>!publicTexts[role].includes(privateBindings[k])));
 }
 const P = eval("(" + publicTexts.projector + ")");
 const restore = (name,e) => {
  check(name + " whole inverse declared", e.complete_inverse === true);
  if(e.private_slots) check(name + " exact private slot identities", eq(e.private_slots.map(x=>({slot:x.slot,bytes:x.bytes,sha256:x.sha256})), slots.map(slot=>({slot,bytes:I.utf8(privateBindings[slot]).length,sha256:I.sha256(privateBindings[slot])}))));
  const text=P(e.projection,privateBindings,"restore",I).text;
  check(name+" whole restored original identity",eq(I.identity(text),e.original_identity));
  check(name+" complete projection round trip",P(text,privateBindings,"project",I).text===e.projection);
  return text;
 };
 const issuedEnvelope=JSON.parse(publicTexts.parent_issued);
 const issuedText=restore("parent issued",issuedEnvelope), issued=JSON.parse(issuedText);
 const authority=JSON.parse(restore("parent authority",JSON.parse(publicTexts.parent_authority)));
 const release=JSON.parse(publicTexts.parent_release), root=JSON.parse(publicTexts.parent_root_result);
 const rowmap=JSON.parse(publicTexts.parent_root_rowmap), rootFinal=JSON.parse(publicTexts.parent_root_final);
 const parentRequestText=issued.request_exact_text, parentRequest=JSON.parse(parentRequestText);
 const parentManifestText=parentRequest.stdin, parentManifest=JSON.parse(parentManifestText);
 const start=I.U(issued.original_start), status=I.U(authority.actual_status);
 check("actual donor issued identity bound to qualified root",eq(I.identity(issuedText),root.actual_successful_root_issued));
 check("actual donor exact request bound in issued release and root",eq(I.identity(parentRequestText),issued.request_identity)&&eq(issued.request_identity,release.exact_request)&&eq(release.exact_request,root.exact_request));
 check("actual donor root release and program binding",issued.release_git===pins.parent_release.git_blob&&eq(release.program,pins.parent_program)&&parentRequest.args[4]===publicTexts.parent_program);
 check("actual donor root publication identities",eq(rootFinal.root_result,pins.parent_root_result)&&eq(rootFinal.row_map,pins.parent_root_rowmap)&&eq(rowmap.root_result,pins.parent_root_result));
 check("actual donor authoritative job status and request digest",start.job.id===root.actual_job&&status.job_id===root.actual_job&&start.job.request_digest===root.request_digest&&status.state==="succeeded"&&status.exit_code===0&&status.output_complete===true&&status.output_durable===true);
 check("actual donor manifest full identity",eq(I.identity(parentManifestText),release.input_manifest));
 check("actual donor authority and issued projections bound",eq(root.original_authority,pins.parent_authority)&&eq(root.root_start_projection,pins.parent_issued));
 check("actual donor inherited program and inverse present in publication",rowmap.rows.some(x=>x.sha===pins.parent_program.git_blob)&&rowmap.rows.some(x=>x.sha===pins.parent_inverse.git_blob));
 check("actual donor archival qualification retained only as provenance",rootFinal.status==="ROOT_QUALIFIED_LOSSLESS_ORIGINAL_ARCHIVAL"&&rootFinal.root_checks.archive===18&&rootFinal.root_checks.process===25);
 const applyWhole = (label,parent,current,proof,count) => {
  check(label+" original parent identity",eq(I.identity(parent),proof.parent_identity));
  check(label+" complete current identity and edit count",eq(I.identity(current),proof.current_identity)&&proof.edits.length===count);
  let s=parent;
  for(let n=0;n<proof.edits.length;n++){
   const e=proof.edits[n];
   check(label+" forward full region "+n,Number.isSafeInteger(e.position)&&e.position>=0&&s.slice(e.position,e.position+e.old.length)===e.old&&(!e.before_identity||eq(I.identity(s),e.before_identity))&&(e.byte_position===undefined||e.byte_position===I.utf8(s.slice(0,e.position)).length));
   s=s.slice(0,e.position)+e.new+s.slice(e.position+e.old.length);
   if(e.after_identity)check(label+" forward whole state "+n,eq(I.identity(s),e.after_identity));
  }
  check(label+" whole forward byte equality",s===current);
  for(let n=proof.edits.length-1;n>=0;n--){
   const e=proof.edits[n];
   check(label+" reverse full region "+n,s.slice(e.position,e.position+e.new.length)===e.new&&(!e.after_identity||eq(I.identity(s),e.after_identity)));
   s=s.slice(0,e.position)+e.old+s.slice(e.position+e.new.length);
   if(e.before_identity)check(label+" reverse whole state "+n,eq(I.identity(s),e.before_identity));
  }
  check(label+" whole reverse byte equality",s===parent);
 };
 const parentProof=JSON.parse(publicTexts.parent_inverse), programProof=JSON.parse(publicTexts.cut_program_inverse);
 check("actual donor inverse original three-field edits retained",parentProof.edits.every(e=>eq(Object.keys(e).sort(),["new","old","position"]))&&parentProof.producer_starts===0);
 applyWhole("actual donor lineage",publicTexts.ancestor_program,publicTexts.parent_program,parentProof,2);
 applyWhole("Cut direct-bytewise revision",publicTexts.parent_program,publicTexts.cut_program,programProof,4);
 const manifestText=restore("Cut manifest",JSON.parse(publicTexts.cut_manifest_projection));
 const requestText=restore("Cut exact request",JSON.parse(publicTexts.cut_request_projection));
 const manifestProof=JSON.parse(restore("Cut manifest complete inverse",JSON.parse(publicTexts.cut_manifest_inverse_projection)));
 const requestProof=JSON.parse(restore("Cut request complete inverse",JSON.parse(publicTexts.cut_request_inverse_projection)));
 applyWhole("Cut manifest revision",parentManifestText,manifestText,manifestProof,14);
 applyWhole("Cut exact request revision",parentRequestText,requestText,requestProof,3);
 const m=JSON.parse(manifestText), q=JSON.parse(requestText), program=publicTexts.cut_program;
 check("all candidate transformations are unexecuted",programProof.producer_starts===0&&manifestProof.producer_starts===0&&requestProof.producer_starts===0);
 const functions = (s) => {
  const markers=[...s.matchAll(/^def ([a-z_]+)\(/gm)];
  const out={};for(let i=0;i<markers.length;i++)out[markers[i][1]]=s.slice(markers[i].index,i+1<markers.length?markers[i+1].index:s.length);
  return out;
 };
 const oldFunctions=functions(publicTexts.parent_program),newFunctions=functions(program),helpers=[];
 check("unchanged exact complete function inventory",eq(Object.keys(oldFunctions),["require","no_machine","metadata","hashes_for_size","stable_file_identity","main"])&&eq(Object.keys(oldFunctions),Object.keys(newFunctions)));
 for(const name of ["require","no_machine","metadata","hashes_for_size","stable_file_identity"]){check("whole original helper preserved "+name,oldFunctions[name]===newFunctions[name]);helpers.push({name,identity:I.identity(newFunctions[name])});}
 check("whole original import and constants prefix preserved",program.slice(0,program.indexOf("def require("))===publicTexts.parent_program.slice(0,publicTexts.parent_program.indexOf("def require(")));
 const mainPrefix=s=>s.slice(s.indexOf("def main():"),s.indexOf("            raw_git = git.hexdigest()"));
 check("whole original bounded parser and source streaming body preserved",mainPrefix(program)===mainPrefix(publicTexts.parent_program));
 check("unchanged complete standard library module set",eq([...program.matchAll(/^import ([a-z]+)$/gm)].map(x=>x[1]),["gzip","hashlib","json","os","stat","sys","zlib"])&&!/^from /m.test(program));
 const diffPaths=(a,b,p="")=>{
  if(eq(a,b))return[];
  if(a&&b&&typeof a==="object"&&typeof b==="object"&&Array.isArray(a)===Array.isArray(b)){
   const ka=Object.keys(a),kb=Object.keys(b);if(!eq(ka,kb))return[p||"<root>"];
   return ka.flatMap(k=>diffPaths(a[k],b[k],p?p+"."+k:k));
  }
  return[p||"<root>"];
 };
 const fieldChanges=Object.keys(parentRequest).filter(k=>!eq(parentRequest[k],q[k]));
 check("exact request keys including omission semantics unchanged",eq(Object.keys(q),Object.keys(parentRequest)));
 check("only three request fields changed",eq(fieldChanges,["args","idempotency_key","stdin"]));
 for(const name of ["host","executable","cwd","env","memory_max_bytes","timeout_seconds","cpu_quota_percent","nice"])check("exact actual donor request field retained "+name,eq(q[name],parentRequest[name]));
 check("actual donor budget is 256 MiB 300 seconds CPU100 nice10",q.memory_max_bytes===268435456&&q.timeout_seconds===300&&q.cpu_quota_percent===100&&q.nice===10);
 check("explicit environment retained",eq(q.env,{LC_ALL:"C.UTF-8",TZ:"UTC"})&&Object.prototype.hasOwnProperty.call(q,"env"));
 check("exact Python isolated standard-library argument vector",eq(q.args.slice(0,4),["-I","-S","-B","-c"])&&q.args.length===5&&q.args[4]===program&&q.executable==="/usr/bin/python3"&&q.host==="desktop");
 check("explicit exact stdin retained",Object.prototype.hasOwnProperty.call(q,"stdin")&&q.stdin===manifestText&&I.utf8(manifestText).length>0&&I.utf8(manifestText).length<=1048576);
 check("exact original request and manifest serialization",JSON.stringify(q,null,2)+"\n"===requestText&&JSON.stringify(m,null,2)+"\n"===manifestText&&JSON.stringify(parentRequest,null,2)+"\n"===parentRequestText&&JSON.stringify(parentManifest,null,2)+"\n"===parentManifestText);
 check("new fixed independent operation key",q.idempotency_key==="hepta-bitmap-cut-original-raw-lossless-archive-r1-20261223"&&q.idempotency_key!==parentRequest.idempotency_key);
 const W=privateBindings["<PRIVATE_WORKSPACE>"],base=W+"/linux-bitmap-cut-ordinary-native-desktop-r1";
 check("source and independent sibling output exactly pinned",m.source_directory===base+"/host-r1"&&m.archive_directory===base+"/raw-archive-r1"&&m.archive_directory!==parentManifest.archive_directory&&q.cwd===W);
 check("unchanged input schema with Cut component",m.schema==="heptakernel.ordinary-native-raw-archive-input.v1"&&m.component==="bitmap_cut"&&eq(Object.keys(m),Object.keys(parentManifest)));
 check("exact original private scan patterns retained",eq(m.private_literals,parentManifest.private_literals)&&eq(m.private_literals,slots.map(k=>privateBindings[k])));
 const changedManifestPaths=diffPaths(parentManifest,m);
 check("only fourteen manifest binding values changed",eq(changedManifestPaths,["archive_directory","component","files.0.bytes","files.0.expected_newlines","files.0.path","files.0.sha256","files.0.version","files.1.bytes","files.1.expected_newlines","files.1.path","files.1.sha256","files.1.version","source_directory","total_raw_bytes"]));
 const host=JSON.parse(restore("Cut HOST raw metadata",JSON.parse(publicTexts.host_raw)));
 const savedCapsule=JSON.parse(publicTexts.saved_critical), rawProjection=savedCapsule.raw_current_after_SAVED;
 let savedRawText=rawProjection.projected_serialization;for(const slot of slots)savedRawText=savedRawText.split(slot).join(privateBindings[slot]);
 check("complete SAVED current-after original identity",eq(I.identity(savedRawText),rawProjection.original_identity));
 const saved=JSON.parse(savedRawText), rawPins=[], responsePins=[];
 check("metadata capture scopes preserve untransferred body status",host.body_transfer_completed===false&&host.independent_newline_enumeration_completed===false&&saved.bodies_transferred===false&&saved.newline_rows_independently_enumerated===false&&saved.new_producer_starts===0);
 check("exact ordered two logs in all sources and manifest",eq(host.logs.map(x=>x.name),["journal.jsonl","observations.jsonl"])&&eq(saved.logs.map(x=>x.name),["journal.jsonl","observations.jsonl"])&&eq(m.files.map(x=>x.name),["journal.jsonl","observations.jsonl"]));
 for(let n=0;n<2;n++){
  const h=host.logs[n],s=saved.logs[n],f=m.files[n],name=f.name;
  const beforeText=h.before.original_response_text,afterText=h.after.original_response_text,currentText=s.after_SAVED.original_response_text;
  check("complete exact original response bytes before after and SAVED "+name,beforeText===afterText&&afterText===currentText&&eq(I.identity(currentText),s.after_SAVED.original_response_identity));
  const before=I.U(JSON.parse(beforeText)),after=I.U(JSON.parse(afterText)),current=I.U(JSON.parse(currentText));
  check("full original metadata equality "+name,eq(before,after)&&eq(after,current));
  const expected={bytes:current.size,expected_newlines:[72704,36352][n],mode:current.mode,name,nlink:current.metadata.link_count,path:current.path,sha256:current.sha256,version:current.version};
  check("manifest bound to original current metadata "+name,eq(f,expected));
  check("precise source path extent mode and link count "+name,current.path===base+"/host-r1/"+name&&current.size===[10003056,35197352][n]&&current.mode===384&&current.metadata.mode===384&&current.metadata.link_count===1);
  check("original byte identity and immutable version agree "+name,h.version===current.version&&s.original_version===current.version&&eq(h.identity,{bytes:current.size,sha256:current.sha256,mode:current.mode})&&eq(s.original_identity,h.identity));
  check("no fabricated raw Git input identity "+name,!Object.keys(f).some(k=>k.toLowerCase().includes("git")));
  check("wide metadata version words remain decimal strings "+name,typeof f.version==="string"&&/^\d+:\d+:\d+:\d{19}:\d{19}$/.test(f.version)&&f.version.split(":")[2]===String(f.bytes));
  rawPins.push({name,bytes:f.bytes,mode:f.mode,nlink:f.nlink,sha256:f.sha256,version:f.version,expected_newlines:f.expected_newlines,expected_line_count_is_precondition_not_observed_result:true,raw_Git_identity_source:"pending independent complete stream read by a future archive job"});
  responsePins.push({name,HOST_before:I.identity(beforeText),HOST_after:I.identity(afterText),SAVED_after:I.identity(currentText)});
 }
 check("exact complete raw extent and parser cap",m.total_raw_bytes===45200408&&m.files.reduce((n,f)=>n+f.bytes,0)===m.total_raw_bytes&&m.total_raw_bytes<=300000000);
 const guards=[
  ['fixed one-MiB streaming','CHUNK = 1 << 20'],
  ['new output directory only','require(not os.path.lexists(target), "new archive directory only")'],
  ['private create-only compressed file','outfd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)'],
  ['gzip explicit level6 and mtime0','compresslevel=6, mtime=0) as compressed:'],
  ['original stream independent LF count','newlines += block.count(b"\\n")'],
  ['expected count checked only after full stream','require(last == b"\\n" and newlines == entry["expected_newlines"],'],
  ['complete compressed identity before inverse','archived_before_inverse = stable_file_identity(destination)'],
  ['rewind same original descriptor','require(original.seek(0) == 0, "rewind exact original descriptor for bytewise inverse")'],
  ['bounded decompressed extent','require(restored_bytes <= total, "bounded gzip inverse")'],
  ['direct decompressed block equality','require(original.read(len(block)) == block,'],
  ['complete original inverse EOF','require(original.read(1) == b"", "bytewise original inverse reaches complete EOF")'],
  ['complete SHA Git CRC byte line inverse tuple','== (total, newlines, crc, sha.hexdigest(), raw_git),'],
  ['source descriptor remains pinned','"original descriptor unchanged after inverse")'],
  ['source path remains pinned','"original path unchanged after archive and inverse")'],
  ['compressed full identity remains stable','require(archived == archived_before_inverse,'],
  ['explicit bytewise success flag','"complete_bytewise_inverse_verified": True,'],
  ['actual computed raw Git output','"git_blob_computed": raw_git, "newlines": newlines, "crc32": crc}'],
  ['raw Git object creation remains false','"raw_git_object_created": False,'],
  ['independent mathematical reanalysis remains false','"independent_raw_mathematical_reanalysis": False,'],
  ['future Git publication remains pending','"pending complete original archive-body readback and actual Git ACK"']
 ];
 for(const[name,s]of guards)check("preserved or explicit runtime obligation "+name,program.includes(s));
 const order=[guards[6][1],guards[7][1],'with gzip.open(destination, "rb") as inverse:',guards[8][1],guards[9][1],guards[10][1],guards[11][1],guards[12][1],guards[13][1],guards[14][1],guards[15][1]].map(s=>program.indexOf(s));
 check("direct inverse and stability guards occur in exact execution order",order.every((x,n)=>x>=0&&(!n||x>order[n-1])));
 for(const key of ["new_project_imports","new_compilers","new_decoders","new_subject_loads","new_subject_calls","new_guests"])check("explicit data-only result field "+key,program.includes('"'+key+'": 0'));
 check("whole original audit boundary unchanged",newFunctions.no_machine===oldFunctions.no_machine&&program.includes("sys.addaudithook(no_machine)"));
 return {
  schema:"heptakernel.bitmap-cut-raw-archive-reproducible-static-review.v1",
  status:"STATICALLY_REVIEWED_UNEXECUTED_ARCHIVE_CANDIDATE",
  check_count:checks.length,checks,input_roles:pins,
  program_identity:I.identity(program),manifest_identity:I.identity(manifestText),exact_request_identity:I.identity(requestText),
  actual_parent_exact_request:I.identity(parentRequestText),actual_parent_manifest:I.identity(parentManifestText),
  transformation_counts:{actual_parent_lineage:2,program:4,manifest:14,request:3},
  request_changed_fields:fieldChanges,manifest_changed_fields:changedManifestPaths,
  whole_original_helpers:helpers,original_response_identities:responsePins,original_raw_metadata_pins:rawPins,
  resources:{memory_max_bytes:q.memory_max_bytes,timeout_seconds:q.timeout_seconds,cpu_quota_percent:q.cpu_quota_percent,nice:q.nice,env:q.env,cwd_unchanged:true,stdin_explicit:true,all_original_request_keys_retained:true},
  operation_key:q.idempotency_key,output_directory_projection:"<PRIVATE_WORKSPACE>/linux-bitmap-cut-ordinary-native-desktop-r1/raw-archive-r1",
  provenance_note:"The initial verbal 1 GiB resource description was corrected by the complete actually issued Arr64 request: 256 MiB / 300 seconds / CPU100 / nice10 with explicit env, cwd, and stdin. No new request resource change or execution occurred.",
  boundaries:{H_calls:0,producer_starts:0,stage_calls:0,main_writes:0,project_imports:0,compilers:0,subject_loads:0,subject_calls:0,guest_execution:0,raw_body_transfer:0,archive_runtime_execution:0},
  future_assertions:{raw_newlines_are_not_yet_independently_observed:true,raw_Git_identities_must_be_computed_from_complete_streams:true,new_output_absence_requires_future_create_only_check:true,full_bytewise_inverse_requires_future_actual_job:true,compressed_Git_publication_requires_complete_original_binary_readback_and_actual_ACK:true},
  inherited_execution_qualification:false
 };
}
