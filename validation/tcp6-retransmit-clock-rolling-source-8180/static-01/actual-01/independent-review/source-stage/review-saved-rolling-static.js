// Independent review of one saved rolling-clock static observation.
// Factory body returning {reviewSaved}. Project inputs remain data.
"use strict";
const PINS = [
  {
    "role": "READY",
    "bytes": 5237,
    "sha256": "bae0f0376bcc6e3c767548e77a651a4cebb121c9f46d0133232b42fdcfd86280",
    "git_blob": "c1af861c283ed46d0e84db5b9bbcdce95e68fa39"
  },
  {
    "role": "report",
    "bytes": 330894,
    "sha256": "ef1778b9c858ceb76c422d440c90babc87c99a355e22552d502ca0524f72310d",
    "git_blob": "2fcdd54b30ee07eabd2fccee9994fa942aebfc77"
  },
  {
    "role": "original",
    "bytes": 462033,
    "sha256": "07530af5d079496f0a0b14be1a73c1e0971d5570d6970ace9344e88f5ad3f32f",
    "git_blob": "d3af560ecc2c4eeb2a14a8f36dea0a0938549ff6"
  },
  {
    "role": "stdout",
    "bytes": 496,
    "sha256": "285e7732bdc00e1f419dc89f72032127381b3bb8def60c2dce89105066ecab40",
    "git_blob": "ee84eadf5de10cda667727604981f1d7f933e214"
  },
  {
    "role": "stderr",
    "bytes": 0,
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
  },
  {
    "role": "capture",
    "bytes": 10267,
    "sha256": "56fbdd0d7bac3c2d5a9cd1757cbc0d57ed0fd3781a15a2b213998f31b2cf70f6",
    "git_blob": "87c6eb1977444458ca994e8f0f5137f70812746e"
  },
  {
    "role": "before",
    "bytes": 10520,
    "sha256": "b98ea3d0061c56cd3ee052c4603c4b5635cb1c0399720d18bc8903955710fe54",
    "git_blob": "566c1a3def2826fe18935a8ab6c344ccd58860fc"
  },
  {
    "role": "after",
    "bytes": 10516,
    "sha256": "a2cd033abcff4fcae878e42412f27e4088f500904f5e3ae86fd0e5985ca0c0be",
    "git_blob": "0e8285d1d79faf57c52d3f841086a9e25d084691"
  },
  {
    "role": "author_README",
    "bytes": 4210,
    "sha256": "b7df165bca4e4af99a447498486c5b9959c2af3a448785eb4f6ef9e50a65457a",
    "git_blob": "65c45e18fc63510a412388b7772f54f8de117f3d"
  },
  {
    "role": "gate",
    "bytes": 15807,
    "sha256": "c8aba53a3828fb8c9266f434a1c03174dd7468c1480f06062906a86d481b2b86",
    "git_blob": "251e62ee4aa8f6509894c8d115f4f48492cf846b"
  },
  {
    "role": "source_peer_READY",
    "bytes": 3465,
    "sha256": "9bd924ebcaee68502d93428ff9b1fc149652a41ee93c695fd3d6db347ad4747c",
    "git_blob": "99aa65cdfe75a9708e5e0cd92e9905f00b30d77b"
  },
  {
    "role": "source_peer",
    "bytes": 16434,
    "sha256": "2a81fe43a0dd45f9248ec482a113d2ea259e2a69bc2056597329d6eb31ee8cf8",
    "git_blob": "a3ae929a78a95d1b95953d31d41c678c3adb8b76"
  },
  {
    "role": "checker",
    "bytes": 46348,
    "sha256": "c2d009759b41deb9c800bf3c2748c2d35418806f26a8e5cdc0b292cf48ea2921",
    "git_blob": "d73adbc8b6239d205ca932b560ebe4fe77cfc086"
  },
  {
    "role": "recipe",
    "bytes": 5745,
    "sha256": "633bea2249255e4ac8355468c6affa2eefc48224c53164b353bda8603a932ac1",
    "git_blob": "292a02d33e24abeaf3befdd9efec78ecacc6c2b4"
  },
  {
    "role": "manifest",
    "bytes": 3646,
    "sha256": "3ebb528ed45643e830452652d320e1240746b5be483ae3198fb13a2b0c4a0ae2",
    "git_blob": "dc570021bc9a5f9629d3c9f0782ca260ac632033"
  },
  {
    "role": "candidate",
    "bytes": 64868,
    "sha256": "7d88d828f8fe84f45c91a4ecaf47b171357b5854bc30ae01aa364813b27dbd54",
    "git_blob": "fd62a29499723da488ab0cb7093c48f5b6021810"
  },
  {
    "role": "parent",
    "bytes": 63424,
    "sha256": "12d4bf09c353c3b34b02be69f93d07a9fdab337c43be63383a2a09462378da3e",
    "git_blob": "159cbf64b48c27cefb5fa7c35f1388cea6c756b0"
  },
  {
    "role": "original_provider",
    "bytes": 60774,
    "sha256": "859c8ab0f619abae341924e0b427f56cc792bd20f6b225ee7cffc4d825beb64f",
    "git_blob": "f7753eeab44fffaecd266a9755c780490ff71a3c"
  },
  {
    "role": "abi",
    "bytes": 10761,
    "sha256": "08daa624e777b0cd2271333b0a9f3a3834bfd2d1130dbac9dbea1445324f7945",
    "git_blob": "29262e9cdc13040ab755b70ef0e549ede55c3de5"
  },
  {
    "role": "derivation",
    "bytes": 124479,
    "sha256": "7c671a659f0cef64299c5fb77d9067040bfa04283f6f0219ed5083996144e301",
    "git_blob": "5fef79f2d10c0bcba114e3c3d0f621756c0ae3ea"
  },
  {
    "role": "invariants",
    "bytes": 9221,
    "sha256": "0b0266b2dff1220f235ec6a3a40d81c107340d4b1c94658f54120a48c383b8e2",
    "git_blob": "4b3fdb2bf6bb90f1f0cde85fa64f5bde681814b2"
  },
  {
    "role": "consumers",
    "bytes": 8779,
    "sha256": "6b89412af55cc5bb65ac273a1803859d437a88e9718ef2214d637b5493d7ab2f",
    "git_blob": "7cdbbe5938efe405859500c3b23423518073d5ce"
  },
  {
    "role": "source_inputs",
    "bytes": 10611,
    "sha256": "1fb66db006451b50339771b5d88218034ffbf0f6d3838ae8f1448ff9b72ffaa8",
    "git_blob": "99369ad2c700844704ff6dcfccb24e294dd4d813"
  },
  {
    "role": "original_timer",
    "bytes": 59630,
    "sha256": "f5f985764f5d02e15def851758d61984b0572ca6a8f60d9ae0dee2f0d765bcb1",
    "git_blob": "2a160dcc870cb3fcc5f96ab127408d31d6c0bc4e"
  },
  {
    "role": "elapsed_view",
    "bytes": 2414,
    "sha256": "30872d2d6158f85f92399c9ec2b3870431da1af423f14d20e279318c1523cecb",
    "git_blob": "1a98880b51f4113e8b719c85857a0e7aba2820b9"
  }
];
const ROOT="/tmp/heptakernel-8180-tcp6-rolling-clock-static-r-01";
const CHANGED=["clock_admit","f10","clock_interrupt","clock_record"];
const INPUT_ROLES=["candidate","parent","original_provider","abi","derivation","invariants","consumers","source_inputs","original_timer","elapsed_view"];
const STAT=["ctime_ns","dev","ino","mode","mtime_ns","nlink","size"];
const MAX=(1n<<64n)-18n, U64=(1n<<64n)-1n;
let consumed=false;
function parseExact(text) {
 let i=0; const need=(v,m)=>{if(!v)throw Error("JSON "+m+" at "+i)};
 function ws(){while(i<text.length&&/[ \n\r\t]/.test(text[i]))i++}
 function str(){let st=i++;while(i<text.length){const c=text[i++];if(c==='"')return JSON.parse(text.slice(st,i));if(c==='\\')i++;}throw Error("JSON unterminated string")}
 function val(){ws();const c=text[i];if(c==='"')return str();if(c==='{'){i++;let o=Object.create(null);ws();if(text[i]==='}'){i++;return o}for(;;){ws();need(text[i]==='"',"object key");const k=str();need(!Object.hasOwn(o,k),"duplicate key");need(k!=="$exact_integer"&&k!=="$metadata_decimal","reserved key");ws();need(text[i++]===':',"colon");o[k]=val();ws();if(text[i]==='}'){i++;return o}need(text[i++]===',',"comma")}}
 if(c==='['){i++;const a=[];ws();if(text[i]===']'){i++;return a}for(;;){a.push(val());ws();if(text[i]===']'){i++;return a}need(text[i++]===',',"array comma")}}
 for(const [word,v] of [["true",true],["false",false],["null",null]])if(text.startsWith(word,i)){i+=word.length;return v}
 const m=/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(i));need(m,"value");i+=m[0].length;need(m[0].length<=64,"number length");
 if(/[.eE]/.test(m[0]))return {$metadata_decimal:m[0]};
 const n=BigInt(m[0]);return n>=-9007199254740991n&&n<=9007199254740991n?Number(n):{$exact_integer:m[0]};
 }
 const r=val();ws();need(i===text.length,"trailing data");return r;
}
function reviewSaved(raw, identity) {
 if(consumed)throw Error("this independent reviewer instance is already consumed");
 consumed=true;
 const started=Date.now(), checks=[], sources=[], summaries={};
 function requireOK(v,label){if(!v)throw Error("saved-review refusal: "+label);}
 function tick(){requireOK(Date.now()-started<=45000,"cooperative 45 second budget");}
 function sorted(v){
  if(v===null||typeof v!=="object")return v;
  if(Array.isArray(v))return v.map(sorted);
  return Object.fromEntries(Object.keys(v).sort().map(k=>[k,sorted(v[k])]));
 }
 function same(a,b,label){requireOK(JSON.stringify(sorted(a))===JSON.stringify(sorted(b)),label);}
 function keys(a,names,label){requireOK(a&&typeof a==="object"&&!Array.isArray(a),label+" object");same(Object.keys(a).sort(),[...names].sort(),label+" keys");}
 function trio(v){return {bytes:v.bytes,sha256:v.sha256,git_blob:v.git_blob};}
 function id(role){return trio(PINS.find(x=>x.role===role));}
 function pin(x,role,label){same(trio(x),id(role),label);}
 function stringInteger(s,label){requireOK(typeof s==="string"&&/^(0|[1-9][0-9]*)$/.test(s),label+" exact unsigned decimal");return BigInt(s);}
 function stat(s,n,label){keys(s,STAT,label);for(const k of STAT)stringInteger(s[k],label+"."+k);requireOK(s.size===String(n)&&s.nlink==="1",label+" exact size/single link");}
 function done(label,details){tick();checks.push({label,...details});}
 requireOK(typeof identity==="function","pure identity interface");
 keys(raw,PINS.map(x=>x.role),"fixed raw input roles");
 const before=[];
 for(const p of PINS){
  requireOK(typeof raw[p.role]==="string"&&/^[\x00-\x7f]*$/.test(raw[p.role]),p.role+" ASCII raw text");
  requireOK(p.bytes<=1048576,p.role+" bounded text");
  const got=identity(raw[p.role]);same(got,trio(p),p.role+" complete original identity");
  before.push({role:p.role,...got});tick();
 }
 requireOK(before.length===25,"twenty-five complete text inputs");
 const total=before.reduce((n,x)=>n+x.bytes,0);requireOK(total<=2097152,"two MiB aggregate input bound");
 const J={};
 for(const p of PINS)if(!["stdout","stderr","capture","author_README","checker","candidate","parent","original_provider","original_timer","elapsed_view"].includes(p.role))
  J[p.role]=parseExact(raw[p.role]);
 const report=J.report, original=J.original, gate=J.gate, recipe=J.recipe, manifest=J.manifest, ready=J.READY;
 const outerBefore=J.before, outerAfter=J.after, stdout=parseExact(raw.stdout), derivation=J.derivation;


 requireOK(report.schema==="heptakernel.tcp6-rolling-clock-static-result.v1"&&report.status==="FIXED_ROLLING_SOURCE_AND_INTEGER_STATIC_CHECKS_PASS","fixed report status/schema");
 requireOK(ready.schema==="heptakernel.tcp6-rolling-clock-static-actual-ready.v1"&&ready.status==="READY_ONE_ORIGINAL_STATIC_OBSERVATION_PRESERVED","actual READY status/schema");
 const actualRoles=["report","original","stdout","stderr","capture","before","after","author_README"];
 requireOK(ready.entries.length===8&&ready.total_files===8,"complete eight actual leaves");
 for(const [i,role] of actualRoles.entries()){pin(ready.entries[i],role,"READY leaf "+role);requireOK(ready.entries[i].mode==="100644","Git ordinary data mode");}
 requireOK(ready.total_bytes===actualRoles.reduce((n,x)=>n+id(x).bytes,0),"complete leaf bytes");
 pin(report.method,"checker","report method");pin(report.manifest,"manifest","report manifest");
 pin(recipe.method,"checker","recipe method");pin(recipe.input_manifest,"manifest","recipe manifest");
 pin(recipe.candidate,"candidate","recipe candidate");pin(recipe.ABI,"abi","recipe ABI");pin(recipe.source_derivation,"derivation","recipe derivation");
 pin(gate.method,"checker","gate method");pin(gate.recipe,"recipe","gate recipe");
 pin(gate.input_manifest,"manifest","gate manifest");pin(gate.candidate,"candidate","gate candidate");
 pin(gate.independent_source_READY,"source_peer_READY","gate independent source peer");
 requireOK(gate.maximum_checker_dispatches===1&&gate.automatic_retries===0&&gate.syntax_only_invocations_authorized===0,"one first observation gate");
 same(gate.invocation,recipe.invocation,"complete frozen invocation agreement");
 same(original.invocation,recipe.invocation,"actual full command/options");
 same(ready.method,id("checker"),"READY full method identity");
 requireOK(ready.recipe.git_blob===id("recipe").git_blob&&ready.first_gate.git_blob===id("gate").git_blob,"READY recipe and gate");
 requireOK(original.authorization.git_blob===id("gate").git_blob&&original.recipe.git_blob===id("recipe").git_blob,"original gate/recipe");
 pin(original.method,"checker","original method");pin(original.report,"report","original whole report");
 const peer=J.source_peer, peerReady=J.source_peer_READY;
 requireOK(peer.source_findings_remaining.length===0&&peerReady.findings_remaining.length===0,"previous independent source review has no unresolved finding");
 pin(peerReady.subject.checker,"checker","peer checker");pin(peerReady.subject.manifest,"manifest","peer manifest");pin(peerReady.subject.recipe,"recipe","peer recipe");
 const peerLeaf=peerReady.files.filter(x=>x.git_blob===id("source_peer").git_blob);
 requireOK(peerLeaf.length===1,"one complete source peer leaf");pin(peerLeaf[0],"source_peer","source peer leaf identity");
 for(const role of ["checker","manifest","recipe"])pin(peer.reviewed.find(x=>x.role===role),role,"source peer reviewed "+role);
 requireOK(peer.invocation_counts.author_checker===0&&peer.invocation_counts.HIA_interpretations===0,"historical source peer is not an actual execution");
 requireOK(manifest.schema==="heptakernel.tcp6-rolling-clock-static-inputs.v1"&&manifest.input_count===10&&manifest.total_bytes===414961,"fixed ten input manifest");
 same(manifest.inputs.map(x=>x.role),INPUT_ROLES,"ordered ten roles");
 for(const row of manifest.inputs){pin(row,row.role,"original input "+row.role);requireOK(row.relative_path==="inputs/"+row.role+".data","original input ordinary path");}
 done("complete fixed input and original source-gate binding",{files:25,bytes:total,actual_leaves:8});
 requireOK(original.schema==="heptakernel.tcp6-rolling-clock-static-original-execution.v1"&&original.status==="ONE_ORIGINAL_STATIC_OBSERVATION_COMPLETED","original execution schema");
 requireOK(original.original_initial.chunk_id==="22e4aa"&&original.original_initial.session_id===29145&&!Object.hasOwn(original.original_initial,"exit_code")&&original.original_initial.output==="","actual initial live session");
 requireOK(original.original_polls.length===1,"one retained poll");
 same(original.original_polls[0].invocation,{session_id:29145,chars:"",yield_time_ms:1000,max_output_tokens:2000},"same-session polling");
 same(original.original_polls[0].original,original.original_terminal,"poll is exact final original");
 requireOK(original.original_terminal.chunk_id==="3f2b56"&&original.original_terminal.exit_code===0&&original.original_terminal.output===""&&!Object.hasOwn(original.original_terminal,"session_id"),"successful external terminal");
 for(const [name,n] of [["dispatch_count",1],["automatic_retries",0],["unknown_dispatches",0],["failed_author_calls",0]])requireOK(original[name]===n,"author invocation count "+name);
 for(const role of ["stdout","stderr"]){
  const row=original["complete_"+role];pin(row,role,"complete "+role+" identity");
  same(row.complete_text,raw[role],"full "+role+" bytes");
  requireOK(row.path===ROOT+"/static."+role,"stream exact ordinary path");
 }
 requireOK(raw.stderr===""&&original.failure_marker_present===false,"empty stderr and no failure marker");
 same(original.output_directory_names,["rolling-clock-static.json"],"sole original success output");
 const metadata=parseExact(original.new_saved_output_metadata_read.original.output);
 requireOK(original.new_saved_output_metadata_read.original.chunk_id==="894bf4"&&original.new_saved_output_metadata_read.original.exit_code===0,"original output metadata read");
 same(metadata.stdout,original.complete_stdout,"complete stdout metadata and text");
 same(metadata.stderr,original.complete_stderr,"complete stderr metadata and text");
 requireOK(metadata.failure_present===false&&metadata.files.length===1,"metadata failure absence and one result");
 same(metadata.output_names,original.output_directory_names,"metadata output directory agreement");
 pin(metadata.files[0],"report","metadata complete report");
 requireOK(metadata.files[0].path===ROOT+"/data-01/rolling-clock-static.json","exact original report path");
 requireOK(metadata.files[0].stat.st_mode==="33152"&&metadata.files[0].stat.st_nlink==="1"&&metadata.files[0].stat.st_size===String(id("report").bytes),"report 0600 single-link size");
 const completeRead=original.new_complete_original_report_read.original;
 requireOK(completeRead.chunk_id==="e548fb"&&completeRead.exit_code===0&&completeRead.output===raw.report,"complete original report output equals saved blob");
 pin(stdout.report,"report","stdout report identity");
 requireOK(stdout.schema===report.schema&&stdout.status===report.status,"stdout result schema/status");
 for(const [name,n] of [["complete_functions",28],["changed_functions",4],["unchanged_functions",24],["calls",189],["changed_phi_edges",35],["capacity_slot_pairs",131328],["representative_epoch_pairs",7158],["refusal_controls",12],["complete_afterreads",12]])requireOK(stdout[name]===n,"stdout count "+name);
 pin(original.new_file_capture_source,"capture","new outer data capture source");
 for(const [phase,chunk] of [["before","bf84bb"],["after","d8da15"]]){
  const item=original[phase+"_capture"],o=phase==="before"?outerBefore:outerAfter;
  same(item.original_initial,item.original_terminal,"synchronous "+phase+" capture");
  requireOK(item.original_terminal.chunk_id===chunk&&item.original_terminal.exit_code===0&&item.original_terminal.output===raw[phase],"complete "+phase+" capture original");
  requireOK(item.invocation.cmd.includes(raw.capture),phase+" embeds complete fixed capture text");
  requireOK(o.schema==="heptakernel.rolling-static-gated-whole-file-capture.v1"&&o.status==="ALL_SEVENTEEN_WHOLE_FILES_EQUAL_TO_GATE"&&o.phase===phase,"capture schema/phase");
  requireOK(o.files.length===17&&o.data_files===13&&o.host_files===4&&o.Node_or_project_methods_called_by_capture===0&&o.all_exact_identity_and_stable_stat_equal_to_gate===true,"complete outer ordinary data capture");
  same(o.path_presence,recipe.fresh_paths.map(path=>({path,exists:phase==="after"})),"saved fresh/output presence "+phase);
 }
 const captureMarker="PINS=json.loads(r'''";
 const capturePinsStart=raw.capture.indexOf(captureMarker)+captureMarker.length;
 const capturePinsEnd=raw.capture.indexOf("''')",capturePinsStart);
 requireOK(raw.capture.includes(captureMarker)&&capturePinsEnd>capturePinsStart,"capture fixed-table source extent");
 same(parseExact(raw.capture.slice(capturePinsStart,capturePinsEnd)),{data:gate.outer_readonly_custody.fixed_data,hosts:gate.outer_readonly_custody.fixed_hosts,fresh:recipe.fresh_paths},"complete capture table equals gate");
 const outer=[],expectedRows=[...gate.outer_readonly_custody.fixed_data,...gate.outer_readonly_custody.fixed_hosts];
 requireOK(expectedRows.length===17,"complete gate data+host table");
 for(let i=0;i<17;i++){
  const a=outerBefore.files[i],b=outerAfter.files[i],g=expectedRows[i],host=i>=13;
  same(a,b,"all original outer before/after fields "+i);
  requireOK(a.equal_to_gate===true&&a.host_read_as_data===host,"original complete stable gate read "+i);
  same(a.identity,g.identity,"outer identity gate "+i);same(a.stat,g.stat,"outer exact gate stat "+i);stat(a.stat,a.identity.bytes,"outer stat "+i);
  requireOK(a.path===(host?g.invocation_path:g.path)&&a.resolved_path===(host?g.resolved_path:g.path),"outer full path "+i);
  requireOK(a.mode===(host?"0o755":"0o600")&&a.stat.mode===(host?"33261":"33152"),"outer exact ordinary mode "+i);
  if(!host){const role=i<10?INPUT_ROLES[i]:["checker","manifest","recipe"][i-10];pin(a.identity,role,"outer complete data bytes "+role);}
  outer.push({index:i,path:a.path,resolved_path:a.resolved_path,host,identity:a.identity,stat:a.stat});
 }
 requireOK(new Set(outer.map(x=>x.path)).size===17&&new Set(outer.map(x=>x.stat.dev+":"+x.stat.ino)).size===17,"distinct ordinary outer files");
 const post=report.complete_input_and_method_postreads,innerRoles=["manifest","checker",...INPUT_ROLES],inner=[];
 requireOK(post.length===12,"twelve whole internal before/after reads");
 for(let i=0;i<12;i++){
  const row=post[i],role=innerRoles[i],path=role==="manifest"?ROOT+"/static-inputs.json":role==="checker"?ROOT+"/check_net_tcp6_rolling_clock_source.mjs":ROOT+"/inputs/"+role+".data";
  requireOK(row.equal===true&&row.path===path,"internal exact role path "+role);
  same(row.before,row.after,"all internal before/after fields "+role);pin(row.before,role,"internal whole "+role);
  requireOK(row.before.path===path,"inner receipt own path "+role);
  const s=row.before.stat,converted={ctime_ns:s.ctimeNs,dev:s.dev,ino:s.ino,mode:s.mode,mtime_ns:s.mtimeNs,nlink:s.nlink,size:s.size};
  keys(s,["dev","ino","nlink","mode","size","mtimeNs","ctimeNs"],"inner stat "+role);stat(converted,id(role).bytes,"inner exact stat "+role);
  const saved=outer.find(x=>x.path===path);requireOK(saved&&!saved.host,"inner links to one outer data file");
  same(converted,saved.stat,"inner/outer exact stat "+role);same(trio(row.before),saved.identity,"inner/outer whole identity "+role);
  inner.push({role,path,...id(role),stat:converted});
 }
 same(report.method,post[1].before,"method original receipt");same(report.manifest,post[0].before,"manifest original receipt");
 done("unique original invocation, complete streams and custody",{initial:"22e4aa",session:29145,terminal:"3f2b56",external_exit:0,outer_files:17,internal_files:12,stat_precision:"decimal strings, atime excluded"});
 summaries.custody={outer,inner,original_dispatches:1,original_stdout:id("stdout"),original_stderr:id("stderr"),original_report:id("report")};


 // Source text is scanned into declarations and lines; no HIA instruction runs.
 const NAME="[A-Za-z_][A-Za-z_0-9]*", TYPE="(?:bool|u8|u16|u32|u64)";
 function params(s,label){
  if(s==="")return [];
  return s.split(",").map(t=>{const m=new RegExp("^("+NAME+"):("+TYPE+")$").exec(t);requireOK(m,label+" complete scalar parameter");return {name:m[1],type:m[2]};});
 }
 function list(s){if(s==="")return [];const a=s.split(",");requireOK(a.every(x=>new RegExp("^"+NAME+"$").test(x)),"complete names-only argument list");return a;}
 function splitFunctions(text,label){
  const starts=[...text.matchAll(/^fn /gm)].map(m=>m.index);
  requireOK(starts.length===28&&starts[0]===text.indexOf("\n",text.indexOf("\n")+1)+1,label+" complete 28 function inventory");
  const header=text.slice(0,starts[0]), functions=[];
  for(let i=0;i<starts.length;i++){
   const start=starts[i],end=i+1<starts.length?starts[i+1]:text.length,s=text.slice(start,end);
   requireOK(s.endsWith("\nend\n"),label+" exact complete function extent");
   const line=s.slice(0,s.indexOf("\n")),m=new RegExp("^fn ("+NAME+")\\(([^()]*)\\) -> \\(("+TYPE+")\\) effects\\(([^()]*)\\) entry\\(("+NAME+")\\)$").exec(line);
   requireOK(m,label+" exact declaration");
   const f={name:m[1],params:params(m[2],label),result:m[3],effects:list(m[4]),entry:m[5],offset:start,raw:s,header:line};
   requireOK(new Set(f.effects).size===f.effects.length,label+" effect names distinct");
   functions.push(f);
  }
  requireOK(new Set(functions.map(x=>x.name)).size===28,label+" function names distinct");
  return {header,functions};
 }
 const oldModule=splitFunctions(raw.parent,"parent"),newModule=splitFunctions(raw.candidate,"candidate");
 same(oldModule.header,newModule.header,"whole module profile and export header unchanged");
 requireOK(newModule.header==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f7,f10,f11,f12,f13,f14,f15)\n","exact original profile/export list");
 same(oldModule.functions.map(f=>f.name),newModule.functions.map(f=>f.name),"complete function order preserved");
 const oldBy=new Map(oldModule.functions.map(f=>[f.name,f])),by=new Map(newModule.functions.map(f=>[f.name,f]));
 function replaceSpan(s,p,a,b,label){requireOK(Number.isSafeInteger(p)&&p>=0&&s.slice(p,p+a.length)===a,label+" complete exact replacement");return s.slice(0,p)+b+s.slice(p+a.length);}
 const replacements=[];
 same(derivation.complete_function_replacements.map(x=>x.name),CHANGED,"four declared changed functions");
 for(const r of derivation.complete_function_replacements){
  same(r.old,oldBy.get(r.name).raw,"whole original "+r.name);same(r.new,by.get(r.name).raw,"whole candidate "+r.name);
  let current=r.old,normalization=null,renameOffsets=[];
  if(r.name==="f10"){
   const q=r.quota_to_capacity;
   requireOK(q.original_suffix==="_quota"&&q.new_suffix==="_capacity","explicit prior normalization contract");
   renameOffsets=[...current.matchAll(/_quota\b/g)].map(m=>m.index);
   same(renameOffsets,q.occurrence_offsets,"complete sixteen original normalization offsets");requireOK(renameOffsets.length===16,"normalization count");
   for(let i=renameOffsets.length-1;i>=0;i--)current=replaceSpan(current,renameOffsets[i],"_quota","_capacity","forward normalization");
   const inverseOffsets=renameOffsets.map((x,i)=>x+3*i);
   normalization={old_offsets:renameOffsets,new_offsets:inverseOffsets,whole_after:identity(current),original_suffix:"_quota",new_suffix:"_capacity",inverse_equal:true};
  }else requireOK(!Object.hasOwn(r,"quota_to_capacity"),"no unrecorded normalization");
  const normalized=current;
  for(const e of r.edits)current=replaceSpan(current,e.offset_at_step,e.old,e.new,"ordered forward edit");
  same(current,r.new,"complete forward changed function");
  for(let i=r.edits.length-1;i>=0;i--){const e=r.edits[i];current=replaceSpan(current,e.offset_at_step,e.new,e.old,"ordered inverse edit");}
  same(current,normalized,"complete normalized inverse");
  if(normalization)for(let i=normalization.new_offsets.length-1;i>=0;i--)current=replaceSpan(current,normalization.new_offsets[i],"_capacity","_quota","inverse normalization");
  same(current,r.old,"whole original restored");
  replacements.push({name:r.name,edits:r.edits.length,normalization,before:identity(r.old),after:identity(r.new),full_forward_and_reverse_equal:true});
 }
 requireOK(replacements.reduce((n,r)=>n+r.edits,0)===26,"twenty-six recorded edits");
 same(replacements,report.source_relations.replacements,"every reported replacement relation");
 const fnRows=[];
 for(let i=0;i<28;i++){
  const a=oldModule.functions[i],b=newModule.functions[i],unchanged=!CHANGED.includes(a.name);
  if(unchanged)same(a.raw,b.raw,"whole inherited "+a.name);
  const row={name:a.name,before_offset:a.offset,after_offset:b.offset,before:identity(a.raw),after:identity(b.raw),unchanged};
  const d=derivation.full_function_table[i];
  requireOK(d.name===a.name&&d.old_offset===a.offset&&d.new_offset===b.offset&&d.unchanged===unchanged,"saved full function table row");
  same(d.old,{bytes:row.before.bytes,sha256:row.before.sha256},"saved original function identity");
  same(d.new,{bytes:row.after.bytes,sha256:row.after.sha256},"saved candidate function identity");
  same(d.signature,b.header,"saved full declaration");fnRows.push(row);
 }
 same(fnRows,report.source_relations.functions,"all twenty-eight whole function report rows");
 same(oldModule.header+oldModule.functions.map(f=>derivation.complete_function_replacements.find(x=>x.name===f.name)?.new||f.raw).join(""),raw.candidate,"whole forward module reconstruction");
 same(newModule.header+newModule.functions.map(f=>derivation.complete_function_replacements.find(x=>x.name===f.name)?.old||f.raw).join(""),raw.parent,"whole inverse module reconstruction");
 requireOK(report.source_relations.complete_functions===28&&report.source_relations.changed_functions===4&&report.source_relations.unchanged_functions===24&&report.source_relations.complete_modules_equal_both_directions===true,"reported whole source partition");
 const providerNeedle='"function":"clock_arm"';
 requireOK(raw.original_provider.split(providerNeedle).length-1===2,"exact two original provider call-name changes");
 const provider=raw.original_provider.replace("exports(f7,f10,f11,f12,f13,f14)\n","exports(f7,f10,f11,f12,f13,f14,f15)\n").split(providerNeedle).join('"function":"clock_retry_arm"');
 requireOK(raw.parent.startsWith(provider)&&provider.length===60790&&provider.length===derivation.parent_chain.prefix_in_parent_bytes,"complete transformed original provider prefix");
 requireOK(report.source_relations.original_provider_prefix_bytes===provider.length&&report.source_relations.original_provider_prefix_equal===true,"reported original prefix binding");
 same(oldModule.functions.filter(f=>f.offset>=provider.length).map(f=>f.name),["f15","clock_retry_arm"],"only complete existing provider appendages");
 const calls=[],phi=[],changed=[],allEdges=[];
 for(const f of newModule.functions){
  const lines=f.raw.split("\n");requireOK(lines.pop()===""&&lines.pop()==="end","complete end marker");
  const blocks=[],definitions=new Map();let block=null,relative=lines[0].length+1;
  for(const line of lines.slice(1)){
   const h=new RegExp("^block ("+NAME+")\\(([^()]*)\\)$").exec(line);
   if(h){
    requireOK(block===null||block.terminated,"previous lexical block terminates");
    block={name:h[1],params:params(h[2],"block parameters"),ops:[],edges:[],terminated:false,term:null};
    block.values=new Map(block.params.map(x=>[x.name,x.type]));
    requireOK(block.values.size===block.params.length,"distinct block parameters");blocks.push(block);
   }else{
    requireOK(block&&!block.terminated,"line belongs to a live source block");
    const ret=new RegExp("^  ret\\(("+NAME+")\\)$").exec(line);
    const jump=new RegExp("^  jump ("+NAME+")\\(([^()]*)\\)$").exec(line);
    const branch=new RegExp("^  branch ("+NAME+") ("+NAME+")\\(([^()]*)\\) ("+NAME+")\\(([^()]*)\\)$").exec(line);
    if(ret||jump||branch){
     block.terminated=true;block.term=line;
     if(ret)requireOK(block.values.get(ret[1])===f.result,"source return type");
     if(jump)block.edges.push({target:jump[1],args:list(jump[2])});
     if(branch){requireOK(block.values.get(branch[1])==="bool","source branch boolean");block.edges.push({target:branch[2],args:list(branch[3])},{target:branch[4],args:list(branch[5])});}
    }else{
     const op=new RegExp("^  (?:(("+NAME+"):("+TYPE+"))|(_)) = ([A-Za-z0-9_.]+)\\(([^()]*)\\)(?: (\\{.*\\}))?$").exec(line);
     requireOK(op,"complete source operation line");
     const name=op[2]||null,type=op[3]||null,opcode=op[5],args=list(op[6]);
     requireOK(args.every(a=>block.values.has(a)),"source local use is defined");
     const types=args.map(a=>block.values.get(a));
     if(opcode==="call"){
      requireOK(name&&op[7],"declared named call");const attr=parseExact(op[7]);keys(attr,["function"],"call attribute");
      const callee=by.get(attr.function);requireOK(callee,"every call target is local declared function");
      same(types,callee.params.map(x=>x.type),"complete source call argument types");
      requireOK(type===callee.result&&callee.effects.every(e=>f.effects.includes(e)),"source call return/effect containment");
      const row={caller:f.name,block:block.name,value:name,target:callee.name,args,argument_types:types,result:type,callee_effects:callee.effects};
      const d=derivation.declared_call_relations[calls.length];
      same(d,{caller:f.name,offset_in_function:relative,target:callee.name,args,result_type:type,callee_effects:callee.effects,caller_effects_contain_callee:true},"saved exact call source-offset relation");
      calls.push(row);
     }
     if(name){requireOK(!block.values.has(name),"no duplicate local source assignment");block.values.set(name,type);}
     block.ops.push({name,type,opcode,args,raw:line,relative});
    }
   }
   relative+=line.length+1;
  }
  requireOK(block&&block.terminated&&relative===f.raw.length-4,"complete source body coverage");
  requireOK(blocks[0].name===f.entry,"declared first block");same(blocks[0].params,f.params,"full entry parameters");
  requireOK(new Set(blocks.map(b=>b.name)).size===blocks.length,"unique block labels");
  const bm=new Map(blocks.map(b=>[b.name,b]));let edgeCount=0;
  for(const b of blocks)for(const e of b.edges){
   const target=bm.get(e.target);requireOK(target,"all source CFG targets declared");
   same(e.args.map(x=>b.values.get(x)),target.params.map(x=>x.type),"complete source phi types");
   requireOK(e.args.every(x=>b.values.has(x)),"all phi source values present");
   if(CHANGED.includes(f.name))phi.push({function:f.name,source:b.name,source_line:b.term,target:e.target,args:e.args,expected_types:target.params.map(x=>x.type)});
   allEdges.push({function:f.name,source:b.name,target:e.target,args:e.args});edgeCount++;
  }
  if(CHANGED.includes(f.name))changed.push({name:f.name,blocks:blocks.length,operations:blocks.reduce((n,b)=>n+b.ops.length,0),edges:edgeCount});
  f.blocks=blocks;f.blockMap=bm;
 }
 requireOK(calls.length===189&&phi.length===35&&changed.reduce((n,x)=>n+x.blocks,0)===26,"complete typed call/changed edge inventory");
 same(calls,report.source_types.calls,"every full saved typed call record");same(phi,report.source_types.phi,"every full changed phi record");same(changed,report.source_types.changed,"every changed source inventory");
 same(phi.map(x=>({function:x.function,source_line:x.source_line,target:x.target,args:x.args,expected_types:x.expected_types})),derivation.changed_function_phi_relations,"all original derivation phi records");
 summaries.source={functions:fnRows,replacements,calls,phi,changed,original_provider_prefix_bytes:provider.length};
 done("complete source-text relations and saved typed inventories",{functions:28,unchanged:24,changed:4,normalizations:16,ordered_edits:26,calls:189,changed_phi_edges:35});


 function reachable(f,removed){
  if(removed===f.entry)return new Set();
  const seen=new Set([f.entry]),queue=[f.entry];
  while(queue.length){const name=queue.shift();for(const e of f.blockMap.get(name).edges)if(e.target!==removed&&!seen.has(e.target)){seen.add(e.target);queue.push(e.target);}}
  return seen;
 }
 function dominance(f){
  const all=reachable(f,null);requireOK(all.size===f.blocks.length,"complete source reachability for dominance");
  const out={};for(const b of f.blocks)out[b.name]=f.blocks.filter(x=>!reachable(f,x.name).has(b.name)).map(x=>x.name).sort();
  return out;
 }
 same(dominance(by.get("f10")),report.source_policy.preparation_dominators,"independent path-deletion preparation dominance");
 same(dominance(by.get("f12")),report.source_policy.private_route_dominators,"independent path-deletion private route dominance");
 const chain=phi.filter(x=>x.function==="f10"&&["masks","zero","word","program","publish"].includes(x.target)).map(x=>({from:x.source,to:x.target,args:x.args.slice(0,3)}));
 requireOK(chain.length===6,"six preparation parameter edges");
 for(const row of chain)same(row.args,[row.from+"_s",row.from+"_capacity",row.from+"_limit"],"full state/capacity/limit propagation");
 same(chain,report.source_policy.preparation_phi_chain,"complete saved preparation phi chain");
 const privateCalls={};
 for(const name of ["clock_interrupt","clock_record"])privateCalls[name]=calls.filter(x=>x.target===name).map(x=>({caller:x.caller,block:x.block,args:x.args}));
 same(privateCalls,report.source_policy.private_calls,"all private call records");
 same(privateCalls,{clock_interrupt:[{caller:"f12",block:"clock",args:["v41","clock_frame"]}],clock_record:[{caller:"clock_interrupt",block:"record",args:["record_s","record_frame","record_next","record_loaded"]}]},"guarded private call chain");
 function line(fn,text,label){requireOK(by.get(fn).raw.includes("\n"+text+"\n"),label+" whole source line");}
 const landmarks=[
 ["f10",'  limit_nonzero:bool = compare.ge(start_limit,first_limit)'],
 ["f10",'  limit_bounded:bool = compare.le(start_limit,last_limit)'],
 ["f10",'  last_limit:u64 = const() {"value":18446744073709551598}'],
 ["f10",'  epoch_limit_written:u64 = call(publish_s,epoch_limit_at,publish_limit) {"function":"irq_store"}'],
 ["clock_admit",'  v60:bool = compare.lt(v13,epoch_limit)'],
 ["clock_admit",'  v38:u64 = const() {"value":1048576}'],
 ["clock_admit",'  v40:u64 = const() {"value":1048576}'],
 ["clock_admit",'  v24:u64 = const() {"value":1346982994}'],
 ["clock_interrupt",'  v45:u64 = const() {"value":104}'],
 ["clock_interrupt",'  v54:u64 = const() {"value":3}'],
 ["clock_interrupt",'  jump record(stopped_s,stopped_frame,stopped_next,v57)'],
 ["clock_record",'  v1:u64 = int.sub.wrap(start_next,v0)'],
 ["clock_record",'  completed_turns:u64 = int.div.checked(v1,capacity)'],
 ["clock_record",'  completed_slots:u64 = int.mul.wrap(completed_turns,capacity)'],
 ["clock_record",'  slot:u64 = int.sub.wrap(v1,completed_slots)'],
 ["clock_record",'  v5:u64 = int.mul.wrap(slot,v4)'],
 ["clock_record",'  v10:u64 = call(v6,v9,v1) {"function":"irq_store"}'],
 ["clock_record",'  v33:u64 = const() {"value":160}'],
 ["clock_record",'  v38:u64 = const() {"value":4}'],
 ["f13",'  v5:u64 = const() {"value":2}'],
 ["f13",'  v6:bool = compare.eq(v4,v5)'],
 ["f13",'  branch v6 outside(active_s) bad()'],
 ["f13",'  v51:u64 = const() {"value":18446744073709551600}']
 ];
 for(const [f,t]of landmarks)line(f,t,"retained arithmetic/phase boundary");
 same(report.source_policy.record_qword_offsets,[0,8,16,24,32,40,48,56],"full source qword layout");
 requireOK(report.source_policy.active_observable_epoch_strictly_before_limit===true&&report.source_policy.terminal_epoch_not_a_successful_f13_sample===true&&report.source_policy.counter_limits_preserved===2&&report.source_policy.source_device_opcodes_are_type_annotations_only===true,"source policy finite boundary");
 const abi=J.abi, invariants=J.invariants,consumers=J.consumers;
 pin(abi.source,"candidate","complete ABI source");pin(invariants.source,"candidate","complete invariant source");pin(consumers.candidate,"candidate","complete consumer source");
 pin(J.source_inputs.inputs.find(x=>x.role==="candidate"),"candidate","source input ledger candidate");
 same(abi.exports,["f7","f10","f11","f12","f13","f14","f15"],"ABI complete exports");
 same(abi.magic,report.contract_binding.documented_magic,"documented whole magic");
 same(abi.reservation,report.contract_binding.full_reservation,"complete fixed reservation contract");
 same(abi.header_fields,report.contract_binding.header,"complete header contract");
 same(abi.observable_deadline,report.contract_binding.strict_headroom,"complete strict headroom contract");
 same(abi.admission.epoch_limit,{min:"1",max:MAX.toString(),maximum_is:"UINT64_MAX-17"},"full epoch-domain constraint");
 same(abi.admission.record_capacity,{min:"1",max:"512"},"full capacity-domain constraint");
 requireOK(abi.status==="SOURCE_CANDIDATE_NOT_COMPILED_OR_ACTIVATED"&&abi.old_two_parameter_callers_compatible===false,"source-only third argument ABI");
 requireOK(abi.read_and_stop.terminal_epoch_is_readable_as_f13_success===false&&abi.record.concurrent_readers_supported===false&&abi.timing_scope.infinite_clock_liveness===false,"retained observation/liveness boundaries");
 requireOK(abi.reservation.bytes===114816&&abi.reservation.start==="5373952"&&abi.reservation.end_exclusive==="5488768","whole original private reservation");
 same(abi.header_fields.map(x=>[x.offset,x.bytes]),Array.from({length:14},(_,i)=>[i*8,8]).concat([[112,16]]),"complete disjoint header extent");
 requireOK(abi.header_fields[4].name==="record_capacity"&&abi.header_fields[13].name==="epoch_limit","new field meanings at exact offsets");
 same(consumers.actual_existing_chain[1].current_arguments,["state=0x520000","quota=512"],"unmodified original two-argument caller");
 requireOK(consumers.actual_existing_chain[1].third_argument_supplied===false&&consumers.unchanged_default_paths===true,"current old caller remains separate");
 requireOK(report.contract_binding.old_two_argument_fixture_unchanged===true&&report.contract_binding.bounded_elapsed_view_not_promoted===true&&report.contract_binding.whole_repository_dynamic_closure===false,"no dynamic adoption or elapsed promotion");
 requireOK(raw.elapsed_view.includes('  last_quota:u64 = const() {"value":512}\n')&&raw.elapsed_view.includes("  active_last:bool = compare.lt(a_last,a_quota)\n"),"unchanged bounded elapsed view");
 requireOK(invariants.call_and_effect_scope.declared_direct_calls===189&&invariants.call_and_effect_scope.changed_function_phi_edges===35&&invariants.symbols.M===MAX.toString(),"full source invariant identities/counts");
 summaries.source_policy={independent_dominance:{f10:dominance(by.get("f10")),f12:dominance(by.get("f12"))},privateCalls,landmarks,contracts:report.contract_binding,retained_normal_operation_premises:abi.required_noninterference};
 done("source-policy and documented-condition join",{landmark_lines:landmarks.length,private_call_chain:2,preparation_parameter_edges:6});


 // Inspect saved capacity rows; do not repeat the author's slot, Euclidean
 // sample, retained-window or refusal campaigns.
 const math=report.integer_data,table=math.capacities;
 requireOK(table.length===512,"one complete saved row for each capacity");
 const rowKeys=["capacity","slots","representative_epochs","geometry_sha256","euclidean_samples_sha256","first_start","last_end"];
 let totalSlots=0,totalRepresentatives=0,tableText="";const exceptions=[];
 for(let i=0;i<512;i++){
  const row=table[i],c=BigInt(i+1);keys(row,rowKeys,"saved capacity row");
  requireOK(row.capacity===c.toString()&&row.slots===i+1,"ordered complete capacities/slot counts");
  requireOK(row.first_start==="5374080"&&row.last_end===(5374080n+224n*c).toString(),"closed-form whole record geometry");
  requireOK(/^[0-9a-f]{64}$/.test(row.geometry_sha256)&&/^[0-9a-f]{64}$/.test(row.euclidean_samples_sha256),"saved bounded-campaign digests");
  // Count distinct declared labels only: no quotients, products or residues.
  const labels=new Set([1n,c,c+1n,2n*c,2n*c+1n,512n,513n,649n,650n,1215n,1216n,MAX-c,MAX-1n,MAX].map(x=>x.toString()));
  requireOK(row.representative_epochs===labels.size,"complete declared sample-label cardinality");
  totalSlots+=row.slots;totalRepresentatives+=row.representative_epochs;
  const ordered=Object.fromEntries(rowKeys.map(k=>[k,row[k]]));tableText+=JSON.stringify(ordered)+"\n";
  if(row.representative_epochs!==14)exceptions.push({capacity:row.capacity,representative_epochs:row.representative_epochs});
  if(i%64===0)tick();
 }
 requireOK(totalSlots===512*513/2&&totalSlots===131328&&math.capacity_slot_pairs===totalSlots,"closed-form triangular slot-count reconciliation");
 requireOK(totalRepresentatives===7158&&math.representative_epoch_pairs===totalRepresentatives,"saved representative-count reconciliation");
 requireOK(math.retained_window_checks===3*512&&math.retained_window_checks===1536,"saved retained-window count");
 requireOK(identity(tableText).sha256===math.capacity_table_sha256,"complete ordered saved-row table fingerprint");
 same(math.header_four_byte_intervals,Array.from({length:16},(_,i)=>[i*4,i*4+4]),"all sixteen saved header subintervals");
 same(math.frame_four_byte_intervals,Array.from({length:40},(_,i)=>[64+i*4,68+i*4]),"all forty saved frame subintervals");
 const deadlineRows=[];
 for(const t of [22n,42n,82n,163n,325n,649n,1215n]){
  const origins=[0n,1n,511n,MAX-t-2n,MAX-t-1n,MAX-t];
  for(const a of origins){
   const d=a+t,l=d+1n,admitted=a<=MAX-t-1n;
   requireOK(d<=U64&&l<=U64,"saved endpoint additions fit u64");
   requireOK(admitted===(d<MAX),"strict endpoint equivalence");
   deadlineRows.push({origin:a.toString(),delta:t.toString(),deadline:d.toString(),minimum_limit:l.toString(),admitted});
  }
 }
 requireOK(deadlineRows.length===42,"complete finite deadline inventory");same(deadlineRows,math.deadline_cases,"every saved exact deadline endpoint");
 requireOK(abi.observable_deadline.largest_origin_for_1215_delta_with_any_admitted_limit===(MAX-1215n-1n).toString(),"strict largest origin bound");
 same(abi.observable_deadline.examples,[{origin:"0",required_delta:"649",minimum_limit:"650"},{origin:"0",required_delta:"1215",minimum_limit:"1216"}],"strict minimum-limit examples");
 requireOK(math.counter_budget_reset_or_extension===false&&math.hardware_liveness_or_scheduling_claim===false,"no counter extension or device liveness");
 requireOK(math.terminal_rule==="E==L is phase3; unchanged f13 needs phase2. Only E<L may be a successful sample.","saved terminal exclusivity");
 requireOK(math.independent_counter_rule==="Each counter can reach 1048576 after its last admitted increment; later admission fails.","saved independent counter bound");
 requireOK(math.universal_arithmetic_argument.length===6,"six preserved arithmetic statements");
 summaries.integer_data={saved_capacity_rows:512,capacity_table_sha256:math.capacity_table_sha256,capacity_slot_pairs:totalSlots,representative_epoch_pairs:totalRepresentatives,representative_count_exceptions:exceptions,retained_window_checks:1536,deadline_cases:deadlineRows,source_write_subintervals:56,geometry_and_sample_hashes_authenticated_not_recomputed:true,original_campaigns_rerun:false,arithmetic_arguments:math.universal_arithmetic_argument};
 done("complete saved finite-data accounting and exact endpoints",{capacity_rows:512,slot_total:131328,representative_total:7158,retained_windows:1536,deadline_rows:42});
 const refused=[
 ["third phi missing","typed complete phi edge"],
 ["active equality allowed","source operation clock_admit.v60"],
 ["wrong divisor","source operation clock_record.completed_turns"],
 ["previous epoch replaced by slot","source operation clock_record.v10"],
 ["linear record address","source operation clock_record.v5"],
 ["wrong limit offset","source operation clock_admit.epoch_limit_at"],
 ["terminal left active","source operation clock_interrupt.v54"],
 ["frame overrun","source operation clock_record.v33"],
 ["u64 literal overflow","literal fits declared width"],
 ["narrow slot","unsigned scalar arithmetic"],
 ["trap effect absent","callee effects contained"],
 ["old shared magic","source operation clock_admit.v24"]
 ];
 requireOK(report.negative_controls.length===12,"twelve original refusal records");
 for(let i=0;i<12;i++){
  const row=report.negative_controls[i];keys(row,["name","refusal","mutation_sha256","did_not_depend_on_whole_source_hash_mismatch"],"saved refusal fields");
  same([row.name,row.refusal],refused[i],"saved finite control name/refusal");
  requireOK(/^[0-9a-f]{64}$/.test(row.mutation_sha256)&&row.did_not_depend_on_whole_source_hash_mismatch===true,"saved finite control identity/result");
  requireOK(raw.checker.includes(JSON.stringify(row.name)),"saved control declared in frozen author text");
 }
 const q=report.qualification;
 same(q,{saved_source_and_integer_data_only:true,complete_modified_functions:4,inherited_complete_functions:24,device_opcodes_checked_only_as_source_type_annotations:true,hardware_operation_semantics:false,HIA_interpretations:0,compiler_calls:0,old_module_or_test_calls:0,native_calls:0,device_calls:0,guest_calls:0,current_default_or_fixture_changed:false,concurrent_ring_reader_protocol:false,elapsed_view_expanded:false,whole_kernel_or_Linux_acceptance:"HOLD"},"entire actual qualification stays finite/source-only");
 same(ready.qualification,q,"actual READY identical qualification");
 requireOK(report.requires_successful_external_terminal_and_complete_streams===true,"report needs external terminal and complete streams");
 same(ready.observation,{status:report.status,complete_functions:28,changed_functions:4,unchanged_functions:24,typed_calls:189,changed_phi_edges:35,capacity_slot_pairs:131328,representative_epoch_pairs:7158,retained_window_checks:1536,deadline_cases:42,local_refusal_controls:12,author_complete_afterreads:12,outer_complete_before_after_files:17,outer_data:13,outer_hosts_read_as_data:4},"complete actual READY summary");
 requireOK(original.scope.new_static_checker_calls===1&&original.scope.new_author_refusal_controls===12&&original.scope.node_syntax_checks===0,"original actual dispatch scope");
 for(const k of ["HIA_interpretations","HIA_compiler_calls","old_method_calls","native_calls","device_calls","guest_calls","ref_writes"])requireOK(original.scope[k]===0,"original excluded operation "+k);
 requireOK(original.scope.hardware_semantics_or_runtime_qualification===false,"no original runtime qualification");
 summaries.saved_negative_controls=report.negative_controls;
 done("original refusal records and explicit nonpromotion",{saved_refusals:12,new_refusal_executions:0,qualification:q});
 const after=[];
 for(const p of PINS){const got=identity(raw[p.role]);same(got,trio(p),p.role+" complete raw postread");after.push({role:p.role,...got});tick();}
 same(before,after,"twenty-five complete before/after text buffers");
 const result={
  schema:"heptakernel.rolling-clock-static-independent-saved-review.v1",
  status:"COMPLETE_ORIGINAL_STATIC_DATA_REVIEW_PASS",
  subject_report:id("report"),subject_original:id("original"),subject_READY:id("READY"),
  subject_method:id("checker"),subject_recipe:id("recipe"),subject_gate:id("gate"),
  complete_fixed_inputs_before:before,complete_fixed_inputs_after:after,
  input_count:25,input_bytes:total,all_complete_postreads_equal:true,
  stages:checks,relations:summaries,
  precision:{input_JSON_duplicate_keys_rejected:true,unsafe_integer_tokens_preserved:true,
   metadata_decimal_tokens_preserved:true,stat_fields_exact_decimal_strings:true,arithmetic:"BigInt"},
  scope:{new_independent_saved_reviewer_calls:1,author_checker_calls:0,author_refusal_controls_calls:0,
   original_source_integer_campaigns_replayed:0,old_methods_calls:0,HIA_interpretations:0,compiler_calls:0,
   target_calls:0,device_calls:0,guest_calls:0,OS_processes:0,filesystem_operations:0,refs_written:0},
  limitations:[
   "The original successful terminal and all complete saved receipts are reconciled; this does not establish custody outside the saved evidence.",
   "Complete source functions, calls and changed phi records are byte/text relationships. Device opcode semantics and compiler acceptance are not proved.",
   "512 saved capacity rows, their complete table digest, declared sample-label counts and 42 saved endpoints are checked. Original per-slot, Euclidean-sample and retained-window campaigns and refusal controls are not repeated.",
   "The source still needs normal privileged operations, exclusive ownership and complete physical nonaliasing; IF-clear does not prove SMP safety.",
   "An actual successful read requires E<L. L equal to a requested deadline is insufficient; one-million-read bounds and other independent refusals remain.",
   "No default caller integration, native/device/guest observation, concurrent reader protocol or whole-kernel/Linux qualification is inferred."
  ]
 };
 requireOK(JSON.stringify(result).length<=524288,"bounded complete independent result");
 return result;
}
return Object.freeze({reviewSaved});
