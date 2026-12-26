function reviewSelectedFrameDriverIndependent(T,I){
 "use strict";
 const checks=[],need=(v,n)=>{if(!v)throw Error("selected-frame-driver-peer: "+n);checks.push(n);};
 const same=(a,b)=>I.canonical(a)===I.canonical(b),tri=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
 const final=JSON.parse(T.final),contract=final.driver_contract,driver=T.driver,abi=JSON.parse(T.abi),fixture=JSON.parse(T.fixture);
 const pin=(text,id,n)=>need(same(tri(I.identity(text)),tri(id)),n);
 const six=Object.fromEntries(["driver","hia","fixture","abi","parent_driver","vm"].map(r=>[r,T[r]]));
 for(const [r,id]of Object.entries(contract.replay_inputs))pin(T[r],id,"complete independent source input "+r);
 need(I.gitBlob(T.final)==="2f1b88ceb4b5c79ce8dfa70a3465f065434f7652","exact reviewed candidate aggregate");
 const author=eval(contract.static_checker_source)(six,I);
 need(same(author,contract.expected_static_result)&&author.checks===57,"all 57 original author's finite text checks and complete result preserved");
 need(final.status==="SOURCE_ONLY_NOT_EXECUTED"&&!contract.invocation_created&&!contract.source_process_started,"candidate and process state remain unexecuted");
 need(driver.endsWith("\n")&&!driver.includes("\r")&&!driver.includes("\t")&&Array.from(driver).every(c=>c.charCodeAt(0)<128),"complete LF ASCII Python source with no tabs");
 function lexical(text){
  let out="",quote=null,triple=false,comment=false,escaped=false,stack=[],strings=0,lines=1;
  const close={")":"(","]":"[","}":"{"};
  for(let i=0;i<text.length;i++){
   const c=text[i];if(c==="\n")lines++;
   if(comment){if(c==="\n"){comment=false;out+="\n";}else out+=" ";continue;}
   if(quote){
    if(escaped){escaped=false;out+=c==="\n"?"\n":" ";continue;}
    if(c==="\\"){escaped=true;out+=" ";continue;}
    if(c===quote&&(!triple||text.slice(i,i+3)===quote.repeat(3))){const n=triple?3:1;out+=" ".repeat(n);i+=n-1;quote=null;triple=false;continue;}
    if(c==="\n"&&!triple)throw Error("unescaped physical newline in a short Python literal");
    out+=c==="\n"?"\n":" ";continue;
   }
   if(c==="#"){comment=true;out+=" ";continue;}
   if(c==="'"||c==='"'){quote=c;triple=text.slice(i,i+3)===c.repeat(3);const n=triple?3:1;out+=" ".repeat(n);i+=n-1;strings++;continue;}
   if("([{".includes(c))stack.push(c);
   if(")]}".includes(c)){if(stack.pop()!==close[c])throw Error("unbalanced Python lexical delimiter");}
   out+=c;
  }
  if(quote||stack.length||escaped)throw Error("unfinished Python lexical state");
  return{stripped:out,strings,lines};
 }
 const lex=lexical(driver);
 need(lex.lines===595&&lex.strings>100,"whole driver lexical delimiters and strings inspected; not a Python AST run");
 const imports=driver.split("\n").filter(x=>/^(import |from )/.test(x));
 need(same(imports,["import contextlib","import copy","import hashlib","import importlib.util","import io","import json","import os","from pathlib import Path","import re","import stat","import sys","import traceback","import unittest"]),"only the exact ordinary standard-library imports");
 need(!/\b(?:subprocess|ctypes|socket|Popen|__import__|eval|system|execv|spawn|fork|mmap)\b/.test(lex.stripped),"no subprocess, native loader, network, or alternate execution call in code tokens");
 need((lex.stripped.match(/\bexec\s*\(/g)||[]).length===1&&(lex.stripped.match(/\bcompile\s*\(/g)||[]).length===1,"one explicit ordinary pinned-Python compile/exec pair");
 need(driver.includes('exec(compile(raw["vm"], str(input_dir / MATERIAL["vm"]["basename"]), "exec",\n                     dont_inherit=True), vm.__dict__)'),"executed interpreter bytes are the exact already checked raw bytes");
 need(!/exec_module|spec_from_file_location|__pycache__|source_from_cache/.test(lex.stripped),"no path or cache second execution of the VM");
 need(!/__file__|sys\.modules|dataclass|pickle/.test(T.vm),"fixed VM has no module-registration, own-file, dataclass, or pickle dependency");
 need(driver.includes('module_spec = importlib.util.spec_from_loader("aggregate_selected_frame_source_vm", loader=None)')&&driver.includes("vm = importlib.util.module_from_spec(module_spec)"),"ordinary isolated module namespace is explicitly constructed");
 function body(text,name){const start=text.indexOf("\ndef "+name+"(")+1;need(start>0,"whole function start "+name);const end=text.indexOf("\ndef ",start+1);need(end>start,"whole function end "+name);return text.slice(start,end).trimEnd()+"\n";}
 const utilities=["require","canonical","unique_json","identity","stat_fields","exact_read","counter_delta","append_record","snapshot_backings","new_text","new_json","decode_hex"];
 const wholeUtilities={};for(const n of utilities){const a=body(T.parent_driver,n),b=body(driver,n);need(a===b,"complete actual parent utility unchanged "+n);wholeUtilities[n]=I.identity(b);}
 const material=JSON.parse(driver.match(/\nMATERIAL = (\{[\s\S]*?\n\})\n/)[1]);
 need(same(Object.keys(material),["subject","vm","fixture","abi"]),"exact four functional input roles");
 for(const [r,t]of Object.entries({subject:T.hia,vm:T.vm,fixture:T.fixture,abi:T.abi})){
  pin(t,material[r],"full driver input pin "+r);
  need(/^[A-Za-z0-9_.-]+$/.test(material[r].basename)&&!material[r].basename.includes(".."),"fixed non-traversing input basename "+r);
 }
 const exact=body(driver,"exact_read"),stat=body(driver,"stat_fields"),main=body(driver,"main");
 need(exact.includes("stat.S_ISREG(before.st_mode) and before.st_nlink == 1")&&exact.includes("stat.S_IMODE(before.st_mode) == 0o600"),"inputs are ordinary single-link 0600 files");
 need(exact.indexOf("path.lstat()")<exact.indexOf('path.open("rb")')&&exact.indexOf("os.fstat(handle.fileno())")<exact.indexOf("raw = handle.read()"),"input path/descriptor check precedes whole read");
 need(exact.includes("stat_fields(before) == stat_fields(descriptor_after) == stat_fields(after)")&&exact.includes('("bytes", "sha256", "git_blob")'),"all complete input hashes and full before/fd/after metadata compared");
 for(const field of ["st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode","st_nlink"])need(stat.includes(field),"whole Python integer metadata field "+field);
 need(main.includes('require(len(argv) == 2, "usage: driver.py INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY")')&&main.includes("input_dir.is_absolute()")&&main.includes("output.is_absolute()"),"exact two-argument absolute-path interface");
 need(main.includes("output.name == BASE_NAME")&&main.includes("not output.exists() and not output.is_symlink()")&&main.includes("output.parent.is_dir() and not output.parent.is_symlink()"),"fresh fixed output basename and checked parent");
 need(main.includes("os.umask(0o077)")&&main.includes("output.mkdir(mode=0o700, parents=False, exist_ok=False)"),"0700 create-only output directory and 0600 output files");
 need(!/\.(?:write_text|write_bytes|unlink|rmdir|rename|replace)\s*\(/.test(lex.stripped)&&!/\b(?:remove|rmtree)\s*\(/.test(lex.stripped),"no output overwrite, deletion, relocation, or cleanup");
 need(body(driver,"new_text").includes('path.open("x"')&&main.includes('.open("x", encoding="utf-8", newline="\\n")'),"all output writers are exclusive creates");
 need(main.indexOf('new_json(output / "inputs.json"')<main.indexOf('exec(compile(raw["vm"]'),"captured complete input identities are written before interpreter loading");
 need(main.includes('records["driver"] = self_record(Path(__file__))')&&body(driver,"self_record").includes("root dispatch must bind the frozen full driver"),"self body is captured and external dispatch binding remains explicit");
 need((driver.match(/vm\.run\(/g)||[]).length===1&&(driver.match(/vm\.parse\(/g)||[]).length===1&&driver.includes("result = vm.run(program, ENTRY, *roots)"),"one parse and only one new-gate invocation site");
 need(main.includes("signatures = dict(vm.SIGNATURES)")&&main.includes('signatures[ENTRY] = (("readbuf", "readbuf"), "u64", ("read", "trap"))')&&main.includes('signatures["asr_frame_equal"] = (("readbuf", "readbuf", "u64"), "bool", ("read", "trap"))'),"only two explicit signature additions to an isolated copied contract");
 need(main.includes("exports = tuple(vm.EXPORTS) + (ENTRY,)")&&main.includes("vm.parse(source, signatures=signatures, exports=exports)"),"new complete export/signature contract passed explicitly");
 need(!/vm\.(?:SIGNATURES|EXPORTS|SOURCE_BOUNDS|INSTRUCTION_FUEL|BLOCK_FUEL)\s*=(?!=)/.test(lex.stripped),"original interpreter globals and limits are not modified");
 need(T.vm.includes("def parse(source, signatures=None, exports=None):")&&T.vm.includes("signatures = SIGNATURES if signatures is None else signatures")&&T.vm.includes("exports = EXPORTS if exports is None else exports"),"unchanged VM actually supports these explicit contract parameters");
 need(T.vm.includes('require(type(signatures) is dict and 0 < len(signatures) <= SOURCE_BOUNDS["functions"]')&&T.vm.includes('name in signatures and name not in functions')&&T.vm.includes("tuple(functions) == tuple(signatures)"),"explicit VM contract remains bounded and exact");
 need(main.includes("vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192")&&main.includes('"active_frames": 4')&&main.includes('"instructions_per_block": 64')&&main.includes('"physical_parameters": 16'),"unchanged fixed fuel, frame, block-line and parameter limits");
 need(abi.new_export.name==="native_task_aggregate_selected_frame_v1"&&same(abi.new_export.parameters,["readbuf","readbuf"])&&abi.new_export.result==="u64"&&abi.new_export.physical_words===4&&abi.new_export.effect_mask===10,"exact public ABI and effect");
 const declarations=[...T.hia.matchAll(/^fn ([A-Za-z0-9_]+)\(([^)]*)\) -> \(([^)]+)\) effects\(([^)]*)\) entry\(start\)$/gm)];
 need(declarations.length===26&&declarations[24][1]===abi.new_export.name&&declarations[25][1]==="asr_frame_equal","all original functions precede the two explicit additions");
 const functions=Object.fromEntries(declarations.map((m,n)=>[m[1],{parameters:m[2],effects:m[4],text:T.hia.slice(m.index,n+1<declarations.length?declarations[n+1].index:T.hia.length)}]));
 const reachable=new Set(),pending=[abi.new_export.name];
 while(pending.length){const name=pending.pop();if(reachable.has(name))continue;need(!!functions[name],"known gate dependency "+name);const f=functions[name];reachable.add(name);need(f.effects==="read,trap"&&!f.parameters.includes("mutbuf"),"readonly gate dependency "+name);need(!/buffer\.(?:store|copy_range|fill_range)\(/.test(f.text),"no write in gate dependency "+name);for(const m of f.text.matchAll(/= call\([^)]*\) \{"function":"([^"]+)"\}/g))pending.push(m[1]);}
 need(!reachable.has("native_task_aggregate_rearm_plan_v1")&&!reachable.has("tw_write"),"no plan-write or legacy campaign entry is reachable");
 need(T.hia.length<=131072&&T.hia.split("\n").length-1<=4096&&abi.bounds.actual_text_shape.max_instructions_per_block<=64&&abi.bounds.actual_text_shape.max_physical_words<=16,"actual fixed subject stays inside the unchanged component envelope");
 const gateBound=JSON.parse(driver.match(/GATE_BOUND = (\{[^\n]+\})/)[1]);
 need(same({...gateBound,active_frames:4},abi.bounds.new_gate_static_upper_bound)&&gateBound.instructions<=65536&&gateBound.blocks<=8192&&gateBound.stores===0,"driver's conservative static gate bound matches the frozen ABI");
 const hex=t=>{need(typeof t==="string"&&/^(?:[0-9a-f]{2})*$/.test(t),"complete immutable fixture hex");return Uint8Array.from(t.match(/../g)||[],x=>parseInt(x,16));};
 const hexString=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
 const census={cases:0,addresses:0,refusals:0,readonly_alias:0,stale_frame_prefix_cases:0},ids=new Set(),alignments=new Set();
 const rootsSummary=[];
 for(const row of fixture.cases){
  const ordinal=census.cases;need(row.ordinal===ordinal&&typeof row.id==="string"&&!ids.has(row.id),"original fixture ordinal/id "+ordinal);ids.add(row.id);
  const source=fixture.templates[row.template],roots={},original={};
  for(const name of ["authority","request"]){original[name]=hex(source[name+"_hex"]);const size=row.lengths[name];need(Number.isSafeInteger(size)&&size>=0&&size<=1961,"bounded fixture root "+ordinal+"/"+name);roots[name]=new Uint8Array(size);roots[name].set(original[name].subarray(0,size));}
  for(const e of row.edits){const a=hex(e.before_hex),b=hex(e.after_hex);need(["authority","request"].includes(e.root)&&Number.isSafeInteger(e.offset)&&e.offset>=0&&e.offset+b.length<=roots[e.root].length,"complete fixture edit interval "+ordinal);need(hexString(original[e.root].subarray(e.offset,e.offset+a.length))===e.before_hex,"original template edit preimage "+ordinal);roots[e.root].set(b,e.offset);}
  for(const name of ["authority","request"])need(same(tri(I.identity(roots[name])),tri(row.input_identity[name])),"entire effective fixture input "+ordinal+"/"+name);
  const returned=BigInt(row.expected.return_u64);need(returned>=0n&&returned<(1n<<64n)&&row.expected.stores===0&&row.expected.roots_unchanged===true,"full-u64 expected readonly outcome "+ordinal);
  need(["FRAME_ADDRESS","REFUSE"].includes(row.expected.kind),"fixed expected kind "+ordinal);
  if(row.expected.kind==="FRAME_ADDRESS")census.addresses++;else census.refusals++;
  if(row.expected.reason.startsWith("stale-frame-byte-")){const n=Number(row.expected.reason.split("-").pop());need(Number.isSafeInteger(n)&&n>=0&&n<160,"bounded exact frame prefix "+ordinal);census.stale_frame_prefix_cases++;}
  if(row.shared_backing){const off=row.shared_backing.request_authority_offset;need(Number.isSafeInteger(off)&&off>=0&&off+roots.request.length<=roots.authority.length&&hexString(roots.authority.subarray(off,off+roots.request.length))===hexString(roots.request),"complete readonly shared backing "+ordinal);const prefix=16+ordinal%8;need(prefix>=16&&prefix+roots.authority.length+17-(prefix+off)-roots.request.length>=17,"complete aliased suffix guard "+ordinal);census.readonly_alias++;}
  alignments.add(ordinal%8);
  rootsSummary.push({ordinal,authority_bytes:roots.authority.length,request_bytes:roots.request.length,kind:row.expected.kind,return_u64:row.expected.return_u64,readonly_alias:!!row.shared_backing});
  census.cases++;
 }
 need(same(census,{cases:462,addresses:45,refusals:417,readonly_alias:2,stale_frame_prefix_cases:320}),"all fixed data materialization and outcome counts, without running the subject");
 need(alignments.size===8,"ordinary guard alignment formula covers all eight residues across the fixed corpus");
 need(T.vm.includes('def __init__(self, backing, offset=0, length=None, readonly=False):')&&T.vm.includes('not overlap or (typ == "readbuf" and other_typ == "readbuf")')&&main.includes("readonly=True"),"actual unchanged VM supports the explicit readonly shared views");
 const observed=main.indexOf('append_record(handles["observations"], envelope)'),decide=main.indexOf("check = observe(program, reachable, case, record)");
 need(observed>0&&decide>observed&&main.indexOf('record["failure_context_returned"] = False')<observed&&main.includes('"traceback": traceback.format_exc()'),"full returned or exceptional record is appended before observer decisions");
 need(main.includes('append_record(handles["checks"], check)')&&main.includes('self.fail(canonical(check["error"]))')&&main.includes('finally:\n        for handle in handles.values():\n            handle.close()'),"observer failures retained and stream handles closed without retry");
 need(main.includes('outcome = unittest.TextTestRunner(stream=test_log, verbosity=2).run(')&&main.includes("contextlib.redirect_stdout(inner_stdout), contextlib.redirect_stderr(inner_stderr)"),"framework log, inner stdout and inner stderr remain distinct originals");
 need(main.includes('new_text(output / name, text)')&&main.includes('new_json(output / "report.json", report)')&&main.includes('"fatal_error": fatal'),"fatal status and full text outputs are retained create-only");
 need(main.includes('outcome.testsRun == 3 and len(attempts) == 462')&&main.includes('all(x["returned"] and x["observer_passed"] for x in attempts)')&&main.includes("len(negative_checks) == 8"),"PASS requires complete successful finite call and observer campaign");
 need((driver.match(/^            def test_/gm)||[]).length===3,"exactly three ordinary SOURCE methods");
 need(driver.includes('for kind in ("return", "store", "load-byte", "guard", "instruction-charge",\n                             "loan-end", "root-length", "block-charge"):')&&driver.includes("altered = copy.deepcopy(original)")&&driver.includes("observe(program, reachable, case, altered)"),"eight pure record-corruption controls, no extra VM call");
 for(const text of ['result["stores"] == []','before == after','tuple(event) == ("load", root, offset, byte)','frame_loads == wanted_frame','[tuple(x) for x in result["loan_events"]] == wanted_loans','"all original global counter deltas"'])need(driver.includes(text),"exact observer contract "+text);
 for(const key of ["physical_origin_attested","hardware_tls_installed","native_or_guest_qualification","default_runtime_integrated"])need(driver.includes('"'+key+'": False'),"explicitly unclaimed physical/native integration "+key);
 need(driver.includes("Ordering across separate memory/loan lists and complete preflight source-load order are not independently reconstructed."),"observer ordering limits stated accurately");
 need(same(contract.output_names,["inputs.json","observations.jsonl","checks.jsonl","unittest.stdout.txt","unittest.stderr.txt","unittest.log","report.json"]),"seven exact output names; no extra machine outputs");
 return{schema:"heptakernel.selected-frame-source-driver.independent-contract-review.v1",status:"STATIC_CONTRACT_PASS_EXECUTION_PENDING",checks:checks.length,check_names:checks,original_author_replay:{checks:57,complete_result_equal:true},inputs:Object.fromEntries(Object.entries(T).map(([r,t])=>[r,I.identity(t)])),whole_parent_utilities:wholeUtilities,lexical_review:{balanced:true,lines:lex.lines,string_literals:lex.strings,Python_parser_executed:false},gate_reachable_functions:Array.from(reachable).sort(),fixed_input_materialization:census,materialized_case_summary_identity:I.identity(I.canonical(rootsSummary)),output_names:contract.output_names,interface:{argv:contract.arguments,functional_inputs:4,driver_self_capture:1,mode:384,new_directory_mode:448,subject_calls:462,tests:3,observer_negative_controls:8},resources:{instruction_fuel:65536,block_fuel:8192,active_frames:4,parameters:16,public_parameters_limit:6,new_public_physical_words:4,block_lines:64,component_bytes:131072,component_lines:4096,process_request_present:false,process_timeout_memory_CPU_env_validation:"Pending a separately frozen ordinary Python request; this driver does not claim to enforce the external process resource request."},scope:"Independent complete-source contract review and exact finite fixture materialization only. No Python syntax parser, source interpreter, HIA execution, compiler, native/guest or H call. Core algorithm correctness and physical owner provenance are not requalified by this review.",concrete_blockers:[],execution:{H:0,process:0,Python:0,VM:0,HIA:0,compiler:0,native:0,guest:0,main:0}};
}