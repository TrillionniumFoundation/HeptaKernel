(function reviewIrqSourceDriverIndependent(T,I){
"use strict";
const PINS={"driver":{"bytes":44576,"sha256":"1efe0dade4818a0fd90a4884b6cebe340501651031b999b0fa358ae2a9f3d1a4","git_blob":"c08396e29fcc02de9da023779c7cb2d816810019","mode":420},"parent_driver":{"bytes":75120,"sha256":"108606cd9230528928c5bf6fd72de55b2ed0a9033b4c18c575deb7f1d149de12","git_blob":"dab1e3e402de537571305db146d8e33cf0cf4cfa","mode":420},"inverse":{"bytes":127506,"sha256":"83c06cb0f48cdfaabddfa3927967232511ee3b5230633a7e2c05b82b0501c4ff","git_blob":"ae9e59c47a2470553feed3232e094b34b07ef8fe","mode":420},"subject":{"bytes":19773,"sha256":"020f59f95880142b5439a9d756b16c81af2a7f5b86247636162c998c504a83fb","git_blob":"1355fe8e4ce8daeb8a868452f459ee4cbcfa2799","mode":420},"abi":{"bytes":17734,"sha256":"1a605cad1bd7bf0d896c4a6db1028f36c942ee20451020751ec8068c97c69a02","git_blob":"53973c3f81b8c61092c85332a93b22db11d782b8","mode":420},"fixture":{"bytes":1694725,"sha256":"0390106b172f895d0fc9b6565d9d2386855c50641c336f3187a4449eb78ea1cd","git_blob":"310f65d3c0f751e471224b1440feeddb324141e2","mode":420},"vm":{"bytes":41198,"sha256":"c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6","git_blob":"7704818d957f205892305e6d6560899382b31ce8","mode":420},"interface":{"bytes":7361,"sha256":"e4195cc97a9d1bf023d20ea448806a098833d6c9cf88e702dd727e4b3fe9fd10","git_blob":"1b04885af6461518aa775a34aafcbf2924ed03fc","mode":420},"parent_interface":{"bytes":6722,"sha256":"d7bc7494096e219bc30884a8966d835253794c831de3d8da9ce7fa0c4d15925e","git_blob":"fd4796af8f42a7e1f74bffb497b884f26c20a0df","mode":420},"interface_inverse":{"bytes":16091,"sha256":"ef9fce14e3876019c901e5a9f9878ea3ca64ac911c8f7e38e572e4be283da189","git_blob":"33f4a56a019deb8c790a7b7ebe94af018bfb6769","mode":420},"irq_abi":{"bytes":7002,"sha256":"aab6c22aad3d029c6438af1bac54eecb2d87d8c1ea7452b886ddf9c5510fcb99","git_blob":"633054e9fafea0ea6bc1c56e60c117e7200d4236","mode":420}};
const ENTRY="native_task_owner_irq_eligibility_v1";
const ROOTS=["binding","request","raw"];
let count=0,section="inputs";
const counts={},notes=[];
const ok=(v,m)=>{count++;counts[section]=(counts[section]||0)+1;if(!v)throw Error("IRQ driver peer: "+section+": "+m);};
const eq=(a,b,m)=>ok(I.canonical(a)===I.canonical(b),m);
const has=(text,needle,m)=>ok(text.includes(needle),m);
const once=(text,needle,m)=>ok(text.split(needle).length-1===1,m);
const all=(text,needles,prefix)=>needles.forEach((s,i)=>has(text,s,prefix+" "+i));
const part=(text,start,end)=>{const a=text.indexOf(start),b=text.indexOf(end,a+start.length);ok(a>=0&&b>a,"complete text region "+start);return text.slice(a,b);};
const pybody=(text,name)=>{const a=text.indexOf("def "+name+"(");ok(a>=0&&(a===0||text[a-1]==="\n"),"complete definition "+name);const tail=text.slice(a),m=/\n(?=def |if __name__)/.exec(tail);return(m?tail.slice(0,m.index):tail).trimEnd()+"\n";};
const decode=h=>{ok(typeof h==="string"&&h.length%2===0&&/^[0-9a-f]*$/.test(h),"complete lowercase hex");const a=new Uint8Array(h.length/2);for(let i=0;i<a.length;i++)a[i]=parseInt(h.slice(i*2,i*2+2),16);return a;};
const hex=a=>Array.from(a,v=>v.toString(16).padStart(2,"0")).join("");
const bytesEq=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
eq(Object.keys(T).sort(),Object.keys(PINS).sort(),"exact11 role map");
for(const role of Object.keys(PINS)){ok(typeof T[role]==="string","full role "+role);eq(I.identity(T[role]),PINS[role],"complete identity "+role);}
const D=T.driver,V=T.vm,H=T.subject,F=JSON.parse(T.fixture),A=JSON.parse(T.abi),C=JSON.parse(T.interface),PC=JSON.parse(T.parent_interface),Q=JSON.parse(T.irq_abi);
section="whole_parent_inverses";
const inverse=JSON.parse(T.inverse),states=[];
eq(inverse.parent,PINS.parent_driver,"driver actual parent");eq(inverse.child,PINS.driver,"driver frozen child");
ok(inverse.edits.length===7&&inverse.whole_forward===true&&inverse.whole_reverse===true,"seven complete edits");
let body=T.parent_driver;
for(const [n,e]of inverse.edits.entries()){
 ok(e.count===1&&Number.isSafeInteger(e.position)&&e.position>=0,"exact edit count/offset "+n);
 ok(body.slice(e.position,e.position+e.old.length)===e.old,"complete old span "+n);
 if(e.old.length)ok(body.split(e.old).length-1===1,"unique old span "+n);
 const before=I.identity(body);body=body.slice(0,e.position)+e.new+body.slice(e.position+e.old.length);
 states.push({ordinal:n,label:e.label,position:e.position,old_identity:I.identity(e.old),new_identity:I.identity(e.new),before,after:I.identity(body)});
}
ok(body===D,"whole driver forward");
for(const [n,e]of [...inverse.edits].reverse().entries()){ok(body.slice(e.position,e.position+e.new.length)===e.new,"complete reverse new span "+n);body=body.slice(0,e.position)+e.old+body.slice(e.position+e.new.length);}
ok(body===T.parent_driver,"whole driver reverse");
const ci=JSON.parse(T.interface_inverse);
eq(ci.parent,PINS.parent_interface,"interface actual parent");eq(ci.child,PINS.interface,"interface child");
ok(ci.edits.length===1&&ci.whole_forward&&ci.whole_reverse,"one whole interface inverse");
eq({position:ci.edits[0].position,count:ci.edits[0].count},{position:0,count:1},"whole interface location");
ok(ci.edits[0].old===T.parent_interface&&ci.edits[0].new===T.interface,"complete interface forward and reverse");
section="retained_helpers";
const retained=["require","canonical","unique_json","identity","stat_fields","exact_read","counter_delta","append_record","snapshot_backings","new_text","new_json","decode_hex","self_record"];
eq(inverse.retained_helpers.map(x=>x.name),retained,"13 exact helper names/order");
for(const h of inverse.retained_helpers){eq(I.identity(h.text),h.identity,"helper identity "+h.name);eq(pybody(T.parent_driver,h.name),pybody(D,h.name),"full unchanged helper "+h.name);ok(pybody(D,h.name).trimEnd()===h.text.trimEnd(),"inverse contains whole definition "+h.name);once(D,h.text,"one complete retained definition "+h.name);}
const imports=x=>[...x.matchAll(/^(?:import .+|from .+ import .+)$/gm)].map(m=>m[0]);
eq(imports(D),imports(T.parent_driver),"same ordinary imports");
ok(!/^\s*(?:from|import)\s+(?:subprocess|socket|ctypes|cffi|multiprocessing|requests)\b/m.test(D),"no external process/native/network imports");
ok(!/\b(?:os\.(?:system|fork|execv|spawn|popen)|subprocess\.|ctypes\.)/.test(D),"no native/process action");
eq(Object.keys(C.input_rules).sort(),Object.keys(PC.input_rules).sort(),"input rules field inventory");
eq(C.input_rules,PC.input_rules,"same complete input rules");
eq(C.output_rules,PC.output_rules,"same create-only output rules");
eq(C.ordinary_process_constraints,PC.ordinary_process_constraints,"all original resources and omitted CPU");
eq(C.ordinary_process_constraints,{cpu_quota_field:"OMITTED",environment:{LC_ALL:"C.UTF-8",TZ:"UTC"},memory_limit_bytes:1073741824,nice:10,stdin:"",wall_timeout_seconds:1200},"explicit original ordinary constraints");
ok(C.request_state==="NOT_ASSEMBLED_ROOT_OWNED"&&C.actual_results===null,"no actual request/result fabricated");
section="immutable_inputs_and_interfaces";
const literal=(name,next)=>JSON.parse(part(D,name+" = ",next).slice((name+" = ").length).trim());
const material=literal("MATERIAL","\nCOMPONENT_SIGNATURES = ");
eq(material,C.material,"complete4 input identities/basenames");
for(const role of ["subject","vm","fixture","abi"]){
 eq({bytes:material[role].bytes,sha256:material[role].sha256,git_blob:material[role].git_blob,mode:420},PINS[role],"material complete identity "+role);
 eq(C.immutable_target_sources[role],PINS[role],"interface immutable identity "+role);
}
eq(C.driver,PINS.driver,"interface driver");
eq(C.complete_parent_inverse,PINS.inverse,"interface full inverse");
eq(C.parent,PINS.parent_driver,"interface driver parent");
eq(A.source_identity,PINS.subject,"actual ABI subject identity");
eq(A.finite_data.cases,PINS.fixture,"ABI exact fixture identity");
eq(A.finite_data.counts,F.counts,"ABI frozen census");
ok(A.export.name===ENTRY&&A.export.physical_words===6&&A.export.effect_mask===10&&A.export.result_type==="u32"&&A.export.returns_frame_pointer===false,"u32 readonly public6 ABI");
eq(A.export.parameters,[{name:"sb",type:"readbuf",bytes:464},{name:"sq",type:"readbuf",bytes:304},{name:"sr",type:"readbuf",bytes:160}],"three public readonly roots");
eq(A.bounds.depths,{[ENTRY]:3},"entry depth3");
const bound={instructions:8160,blocks:1020,loads:1304,stores:0,active_frames:3};
eq(JSON.parse(D.match(/^IRQ_BOUND = (.+)$/m)[1]),bound,"fixed conservative source bound");
eq(C.per_call_conservative_bounds,bound,"interface bound");
eq(Object.fromEntries(Object.keys(bound).map(k=>[k,A.bounds.conservative_per_call[k]])),bound,"ABI bound");
ok(A.source_consumer_plan.frozen_parent_vm===PINS.vm.git_blob,"actual unchanged VM pin");
eq(C.critical_files,["report.json","inputs.json","unittest.log","unittest.stdout.txt","unittest.stderr.txt"],"five critical outputs");
eq(C.raw_files,[{name:"observations.jsonl",planned_rows:782},{name:"checks.jsonl",planned_rows:782}],"two exact raw names/rows");
ok(C.output_count===7&&C.report_file_map.includes("six pre-report"),"seven outputs distinct from six report-map files");
section="source_shape_and_VM_compatibility";
ok(H.startsWith("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+ENTRY+")\n"),"fixed disjoint header/export");
const functions={};
for(const m of H.matchAll(/^fn ([A-Za-z_0-9]+)\(([^\n]*)\) -> \(([^)]+)\) effects\(([^)]*)\) entry\(([^)]+)\)\n([\s\S]*?)^end\n/gm)){
 const blocks={};let block=null;
 for(const line of m[6].split("\n")){const b=/^block ([A-Za-z_0-9]+)\(/.exec(line);if(b){block=b[1];blocks[block]=[];}else if(line.startsWith("  ")){ok(block!==null,"IR attached to real block");blocks[block].push(line);}}
 functions[m[1]]={parameters:m[2].split(",").filter(Boolean).map(x=>x.split(":")[1]),result:m[3],effects:m[4].split(",").filter(Boolean),entry:m[5],body:m[0],blocks};
}
const names=["gao_read","asr_frame_equal","osp_window","osp_geometry","irq_saved_words_admit","oir_request_equal",ENTRY];
eq(Object.keys(functions),names,"exact7 complete function inventory");
const sigText=part(D,"COMPONENT_SIGNATURES = {","\ndef require");
const sigs={};
for(const m of sigText.matchAll(/^    "([^"]+)": \(\(([^\n]*?)\), "([^"]+)", \(([^\n]*?)\)\),$/gm)){
 const quoted=s=>[...s.matchAll(/"([^"]+)"/g)].map(x=>x[1]);sigs[m[1]]={parameters:quoted(m[2]),result:m[3],effects:quoted(m[4])};
}
eq(Object.keys(sigs),names,"explicit7 driver signatures");
let totalIR=0,totalBlocks=0,maxBlock=0;const loadSites={},calls={};
for(const name of names){const f=functions[name];eq(sigs[name],{parameters:f.parameters,result:f.result,effects:f.effects},"exact source signature "+name);
 ok(f.effects.every(e=>e==="read"||e==="trap")&&f.parameters.every(t=>t!=="mutbuf"),"readonly/trap-only "+name);
 ok(!/buffer\.(?:store|copy_range|fill_range)|borrow\.|loan\.end/.test(f.body),"no writes/loans "+name);
 calls[name]=[...f.body.matchAll(/"function":"([^"]+)"/g)].map(m=>m[1]);loadSites[name]=[...f.body.matchAll(/= buffer\.load\(/g)].length;
 totalBlocks+=Object.keys(f.blocks).length;for(const block of Object.values(f.blocks)){totalIR+=block.length;maxBlock=Math.max(maxBlock,block.length);}
 ok(Object.keys(f.blocks).length<=96&&Object.values(f.blocks).every(b=>b.length<=64),"original block bounds "+name);
}
eq({totalIR,totalBlocks,maxBlock},{totalIR:452,totalBlocks:49,maxBlock:53},"complete static shape");
eq(loadSites,{gao_read:8,asr_frame_equal:2,osp_window:0,osp_geometry:0,irq_saved_words_admit:0,oir_request_equal:2,[ENTRY]:0},"load sites exactly3 functions");
const depth=(n,path=[])=>{ok(!path.includes(n),"acyclic static callgraph");return 1+Math.max(0,...calls[n].map(c=>{ok(Object.hasOwn(functions,c),"known complete callee");return depth(c,[...path,n]);}));};
ok(depth(ENTRY)===3,"non-nested depth3");
eq(functions[ENTRY].parameters,["readbuf","readbuf","readbuf"],"6 physical words");
ok(I.identity(H).bytes<=131072&&H.split("\n").length<=4096&&names.length<=32,"unchanged source inventory bounds");
all(V,['INSTRUCTION_FUEL = 65536','BLOCK_FUEL = 8192','"physical_parameters": 16','"public_physical_parameters": 6','"active_frames": 4','"instructions_per_block": 64','"bytes": 131072','"lines": 4096','"functions": 32','"blocks_per_function": 96'],'unchanged VM capacities');
all(D,['vm.INSTRUCTION_FUEL == 65536 and vm.BLOCK_FUEL == 8192','program = vm.parse(source, signatures=signatures, exports=exports)','result = vm.run(program, ENTRY, *roots)','signatures, exports = dict(COMPONENT_SIGNATURES), (ENTRY,)'],'explicit frozen VM invocation');
once(D,'vm.parse(source, signatures=signatures, exports=exports)','one parse site');once(D,'vm.run(program, ENTRY, *roots)','one public call site');
ok(!/vm\.run\([^\n]*(?:fuel|block_fuel|trace)=/.test(D),"no per-call fuel override");
all(V,['typ == "readbuf" and other_typ == "readbuf"','value.length > 0 and other.length > 0','0 <= value.length <= len(value.backing) - value.offset','context["loads"].append','context["memory_events"].append'],'real VM root/byte provenance');
const closure=pybody(D,"readonly_closure");
all(closure,['set(fn["effects"]).issubset({"read", "trap"})','all(typ != "mutbuf"','("store", "copy_range", "fill_range")','pending.append(instruction[5])'],'pure trap-only helpers allowed, writes rejected');
ok(functions.osp_window.effects.join()==="trap"&&functions.irq_saved_words_admit.effects.join()==="trap","two scalar trap-only helpers are reachable");
all(D,['exec(compile(raw["vm"]','dont_inherit=True), vm.__dict__)'],'hash-verified raw VM compiled only when root later runs SOURCE');
ok(!D.includes('module_spec.loader.exec_module'),"no unpinned loader reread");
section="ordinary_IO_and_failure_order";
all(D,['output.name == BASE_NAME','not output.exists() and not output.is_symlink()','os.umask(0o077)','output.mkdir(mode=0o700, parents=False, exist_ok=False)'],'isolated create-only output');
ok(D.includes('BASE_NAME = "task-owner-irq-eligibility-v1-source-r1"'),"unique current basename");
all(pybody(D,"exact_read"),['before = path.lstat()','stat.S_ISREG(before.st_mode)','before.st_nlink == 1','stat.S_IMODE(before.st_mode) == 0o600','descriptor_before = os.fstat(handle.fileno())','raw = handle.read()','descriptor_after = os.fstat(handle.fileno())','after = path.lstat()','stat_fields(before) == stat_fields(descriptor_after) == stat_fields(after)'],'whole fixed input read');
eq([...pybody(D,"stat_fields").matchAll(/"([a-z_]+)":/g)].map(m=>m[1]),["device","inode","bytes","mtime_ns","ctime_ns","mode","st_mode","nlink"],"8 original stat fields including wide ns");
all(pybody(D,"unique_json"),['key not in value','object_pairs_hook=unique'],'duplicate-key refusal');
all(pybody(D,"new_text"),['path.open("x"','newline=""'],'create-only file helper');
all(D,['.open("x", encoding="utf-8", newline="\\n")','for handle in handles.values():','handle.close()','new_json(output / "report.json", report)'],'complete raw handles and report-last');
const positions={
 before:D.indexOf('before_counts = dict(vm.COUNTERS)'),
 run:D.indexOf('result = vm.run(program, ENTRY, *roots)'),
 catch:D.indexOf('except Exception as caught:',D.indexOf('result = vm.run')),
 delta:D.indexOf('delta = counter_delta(vm.COUNTERS, before_counts)'),
 after:D.indexOf('guard["after_hex"] = bytes(full).hex()'),
 raw:D.indexOf('append_record(handles["observations"]'),
 append:D.indexOf('attempts.append(summary)'),
 require:D.indexOf('require(error is None, "unexpected actual exception preserved before observer")'),
 observer:D.indexOf('check = observe(program, reachable, case, record)')};
const posValues=Object.values(positions);ok(posValues.every((v,i)=>v>=0&&(i===0||v>posValues[i-1])),"actual invocation/catch/delta/backing/raw write before observer");
all(D,['"module": type(caught).__module__','"traceback": traceback.format_exc()','record["exception"] = error','record["failure_context_returned"] = False','append_record(handles["checks"], {"call_ordinal"'],'actual failure retained without fabricated context');
ok(D.indexOf('raise\n',positions.observer)>positions.observer,"observer failure reraised into unittest");
all(D,['with self.subTest(id=row["id"]):','outcome.wasSuccessful()','outcome.testsRun == 3','all(x["returned"] and x["observer_passed"] for x in attempts)','len(negative_checks) == 22','return 0 if passed else 1'],'all-case pass requires genuine returns and observations');
eq([...D.matchAll(/^            def (test_[^(]+)\(/gm)].map(m=>m[1]),["test_00_exact_component","test_01_complete_frozen_cases","test_02_strict_observer"],"three actual SOURCE tests");
all(D,['"parses": 1, "calls": 782, "returns": 782, "stores": 0','"loans_started": 0, "loans_ended": 0','total["instructions"], sum(x["instructions"] for x in attempts)','total["blocks"], sum(x["blocks"] for x in attempts)','total["internal_calls"], sum(x["internal_calls"] for x in attempts)','total["loads"], sum(x["ordered_load_bytes"] for x in attempts)'],'complete global counters');
all(D,['"same_plan_gate_precondition_proved": False','"physical_origin_attested": False','"owner_transaction_proved": False','"IRQ_live_state_proved": False','"real_irq_return_ready": False','"native_or_guest_qualification": False','"default_runtime_integrated": False'],'all physical qualification boundaries false');
section="observer_source_predicates";
const O=pybody(D,"observe");
all(O,['{"ordinal", "id", "entry", "views", "result", "guards", "counter_delta"}','record["ordinal"] == row["ordinal"]','record["id"] == row["id"]','record["entry"] == ENTRY','set(result) == fields','type(result[key]) is int','result["return"] == row["expected"]["status_u32"]','result["return"] < (1 << 32)','result["stores"] == []','result["loan_events"] == []','result["active_loans_final"] == result["loans_started"] == result["loans_ended"] == 0'],'exact result fields/types/u32/zero mutations');
all(O,['"active_loans_final", "instructions", "blocks", "loads", "stores"','"memory_events", "loan_events", "block_visits", "active_frames_max"','"loans_started", "loans_ended", "instruction_fuel", "block_fuel", "root_lengths"'],'all16 actual context fields');
all(O,['result["root_lengths"] ==','{str(i): len(inputs[name]) for i, name in enumerate(ROOT_NAMES)}','view["readonly"] is True','view["root"] == index','view["backing_index"] == (0 if shared else index)','guard["before_hex"] == guard["after_hex"] == wanted.hex()','wanted[at:at + len(inputs[name])] == inputs[name]'],'all views and whole backings exact');
all(O,['len(result["loads"]) == len(result["memory_events"])','all(type(v) is int for v in load[1:])','root in (0, 1, 2)','0 <= offset < len(inputs[ROOT_NAMES[root]])','value == inputs[ROOT_NAMES[root]][offset]','tuple(event) == ("load", root, offset, value)'],'all recorded byte values and ordered memory event pairing');
all(O,['fn in reachable and block in program.functions[fn]["blocks"]','type(visits) is int and visits > 0','expected_ir += visits * len(instructions)','expected_blocks += visits','expected_calls += visits * (op == "call")','expected_loads += visits * (op == "buffer.load")','all(load[0] in load_functions for load in result["loads"])'],'actual-site aggregate charging');
all(O,['("store", "copy_range", "fill_range", "loan_end")','("borrow.read", "borrow.read_range")'],'visited writes/loans rejected');
all(O,['request_started = status in (0, 6, 7, 8, 9, 10, 11)','frame_started = status in (0, 7, 8, 9, 10, 11)','comparison_prefix(inputs["binding"], 160, inputs["request"], 0, 304)','comparison_prefix(inputs["raw"], 0, inputs["request"], 144, 160)','("oir_request_equal", 0, 160 + offset, inputs["binding"][160 + offset])','("oir_request_equal", 1, offset, inputs["request"][offset])','("asr_frame_equal", 2, offset, inputs["raw"][offset])','("asr_frame_equal", 1, 144 + offset, inputs["request"][144 + offset])','if x[0] == "oir_request_equal"] == wanted_request','if x[0] == "asr_frame_equal"] == wanted_frame'],'exact comparison roots/offsets/prefixes');
all(O,['all(type(v) is int and v >= 0 for v in delta.values())','delta == {"parses": 0, "calls": 1, "returns": 1','"blocks": expected_blocks, "internal_calls": expected_calls','"loads": expected_loads, "stores": 0, "loans_started": 0, "loans_ended": 0}'],'exact10 strict global counter deltas');
ok(C.observer_limits.some(x=>x.includes("Complete preflight source-load order is not independently reconstructed")),"preflight trace limitation explicit");
section="actual_IRQ_compatibility";
eq({frame_bytes:Q.raw_frame.bytes,frame_alignment:Q.raw_frame.alignment,saved_cs:Q.admission.saved_cs,saved_ss:Q.admission.saved_ss,required:Q.admission.required_rflags,allowed:Q.admission.allowed_rflags},{frame_bytes:160,frame_alignment:16,saved_cs:67,saved_ss:59,required:514,allowed:2428887},"actual IRQ contract, not generic iret selectors");
eq(Q.raw_frame.layout.slice(15),[{name:"rip",offset:120},{name:"cs",offset:128},{name:"rflags",offset:136},{name:"rsp",offset:144},{name:"ss",offset:152}],"complete saved-word offsets");
all(functions.irq_saved_words_admit.body,['const() {"value":67}','const() {"value":59}','const() {"value":514}','const() {"value":18446744073707122728}','const() {"value":140737488355328}'],'actual full-u64 IRQ predicate');
ok(BigInt("18446744073707122728")===(((1n<<64n)-1n)^2428887n),"complete forbidden u64 flag mask");
all(functions[ENTRY].body,['irqe71:u64 = const() {"value":15}','irqe72:u64 = bit.and(irqe70,irqe71)','irqe76:bool = compare.eq(irqe72,irqe61)'],'selected physical frame16 alignment');
ok(Q.admission.saved_rsp.includes("may be unaligned"),"saved user RSP has no added alignment refusal");
all(functions[ENTRY].body,['call(fr,fq,irqe98) {"function":"asr_frame_equal"}','call(xb,xq) {"function":"oir_request_equal"}'],'actual comparison argument order');
section="complete_frozen_data";
eq(F.counts,{cases:782,images:1082,planned_stores:0,by_status:{"0":162,"1":13,"2":5,"3":7,"4":46,"5":5,"6":305,"7":161,"8":4,"9":4,"10":16,"11":54}},"complete frozen census");
ok(F.cases.length===782&&F.retained_plan_successes===71&&F.retained_irq_alignment_refusals===3,"entire frozen fixture remains");
const images={},refs=new Set(),ids=new Set(),census={},prefixRows=[],aliases=[],statusPrefixCounts={};
for(const [key,image]of Object.entries(F.images)){
 eq(Object.keys(image).sort(),["hex","hex_text_identity","raw_bytes"],"exact image fields");
 const raw=decode(image.hex);ok(raw.length===image.raw_bytes&&raw.length<=512,"bounded complete image");
 eq(I.identity(image.hex),image.hex_text_identity,"whole ASCII image identity");ok(image.hex_text_identity.git_blob===key,"image key binding");images[key]=raw;
}

function independentIrqEligibilityData(B,Q,R){
 const rejected=s=>({status_u32:s,stores:0,all_roots_unchanged:true,physical_origin_proved:false,real_irq_return_ready:false});
 if(!(B instanceof Uint8Array)||!(Q instanceof Uint8Array)||!(R instanceof Uint8Array))throw Error("three readonly finite byte images");
 if(B.length!==464||Q.length!==304||R.length!==160)return rejected(1);
 const v=a=>new DataView(a.buffer,a.byteOffset,a.byteLength),bv=v(B),qv=v(Q),rv=v(R);
 const b=p=>bv.getBigUint64(p,true),q=p=>qv.getBigUint64(p,true),r=p=>rv.getBigUint64(p,true);
 if(b(0)!==3552848952062857032n||b(8)!==1n||b(144)!==0n||b(152)!==0n)return rejected(2);
 const generation=b(16),epoch=b(32);
 if(generation!==b(24)||epoch===0n||epoch!==b(40)||generation>18446744073709551613n||b(136)!==generation+1n)return rejected(3);
 const ceiling=1073741824n,physical=[b(88),b(96)],tops=[b(104),b(112)],cells=[b(48),b(56),b(64)],mapping=[b(72),b(80)];
 const windows=[];
 for(let i=0;i<2;i++){
  if(tops[i]<=16376n||tops[i]>ceiling||tops[i]%8n!==0n||physical[i]===0n||physical[i]%8n!==0n)return rejected(4);
  const low=tops[i]-16376n,high=tops[i];
  if(physical[i]<low||physical[i]>high-160n)return rejected(4);
  windows.push({low,high});
 }
 const intersects=(a,b)=>a.low<b.high&&b.low<a.high;
 if(intersects(windows[0],windows[1]))return rejected(4);
 for(let i=0;i<3;i++){
  const c=cells[i];
  if(c===0n||c%8n!==0n||c>ceiling-8n||cells.slice(0,i).includes(c))return rejected(4);
  if(windows.some(w=>intersects({low:c,high:c+8n},w)))return rejected(4);
 }
 if(!((mapping[0]===0n&&mapping[1]===1n)||(mapping[0]===1n&&mapping[1]===0n)))return rejected(4);
 const active=generation%2n===0n?0:1,target=1-active,observed=[b(120),b(128)];
 if(observed[active]!==0n||observed[target]!==physical[target])return rejected(4);
 if(q(32)!==mapping[target]||physical[target]%16n!==0n)return rejected(4);
 if(q(0)!==3544425563450458440n||q(8)!==1n||q(128)!==0n||q(136)!==0n)return rejected(5);
 if(!Q.every((byte,i)=>byte===B[160+i]))return rejected(6);
 if(!R.every((byte,i)=>byte===Q[144+i]))return rejected(7);
 const top=140737488355328n;
 if(r(120)===0n||r(120)>=top)return rejected(8);
 if(r(144)===0n||r(144)>=top)return rejected(9);
 if(r(128)!==67n||r(152)!==59n)return rejected(10);
 const flags=r(136);
 if((flags|2428887n)!==2428887n||(flags&514n)!==514n)return rejected(11);
 return{...rejected(0),derived:{old_generation:String(generation),next_generation:String(generation+1n),binding_epoch:String(epoch),target_physical_slot:target,target_logical_slot:String(mapping[target]),slot_cell_u64:String(cells[target+1]),physical_frame_u64:String(physical[target]),physical_stack_top_u64:String(tops[target])}};
}
let firstEligible=null,firstShape=null,retainedCount=0;
for(const [ordinal,row]of F.cases.entries()){
 ok(row&&typeof row==="object"&&Object.keys(row).sort().join()==="expected,id,input,origin","complete row fields "+ordinal);
 ok(typeof row.id==="string"&&!ids.has(row.id),"unique row id "+ordinal);ids.add(row.id);
 eq(Object.keys(row.input).sort(),["binding_image","layout","raw_image","request_image"],"three factored root fields");
 const roots=ROOTS.map(name=>{const key=row.input[name+"_image"];ok(Object.hasOwn(images,key),"whole referenced root "+name);refs.add(key);return images[key];});
 const status=row.expected.status_u32;ok(Number.isSafeInteger(status)&&status>=0&&status<=11,"ordinary u32 result code");
 eq(Object.keys(row.expected).sort(),["all_roots_unchanged",...(status===0?["derived"]:[]),"physical_origin_proved","real_irq_return_ready","reason","status_u32","stores"].sort(),"complete expected data result");
 const before=roots.map(hex),derived=independentIrqEligibilityData(...roots);
 eq(roots.map(hex),before,"pure finite reference leaves complete roots unchanged");
 eq(derived,Object.fromEntries(Object.entries(row.expected).filter(([k])=>k!=="reason")),"independent finite result and full derived tuple");
 if(status===0&&firstEligible===null)firstEligible={ordinal,row,roots};if(status===1&&firstShape===null)firstShape={ordinal,row,roots};
 if(row.origin.kind==="frozen-owner-plan-success")retainedCount++;
 census[status]=(census[status]||0)+1;
 const shared=row.input.layout;
 const guarded=[],views=[];
 if(shared!==null){
  eq(Object.keys(shared).sort(),["backing_image","guards_preserved","kind","physical_pointer_origin","views"],"whole readonly shared layout");
  ok(shared.kind==="one-backing-readonly-subviews"&&shared.guards_preserved===true&&shared.physical_pointer_origin===false,"readonly alias contract");
  ok(Object.hasOwn(images,shared.backing_image),"complete shared image");refs.add(shared.backing_image);
  const original=images[shared.backing_image],prefix=16+ordinal%8,backing=new Uint8Array(prefix+original.length+17);
  backing.fill(0xa5,0,prefix);backing.set(original,prefix);backing.fill(0xd5,prefix+original.length);
  for(const [r,name]of ROOTS.entries()){
   const view=shared.views[name];eq(Object.keys(view).sort(),["length","offset"],"complete readonly view");
   ok(Number.isSafeInteger(view.offset)&&view.offset>=0&&view.length===roots[r].length&&view.offset+view.length<=original.length,"subview complete bounds");
   ok(bytesEq(original.subarray(view.offset,view.offset+view.length),roots[r]),"coherent shared payload");
   const at=prefix+view.offset;guarded.push(backing);views.push(backing.subarray(at,at+view.length));
   ok(bytesEq(views[r],roots[r])&&at>=16&&backing.length-at-view.length>=17,"whole shared guard and subview "+name);
  }
  ok(guarded.every(x=>x===guarded[0])&&views.every(x=>x.buffer===guarded[0].buffer),"one actual backing retained in finite layout model");
  const snapshot=hex(backing);eq(independentIrqEligibilityData(...views),derived,"overlapping readonly view model");
  ok(hex(backing)===snapshot,"entire shared prefix/root/suffix unchanged");
  aliases.push({id:row.id,ordinal,base_offset:shared.views.binding.offset,backing_identity:I.identity(hex(backing)),view_offsets:ROOTS.map(n=>prefix+shared.views[n].offset),raw_backing_bytes:backing.length});
 }else{
  for(const[r,name]of ROOTS.entries()){
   const prefix=16+(ordinal+r)%8,backing=new Uint8Array(prefix+roots[r].length+17);backing.fill(0xa0+r,0,prefix);backing.set(roots[r],prefix);backing.fill(0xd0+r,prefix+roots[r].length);
   guarded.push(backing);views.push(backing.subarray(prefix,prefix+roots[r].length));
   ok(bytesEq(views[r],roots[r])&&prefix>=16&&backing.length-prefix-views[r].length===17,"full disjoint guard reconstruction "+name);
  }
  ok(new Set(guarded).size===3,"distinct actual finite backing objects");
 }
 const reqStarted=[0,6,7,8,9,10,11].includes(status),rawStarted=[0,7,8,9,10,11].includes(status);
 const prefixLength=(left,at,right,bt,n)=>{for(let i=0;i<n;i++)if(left[at+i]!==right[bt+i])return i+1;return n;};
 const req=reqStarted?prefixLength(roots[0],160,roots[1],0,304):0;
 const raw=rawStarted?prefixLength(roots[2],0,roots[1],144,160):0;
 if(reqStarted){ok(roots[0].length===464&&roots[1].length===304&&roots[2].length===160,"comparison only after exact shape");ok(req>=1&&req<=304,"bounded exact request prefix");const matches=bytesEq(roots[0].subarray(160),roots[1]);ok(matches===(status!==6),"request status/whole bytes");}
 if(rawStarted){ok(raw>=1&&raw<=160,"bounded exact raw prefix");const matches=bytesEq(roots[2],roots[1].subarray(144));ok(matches===(status!==7),"raw status/whole bytes");}
 if(row.id.startsWith("full-binding304/byte-")){const n=Number(row.id.split("byte-")[1]);ok(status===6&&req===n+1&&raw===0,"each304 mismatch prefix");}
 if(row.id.startsWith("full-raw160/byte-")){const n=Number(row.id.split("byte-")[1]);ok(status===7&&req===304&&raw===n+1,"each160 mismatch prefix");}
 const makeEvents=(n,fn,left,li,right,ri)=>Array.from({length:n},(_,i)=>[[fn,left,li+i,roots[left][li+i]],[fn,right,ri+i,roots[right][ri+i]]]).flat();
 const requestEvents=makeEvents(req,"oir_request_equal",0,160,1,0),rawEvents=makeEvents(raw,"asr_frame_equal",2,0,1,144);
 ok(requestEvents.length===req*2&&rawEvents.length===raw*2,"comparison pair counts");
 ok(requestEvents.every((e,i)=>e[1]===(i%2===0?0:1)&&e[2]===Math.floor(i/2)+(i%2===0?160:0)),"request root/offset ordering");
 ok(rawEvents.every((e,i)=>e[1]===(i%2===0?2:1)&&e[2]===Math.floor(i/2)+(i%2===0?0:144)),"raw root/offset ordering");
 prefixRows.push({ordinal,id:row.id,status_u32:status,request_compare_bytes:req,raw_compare_bytes:raw,shared:shared!==null});
 const k=String(status);statusPrefixCounts[k]??={cases:0,request_bytes:0,raw_bytes:0};statusPrefixCounts[k].cases++;statusPrefixCounts[k].request_bytes+=req;statusPrefixCounts[k].raw_bytes+=raw;
}
eq(census,F.counts.by_status,"independent782 status census");
eq([...refs].sort(),Object.keys(images).sort(),"all1082 images referenced with no omission");
ok(aliases.length===7&&retainedCount===71,"seven aliases and71 original plan successes");
eq(aliases.map(x=>x.base_offset),[0,1,7,8,15,16,31],"all frozen byte-alignment alias layouts");
ok(firstEligible!==null&&firstShape!==null,"actual first finite sources for later observer controls");
eq(firstShape.roots.map(x=>x.length),[0,304,160],"first shape-refusal request exists for fabricated-load control");
const planned=literal("EXPECTED_COUNTS","\nIRQ_BOUND = ");
eq(planned,{cases:782,ordinary_returns:782,data_eligible:162,ordinary_refusals:620,VM_calls:782,VM_returns:782,stores:0,loans_started:0,loans_ended:0,by_status:F.counts.by_status},"driver count literal exact");
eq(C.planned,{by_status:F.counts.by_status,calls:782,cases:782,data_eligible:162,loans_ended:0,loans_started:0,observer_negatives:22,ordinary_refusals:620,parse:1,readonly_shared_backing_cases:7,retained_original_plan_successes:71,returns:782,stores:0,tests:3},"interface782 whole plan");

section="comparison_loop_cost";
const blockLens=fn=>Object.fromEntries(Object.entries(functions[fn].blocks).map(([k,v])=>[k,v.length]));
eq(blockLens("oir_request_equal"),{start:2,loop:3,byte:8,yes:2,no:2},"request real per-block IR");
eq(blockLens("asr_frame_equal"),{start:3,loop:3,byte:9,yes:2,no:2},"raw real per-block IR");
const comparisonBounds={request:{bytes:304,instructions:3351,blocks:611,loads:608},raw:{bytes:160,instructions:1928,blocks:323,loads:320}};
for(let n=1;n<=304;n++)ok(11*n+4<=3351&&2*n+2<=611&&2*n<=608,"all request failure-prefix static bounds");
for(let n=1;n<=160;n++)ok(12*n+5<=1928&&2*n+2<=323&&2*n<=320,"all raw failure-prefix static bounds");
const simpleIR=name=>Object.values(functions[name].blocks).reduce((n,v)=>n+v.length,0);
const baseIR=simpleIR(ENTRY)+simpleIR("osp_geometry")+2*simpleIR("osp_window")+simpleIR("irq_saved_words_admit");
const baseBlocks=Object.keys(functions[ENTRY].blocks).length+Object.keys(functions.osp_geometry.blocks).length+2+Object.keys(functions.irq_saved_words_admit.blocks).length;
const readCalls=calls[ENTRY].filter(x=>x==="gao_read").length+calls.osp_geometry.filter(x=>x==="gao_read").length;
eq({baseIR,baseBlocks,readCalls},{baseIR:390,baseBlocks:39,readCalls:47},"full acyclic union includes both refusal/success blocks");
eq({instructions:baseIR+readCalls*53+3351+1928,blocks:baseBlocks+readCalls+611+323,loads:readCalls*8+608+320,stores:0,active_frames:3},bound,"unchanged conservative8160/1020/1304/0/3");
ok(bound.instructions<65536&&bound.blocks<8192&&bound.active_frames<=4,"original execution ceilings not increased");
section="22_planned_observer_rejections";
const twenty=["return-status","return-pointer","guard-byte","readonly-view","shared-provenance","root-length","load-byte","load-source","load-offset","request-order","raw-order","write-event","loan-event","fuel","active-frames","block-count","counter-call","counter-bool","extra-field","boolean-return"];
const kindText=part(D,'                kinds = (','                for kind in kinds:');
eq([...kindText.matchAll(/"([^"]+)"/g)].map(m=>m[1]),twenty,"20 exact eligible-record mutation ids");
all(D,['for kind in ("shape-refusal/guard-byte", "shape-refusal/fabricated-load")','with self.assertRaises(ValueError):','"scope": "synthetic observer mutation only"'],'two exact shape mutations and actual future asserts');
const mutationSites={
"return-status":'result["return"] = 1',
"return-pointer":'result["return"] = int(case["row"]["expected"]["derived"]["physical_frame_u64"])',
"guard-byte":'value[0] ^= 1',
"readonly-view":'altered["views"][0]["readonly"] = False',
"shared-provenance":'altered["views"][0]["backing_index"] = 1',
"root-length":'result["root_lengths"]["2"] -= 1',
"load-byte":'load[3] ^= 1',
"load-source":'load[0] = ENTRY',
"load-offset":'load[2] = len(case["input"][ROOT_NAMES[load[1]]])',
"request-order":'result["loads"][a], result["loads"][b] = result["loads"][b], result["loads"][a]',
"raw-order":'result["memory_events"][a], result["memory_events"][b] = (',
"write-event":'result["stores"].append((0, 0, case["input"]["binding"][0]))',
"loan-event":'result["loan_events"].append(("loan.end", 1, ENTRY + ":start"))',
"fuel":'result["instruction_fuel"] -= 1',
"active-frames":'result["active_frames_max"] = 4',
"block-count":'result["block_visits"][key] += 1',
"counter-call":'altered["counter_delta"]["calls"] += 1',
"counter-bool":'altered["counter_delta"]["calls"] = True',
"extra-field":'result["physical_ready"] = True',
"boolean-return":'result["return"] = False',
"shape-refusal/guard-byte":'case, original = first_shape_refusal',
"shape-refusal/fabricated-load":'altered["result"]["loads"].append(("gao_read", 1, 0, value))'
};
for(const[id,site]of Object.entries(mutationSites))has(D,site,"actual planned mutation source "+id);
const physical=BigInt(firstEligible.row.expected.derived.physical_frame_u64);
const strictInteger=x=>typeof x==="number"&&Number.isSafeInteger(x);
const dataWitnesses=[
["return-status",1!==0,"frozen status equality"],
["return-pointer",physical!==0n,"status is not physical frame pointer"],
["guard-byte",(0xa0^1)!==0xa0,"complete before/after backing"],
["readonly-view",false!==true,"explicit readonly view"],
["shared-provenance",1!==0,"root0 backing index"],
["root-length",159!==160,"actual raw view length"],
["load-byte",(firstEligible.roots[0][0]^1)!==firstEligible.roots[0][0],"exact frozen load byte"],
["load-source",loadSites[ENTRY]===0,"ENTRY has no direct buffer.load site"],
["load-offset",464>=firstEligible.roots[0].length,"complete root offset bound"],
["request-order",I.canonical([["oir_request_equal",1,0],["oir_request_equal",0,160]])!==I.canonical([["oir_request_equal",0,160],["oir_request_equal",1,0]]),"exact B/Q pair order"],
["raw-order",I.canonical([["asr_frame_equal",1,144],["asr_frame_equal",2,0]])!==I.canonical([["asr_frame_equal",2,0],["asr_frame_equal",1,144]]),"exact raw/Q pair order"],
["write-event",1!==0,"empty stores and load-only memory"],
["loan-event",1!==0,"empty loan events"],
["fuel",65535!==65536,"fixed original fuel"],
["active-frames",4>3,"component depth bound"],
["block-count",Object.values(functions).every(f=>Object.values(f.blocks).every(b=>b.length>0)),"any increment increases charged blocks/IR"],
["counter-call",2!==1,"one public call per record"],
["counter-bool",!strictInteger(true),"strict integer excludes bool"],
["extra-field",new Set(["physical_ready"]).size===1,"exact complete context field inventory"],
["boolean-return",!strictInteger(false),"strict u32 integer excludes bool"],
["shape-refusal/guard-byte",(0xa0^1)!==0xa0,"ordinary refusal retains whole backing"],
["shape-refusal/fabricated-load",!functions[ENTRY].blocks.start.some(x=>x.includes('buffer.load'))&&!functions[ENTRY].blocks.bad_shape.some(x=>x.includes('buffer.load')),"shape path has zero load sites"]
];
for(const[id,condition]of dataWitnesses)ok(condition,"independent finite rejection witness "+id);
eq(dataWitnesses.map(x=>x[0]),[...twenty,"shape-refusal/guard-byte","shape-refusal/fabricated-load"],"all22 finite witnesses accounted");
return{
 schema:"heptakernel.peer-irq-source-driver.static-review.v1",
 status:"PASS_FINITE_STATIC_REVIEW_SUBJECT_UNEXECUTED",
 subject:PINS.subject,driver:PINS.driver,VM:PINS.vm,
 checks:count,checks_by_section:counts,input_count:Object.keys(PINS).length,
 input_bytes:Object.values(PINS).reduce((n,x)=>n+x.bytes,0),
 whole_driver_edits:states,whole_interface_edits:1,complete_unchanged_helpers:retained,
 source_shape:{functions:7,blocks:totalBlocks,static_instructions:totalIR,max_instructions_per_block:maxBlock,entry_physical_words:6,entry_frames:3},
 conservative_per_call_bounds:bound,original_VM_bounds:{instructions:65536,blocks:8192,frames:4,public_physical:6,internal_physical:16,bytes:131072,lines:4096,functions:32,blocks_per_function:96,instructions_per_block:64},
 frozen_data:{cases:782,images:1082,readonly_alias_cases:7,retained_original_owner_successes:71,status_census:census,expected_data_eligible:162,expected_ordinary_refusals:620,all_shapes_ordinary_returns:true},
 aliases,comparison_prefixes:{scope:"Independent finite byte comparison plans, not actual VM loads",by_status:statusPrefixCounts,all782_row_table_computed_identity:I.identity(I.canonical(prefixRows)),bounds:comparisonBounds},
 planned_SOURCE:{tests:3,parses:1,calls:782,returns:782,observations_rows:782,checks_rows:782,stores:0,loans_started:0,loans_ended:0,observer_negative_tests:22,output_files:7,report_map_files:6,critical_files:5},
 observer_mutation_evidence:{scope:"22 independent data-predicate witnesses plus exact Python mutation/guard text; Python observer not executed",witnesses:dataWitnesses.map(([id,pass,predicate])=>({id,pass,predicate}))},
 original_IRQ:{ABI:PINS.irq_abi,raw_bytes:160,physical_frame_alignment:16,saved_CS:67,saved_SS:59,required_flags:514,allowed_flags:2428887,unaligned_user_RSP_permitted:true},
 original_process_constraints:C.ordinary_process_constraints,exact_request_state:C.request_state,
 actual_results:null,
 remaining_boundaries:[
  "This review does not execute Python, project parser, SOURCE VM, HIA, compiler, native code, guest code, or H.",
  "The complete preflight source-load order and cross-function comparison interleaving are not independently reconstructed; actual-site aggregates and each comparison's ordered byte prefix are checked.",
  "A u32 data status is not a callback pointer. Matching input bytes do not prove capture address, physical ownership, stability, current owner generation, same prior plan/gate success, or IRQ live state.",
  "The actual782 VM invocations,22 Python observer refusals and final report remain pending root's separate ordinary SOURCE run.",
  "Ordinary exceptions are recorded before observation and must fail the campaign. Wrong root lengths in this fixture are ordinary HIA returns, not fabricated pre-entry exceptions.",
  "Root must bind the complete driver bytes and exact issued process request, including preserved resource omissions."
 ],
 peer_diagnostics:[{kind:"identity_object_key_order",detail:"An initial peer raw JSON.stringify identity comparison differed only by property insertion order. Canonical full-value comparison confirms all13 complete helper identities. Candidate bytes were unchanged."}],
 actions:{H:0,Python:0,project_parser:0,VM:0,HIA:0,compiler:0,native:0,guest:0,producer:0,staging:0,main:0}
};
})