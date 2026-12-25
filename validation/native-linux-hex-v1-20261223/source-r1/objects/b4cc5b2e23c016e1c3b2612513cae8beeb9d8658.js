function reviewHexSourceAuditorInterface(T,I){
 const checks=[],details={},eq=(a,b)=>I.canonical(a)===I.canonical(b),ck=(name,pass)=>{if(!pass)throw Error(name);checks.push({name,pass:true});},id=x=>I.identity(x);
 const S=JSON.parse(T.selection),P=JSON.parse(T.plan),C=JSON.parse(T.census),ABI=JSON.parse(T.abi),SP=JSON.parse(T.spec);
 const count=(body,needle)=>body.split(needle).length-1;
 function unit(src,name){const m=new RegExp("^(?:def "+name+"\\([^\\n]*\\):|class "+name+":)$","m").exec(src);if(!m)throw Error("unit "+name);const tail=src.slice(m.index+1),end=/\n(?:def |class |if __name__)/.exec(tail);return src.slice(m.index,end?m.index+1+end.index+1:src.length);}
 function positional(parent,child,proof,prefix){let text=parent;for(const[eindex,e]of proof.edits.entries()){ck(prefix+" forward whole span "+eindex,text.slice(e.position,e.position+e.old.length)===e.old&&(e.count===undefined||e.count===1));text=text.slice(0,e.position)+e.new+text.slice(e.position+e.old.length);}ck(prefix+" complete forward",text===child);for(const[eindex,e]of [...proof.edits].reverse().entries()){ck(prefix+" reverse whole span "+eindex,text.slice(e.position,e.position+e.new.length)===e.new);text=text.slice(0,e.position)+e.old+text.slice(e.position+e.new.length);}ck(prefix+" complete inverse",text===parent);}
 const readerInv=JSON.parse(T.reader_inverse),parentReaderInv=JSON.parse(T.parent_reader_inverse);
 ck("corrected actual Fold reader identity",id(T.qualified_fold_reader).git_blob==="619d92538bfffe57c36c87b618925a6daa81e736");
 ck("actual Onto reader identity",id(T.parent_reader).git_blob==="b8e40efab247035162bab0a8392806ffcc7bc1cf");
 ck("complete parent-reader lineage identities",eq(id(T.qualified_fold_reader),parentReaderInv.parent)&&eq(id(T.parent_reader),parentReaderInv.candidate)&&eq(id(T.parent_reader),readerInv.parent_identity)&&eq(id(T.reader),readerInv.candidate_identity));
 ck("complete14 plus18 reader parent changes",parentReaderInv.edits.length===14&&readerInv.edits.length===18);
 positional(T.qualified_fold_reader,T.parent_reader,parentReaderInv,"qualified Fold to Onto reader");
 positional(T.parent_reader,T.reader,readerInv,"actual Onto to Hex reader");
 const proof=JSON.parse(T.auditor_inverse);let text=T.parent_auditor;
 ck("actual auditor whole parent identities",eq(id(text),proof.parent)&&eq(id(T.auditor),proof.child)&&proof.edits.length===8&&proof.executed===false);
 for(const[eindex,e]of proof.edits.entries()){ck("auditor original exact state "+eindex,eq(id(text),e.state_before));ck("auditor exact unique full old span "+eindex,e.count===1&&count(text,e.old)===1);text=text.replace(e.old,e.new);}
 ck("complete eight-span auditor forward",text===T.auditor);
 for(const[eindex,e]of [...proof.edits].reverse().entries()){ck("auditor exact unique full new span "+eindex,count(text,e.new)===1);text=text.replace(e.new,e.old);}
 ck("complete eight-span auditor reverse",text===T.parent_auditor);
 const helpers={};for(const name of ["require","identity","stable","inside","inventory","write_json","exact_equal","Audit"]){const p=unit(T.parent_auditor,name),n=unit(T.auditor,name);ck("complete unchanged unit "+name,p===n);helpers[name]=id(n);}details.unchanged_units=helpers;
 ck("frozen assembler auditor and selection identities",eq(SP.objects["source-audit.py"],id(T.auditor))&&eq(SP.objects["selection-template.json"],id(T.selection)));
 ck("auditor exact runtime selection SHA",T.auditor.includes('SELECTION_SHA256 = "'+SP.selection_identity.sha256+'"'));
 const declared=Object.fromEntries(S.files.map(x=>[x.path,Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,x[k]]))]));
 ck("59 unique complete declarations",S.files.length===59&&Object.keys(declared).length===59&&Object.values(declared).every(x=>x.mode===420));
 for(const[role,path]of [["hia",S.paths.hia],["controls",S.paths.controls],["abi",S.paths.abi],["plan",S.paths.fixture+"/control-plan.json"],["census",S.paths.fixture+"/case-census.json"],["mutants",S.paths.fixture+"/semantic-mutants.json"]]){
  const pin=declared[path];ck("full frozen source identity "+role,!!pin&&eq(pin,id(T[role])));
 }
 const actualMethods=[...T.controls.matchAll(/^    def (test_\w+)\(self\):/gm)].map(m=>m[1]);
 ck("all twenty complete actual control methods",actualMethods.length===20&&eq(actualMethods,S.test_methods)&&eq(actualMethods,P.test_methods));
 ck("four unchanged declared project modules",S.expected_project_modules.length===4&&eq(S.expected_project_modules,P.modules));
 const plannedStreams={...P.planned_streams,"parser-refusals":P.planned_streams.parser_refusals};delete plannedStreams.parser_refusals;
 ck("six original list names and explicit plan-to-file mapping",eq(P.planned_streams,{corpus:3416,goldens:1024,properties:1160,mutants:16,parser_refusals:16,refusals:112})&&eq(S.planned_observation_counts,plannedStreams));
 ck("planned parse-call-return counts are not actual execution claims",P.state==="PLANNED_UNEXECUTED"&&eq(S.planned_counter_subset,{parses:34,calls:5622,returns:5616})&&P.planned_vm_counters.internal_calls===0&&P.planned_vm_counters.instructions===null);
 ck("six planned exceptions preserve original order and strings",eq(S.planned_nonreturns,P.controlled_nonreturns)&&P.controlled_nonreturns.length===6);
 ck("exact original full ordered corpus identity",C.count===3416&&Object.values(C.entries).reduce((a,b)=>a+b,0)===3416&&C.ordered_complete_rows_identity.bytes===1631006&&C.ordered_complete_rows_identity.git_blob==="6ba231889d860e1604e6cf77070fc54ca87f3161");
 ck("bounded caller profile derives from ABI",ABI.declared_caller_profile===S.caller_profile.name&&eq(ABI.domain,S.caller_profile.domain)&&eq(ABI.source_interpreter_bounds,{instructions:65536,blocks:8192,instructions_per_block:16,active_frames:1}));
 ck("unchanged declared global type and physical parameter limits",S.source_execution_bounds.instructions===65536&&S.source_execution_bounds.blocks===8192&&S.source_execution_bounds.typed_parameters===16&&S.source_execution_bounds.physical_parameters===16);
 const main=unit(T.auditor,"main"),math=unit(T.auditor,"hex_mathematics"),observe=unit(T.auditor,"inspect_observation"),refusals=unit(T.auditor,"inspect_refusals"),lists=unit(T.auditor,"inspect_lists"),variants=unit(T.auditor,"source_variants");
 ck("single frozen outer unittest call",count(main,'unittest.TextTestRunner(stream=stderr, verbosity=2).run(suite)')===1&&count(main,'loadTestsFromTestCase(control_class)')===1&&main.includes('getattr(module, "HexControls")'));
 ck("zero counters before original suite",main.indexOf('all(value == 0 for value in module.vm.COUNTERS.values())')<main.indexOf('.run(suite)'));
 function pythonExecutionText(source){let out="",i=0;while(i<source.length){const c=source[i];if(c==="#"){while(i<source.length&&source[i]!=="\n"){out+=" ";i++;}continue;}if(c==="'"||c==='"'){const marker=source.slice(i,i+3)===c.repeat(3)?c.repeat(3):c;out+=" ".repeat(marker.length);i+=marker.length;let closed=false;while(i<source.length){if(source[i]==="\\"){out+=" ";i++;if(i<source.length){out+=source[i]==="\n"?"\n":" ";i++;}}else if(source.slice(i,i+marker.length)===marker){out+=" ".repeat(marker.length);i+=marker.length;closed=true;break;}else{out+=source[i]==="\n"?"\n":" ";i++;}}if(!closed)throw Error("closed Python string in static scan");continue;}out+=c;i++;}return out;}
 const executablePython=pythonExecutionText(T.auditor);
 ck("no project parser or VM calls in auditor execution text",!/\b(?:module\.)?vm\.(?:run|parse|execute|invoke)\s*\(/.test(executablePython)&&!/\b(?:subprocess|ctypes|socket)\s*\./.test(executablePython));
 ck("fresh independent SOURCE directory",main.includes('output == base / "source-controls-r1"')&&main.includes('not inside(output, root) and not inside(root, output) and not output.exists()'));
 ck("complete59 immutable source snapshots before and after",main.includes('len(expected) == len(selection["files"]) == 59')&&main.includes('before = inventory(root)')&&main.includes('after == expected == before'));
 ck("actual outer-owned report and verbose method proof",main.includes('"producer": "Outer unittest runner over the unchanged frozen HexControls class"')&&main.includes('"tests_run": result.testsRun')&&main.includes('not all(line.endswith(" ... ok") for line in test_lines)'));
 ck("whole raw lists retained exactly once",count(main,'for name, stem in LISTS:')===1&&main.includes('json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\\n"')&&main.includes('path.chmod(0o644)'));
 ck("source outcome requires all independent guards",main.includes('inner_report["tests_run"] == 20 and suite_returncode == 0 and fatal is None and')&&main.includes('not audit.forbidden and before == after == expected'));
 ck("known no-stdin CPU-omission contract",SP.phases.SOURCE.stdin==="OMITTED"&&SP.phases.SOURCE.cpu_quota==="OMITTED"&&SP.phases.SOURCE.memory_max_bytes===1073741824&&SP.phases.SOURCE.timeout_seconds===1200&&SP.phases.SOURCE.nice===10);
 ck("all five capture paths are concrete",main.includes('stdout_path, stderr_path = output / "stdout.txt", output / "stderr.txt"')&&main.includes('suite_output = output / "suite"')&&main.includes('write_json(suite_output / "report.json", inner_report)')&&main.includes('write_json(output / "report.json", report)')&&main.includes('inputs["files"] == expected'));
 ck("mixed scalar and arena record schema10 fields",observe.includes('{"label", "entry", "alignment", "raw_words", "before", "after",\n             "guarded_before", "guarded_after", "expected", "result"}')&&observe.includes('arity = 1 if entry == exports[0] else 3'));
 ck("strict raw words and full guarded allocations",observe.includes('all(type(value) is int and 0 <= value < 1 << 64 for value in words)')&&observe.includes('prefix + before + suffix')&&observe.includes('prefix + after + suffix'));
 ck("scalar allocation empty and no reads",observe.includes('(entry != exports[0] or not before)')&&observe.includes('expected["path"] in ("scalar", "zero-count")')&&observe.includes('after == before and not result["memory_events"]'));
 ck("live ordered loads are checked against prior writes",observe.includes('replay[offset] == value')&&observe.includes('replay[offset] = value')&&observe.includes('bytes(replay) == after'));
 ck("complete typed memory list and static store-count guard",observe.includes('type(event) is tuple and len(event) == 3')&&observe.includes('block_totals["loads"] == len(ordered_loads) and block_totals["stores"] == len(ordered_stores)')&&observe.includes('exact_equal(ordered_stores, result["stores"])'));
 ck("all trace scalar values and visits accounted",observe.includes('set(state["scalars"]) == set(scalars)')&&observe.includes('exact_equal(traced_visits, visits)'));
 ck("partial normal error keeps exact prefix stores",observe.includes('written = expected["completed"] * (1 if entry == exports[1] else 2)')&&observe.includes('after[:dst] == before[:dst] and after[dst + written:] == before[dst + written:]'));
 ck("decimal conversion uses original character",math.includes('if 48 <= value <= 57:')&&math.includes('return value - 48')&&math.indexOf('return value - 48')<math.indexOf('lower = value | 32'));
 ck("arena cap precedes zero-count",math.indexOf('len(arena) > 8192')<math.indexOf('if count == 0:'));
 ck("no narrowing of u64 offset or count",math.includes('0 <= x < 1 << 64 for x in words')&&math.includes('dst, src, count = words')&&!math.includes('count &')&&!math.includes('src &')&&!math.includes('dst &'));
 ck("both full spans are checked before any read/write",math.indexOf('spans["source"] > len(arena) - src')<math.indexOf('def read(offset):')&&math.indexOf('spans["destination"] > len(arena) - dst')<math.indexOf('def read(offset):'));
 const high=math.indexOf('high = digit(read(src + 2 * position))'),highReject=math.indexOf('return answer(-22, "invalid-high", True)'),low=math.indexOf('low = digit(read(src + 2 * position + 1))'),lowReject=math.indexOf('return answer(-22, "invalid-low", True)'),store=math.indexOf('write(dst + position, (high << 4) + low)');
 ck("high invalid stops before low read and each pair writes last",high<highReject&&highReject<low&&low<lowReject&&lowReject<store);
 ck("encoding reads each live byte before ordered two writes",math.includes('value = read(src + position)\n            high, low = value >> 4, value & 15\n            write(dst + 2 * position, high + (48 if high < 10 else 87))\n            write(dst + 2 * position + 1, low + (48 if low < 10 else 87))'));
 ck("source variants never invoke subject parser",variants.includes('changed = edited(edit)')&&variants.includes('source_block_shapes(changed)')&&!variants.includes('.parse('));
 const functions=[...T.hia.matchAll(/^fn (\w+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([^)]*)\)/gm)],shapes={};
 ck("three exact HIA exports",eq(functions.map(m=>m[1]),S.export_order));
 for(const m of functions){const start=m.index,end=T.hia.indexOf("\nend",start)+4,body=T.hia.slice(start,end),signature=m[2]?m[2].split(",").map(v=>v.split(":")[1]):[],effects=m[4]?m[4].split(","):[];
  shapes[m[1]]={blocks:(body.match(/^block /gm)||[]).length,instructions:(body.match(/^  /gm)||[]).length,effects,signature};
  ck("exact full function shape "+m[1],eq(shapes[m[1]],S.function_contracts[m[1]]));
 }
 ck("complete canonical25 blocks150 instructions",Object.values(shapes).reduce((a,x)=>a+x.blocks,0)===25&&Object.values(shapes).reduce((a,x)=>a+x.instructions,0)===150);
 const mutants=JSON.parse(T.mutants).mutants,variantPins=[id(T.hia)];
 ck("sixteen full normal-return mutation sources",mutants.length===16);
 for(const m of mutants){const start=T.hia.indexOf("fn "+m.function+"("),stop=T.hia.indexOf("\nend",start)+4,body=T.hia.slice(start,stop);ck("exact full mutant edit "+m.label,start>=0&&count(body,m.old)===1&&m.old!==m.new);const changed=T.hia.slice(0,start)+body.replace(m.old,m.new)+T.hia.slice(stop);variantPins.push(id(changed));}
 ck("seventeen actual distinct complete source texts",new Set(variantPins.map(x=>x.git_blob)).size===17);details.variant_identities=variantPins;
 ck("refusal slicing counts6 74 32",refusals.includes('exceptional, ordinary, observer = rows[:6], rows[6:80], rows[80:]')&&refusals.includes('len(expected_ordinary) == 74')&&refusals.includes('len(labels) == len(set(labels)) == 32'));
 ck("failed contexts absent but actual partial stores retained",refusals.includes('row["returned_context"] is False')&&refusals.includes('row["arena_after_hex"] == (prefix + bytes.fromhex(expected["after_hex"]) + suffix).hex()')&&refusals.includes('delta["stores"] == (2 if decode else 4)'));
 ck("counted and uncounted deltas use complete eight-field exact types",refusals.includes('set(delta) == keys')&&refusals.includes('all(type(value) is int and value >= 0 for value in delta.values())')&&refusals.includes('delta["calls"] == row["counted_call"]'));
 ck("all real exception deltas are aggregated",lists.includes('exceptional_totals = {key: sum(row["counter_delta"][key] for row in exceptional) for key in sorted(counter_keys)}')&&lists.includes('counters[key] == totals[key] + exceptional_totals[key]'));
 ck("read counters are not reset or fabricated",!/\bCOUNTERS\s*(?:=|\.clear\(|\.update\()/.test(T.auditor)&&!/\bCOUNTERS\[[^\]]+\]\s*=/.test(T.auditor));
 ck("original fuel restored after negative methods",lists.includes('module.vm.INSTRUCTION_FUEL[entry] == 65536')&&lists.includes('module.vm.BLOCK_FUEL[entry] == 8192'));
 ck("no extra validation profile or primitive rows inherited",!lists.includes('"source_correctness_profile"')&&!lists.includes('"primitive-conformance"'));
 const exceptionTotals={parses:0,calls:6,returns:0,instructions:20+97+73+95+71+37,blocks:2+13+11+13+11+7,loads:0+4+2+4+2+1,stores:0+2+4+2+4+0,internal_calls:0};
 ck("exact exception arithmetic without discarding memory effects",eq(exceptionTotals,{parses:0,calls:6,returns:0,instructions:393,blocks:57,loads:13,stores:12,internal_calls:0}));
 ck("normal partition and call delta",3416+1024+1160+16===5616&&5616+6===5622&&6+74+32===112);details.exception_contract_totals=exceptionTotals;
 const decoder=b=>{if(b>=48&&b<=57)return b-48;const p="abcdef".indexOf(String.fromCharCode(b).toLowerCase());return p>=0?p+10:-1;};
 let classification=0;for(let v=0;v<256;v++){const literal=v>=48&&v<=57?v-48:v>=65&&v<=70?v-55:v>=97&&v<=102?v-87:-1;ck("independent ASCII interval "+v,decoder(v)===literal);classification++;}details.independent_character_values=classification;
 return {schema:"heptakernel.hex-source-auditor-interface-peer.v1",state:"STATIC_INTERFACE_REVIEW_NOT_PROJECT_EXECUTION",checks,details,inputs:Object.fromEntries(Object.entries(T).map(([k,v])=>[k,id(v)])),scope:"Complete actual parent/child text inverses, unchanged I/O/Audit units, source-report and mixed scalar/arena consumer assertions, finite ASCII arithmetic. No Python, subject parser, VM, HIA, compiler, native, H or producer was run. Raw source evidence remains pending actual root release.",execution:{H:0,Python:0,project_parser:0,VM:0,HIA:0,compiler:0,native:0,producer:0,main:0}};
}