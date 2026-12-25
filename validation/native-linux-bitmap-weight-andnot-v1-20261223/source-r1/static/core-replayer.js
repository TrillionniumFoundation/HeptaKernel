function replayBitmapWeightAndNotCandidate(T,I,forbiddenLiterals){
 const pins={"bundle":{"bytes":1468582,"sha256":"9a7a0750fb19d55d57d468f4a74a4c2c67c870914b6a19e2fd349a3b9ca7260b","git_blob":"a502b92ba2baaf8764fc469b06750584981283ba","mode":420},"manifest":{"bytes":21741,"sha256":"508b51b79a65ebc8b3fd124be641ca04cabf1d21af5c0b0fd8525611006b50cb","git_blob":"194f029c9712e37b2d75d598ed327f5463eae6e7","mode":420},"discovery":{"bytes":8631,"sha256":"525f9d9d634ed2b7c0282dadc30f55e30737a94782f7a5d6e458ba1cc600783b","git_blob":"76e9331a64eb2e009be5cfd7c207527dd95cd4e2","mode":420},"structure_result":{"bytes":304666,"sha256":"26573a7c5b8d0843292dbff978346a19ac73366c6a920f8b73315938f0af411e","git_blob":"8327bc896788c579f46b83228b453574beb30751","mode":420},"census":{"bytes":1163277,"sha256":"4081a6e60fa22de66d08983d2a8bac7172efa0d813d2f2e121aa7ac5850bb473","git_blob":"f7e0069c8a08949f8a7a87172a853c990bdb4b48","mode":420},"census_correction":{"bytes":1723,"sha256":"a866354ec01b6983bac667384d6470db701db3db4d9ce7c33d2806467c990e56","git_blob":"98b77cebe043a7738c7101403cff6c5d229c5715","mode":420},"controls_static":{"bytes":1080,"sha256":"e4a6aa1111c65043dfb88221ca6f4f259c82691c66e9538de465c268a200500b","git_blob":"32043a8ee3c9ece1856b5c58d6ce0f2b89f5c711","mode":420},"qualified_predicates_final":{"bytes":710,"sha256":"9d7a526e90f5a1277ff1cad2ad6e5b812ac049513157990bc67382083c09889d","git_blob":"fbe1fb5a5487a596db57702d9f442903b2a3193d","mode":420},"qualified_predicates_result":{"bytes":10644,"sha256":"83ae1b35fbdd7b82b8cc08a054eb1bebf73c52c2d1c8cc9cce86beeeccc4a35b","git_blob":"9a74de294b4bd2edc3024109bcea1ae995b9c90d","mode":420},"qualified_replace_final":{"bytes":1378,"sha256":"32923ee9b190a08f95a4fad1f63d48d605a3fdb4fe717c82f5394d16459e44cb","git_blob":"ed0be84c6b796e2622083b532bc9845bbf7a9a15","mode":420},"qualified_replace_hia":{"bytes":24574,"sha256":"c20b50cbf8027a48bcfe6097a41cb3ac63b4b7a8c9d77a172cf5592997038120","git_blob":"e3fa80f234e1491eb87803385f0aa121d4a7d5a9","mode":420},"opcode_spec":{"bytes":20723,"sha256":"05d09dad1057b9a929389ac80de1fddf533652e63160434ace41818c22f0289b","git_blob":"eb2d086258503e6e4e9b5aa16ccb059eebe1d4b3","mode":420},"parent_hia_builder":{"bytes":7973,"sha256":"695df093d07cf5d8d74af252e136a59b6734d9fa1f1b7c65a8bc3e2834963621","git_blob":"780be415626d47a5bd6a9bc4846475fbd98a0708","mode":420},"hia_builder_inverse":{"bytes":22327,"sha256":"3be9ac9830212f182cdebd4852efc2332b8eb734b34b9ccdb898c5f78e4c6e51","git_blob":"b5fd6ca2f324a747820b3d4138a212cbd26cdfbd","mode":420},"parent_structure_checker":{"bytes":6471,"sha256":"6ead09271132b832e13d8011c86a691cab010460b57d663e9469a4e0c6accecf","git_blob":"69f61d1d9e74f97cc669f2eb4b72ca6720d4391b","mode":420},"structure_inverse":{"bytes":18630,"sha256":"ea51934cd6298c3fc9bf22e2ff857c3b8460689781c1d22cea2bf52483432ef2","git_blob":"7486dedd9edb8de6e269ee23c9d5ecf948445d03","mode":420},"parent_cost_checker":{"bytes":8898,"sha256":"56ba1a11111e2bb3acff854de3b579fabb40fe45551097644ecffc571d35691f","git_blob":"081bbe9711e8e65ab06d1a72836eae4ba0c06ad6","mode":420},"cost_inverse":{"bytes":20667,"sha256":"f6ae62c9006f75acb7790e3c757d5fbf91bc40392267a4657efd93ac1d2eefe4","git_blob":"0eac73238723cb3bede87f761f30bc95245e35f6","mode":420},"parent_semantic_tools":{"bytes":14010,"sha256":"d372116d1670d79919793a036e7cd93666c9f02669b43ae6489db11ab50762ae","git_blob":"2bfb6ad3273377f951796ad32df852d803400597","mode":420},"semantic_inverse":{"bytes":30466,"sha256":"d19d74ac66d0d98f0256b3f175a17f3b6303f18b9409d949bfc5f511a5b85f9b","git_blob":"70ea69a365c2ccc268a13ce8e853a47e6ad91cf8","mode":420},"parent_metadata_builder":{"bytes":9513,"sha256":"fece38176daf4e9f375cd745f437b4ae0bb744203de61404bf2ecc02ebf40416","git_blob":"f98bcc5fa0ea2e935d3a16e9e3d3654dcf50baff","mode":420},"metadata_builder_inverse":{"bytes":21220,"sha256":"ebb0a25c323ff884cc2be1993d0909d2662288587699b0cfe93e2ae848aaff9a","git_blob":"a4e38c405e806c8cb3bc12e97e44d0c3cdbe7cb5","mode":420}};
 const checks=[],ok=(name,truth)=>{checks.push({name,pass:!!truth});if(!truth)throw Error(name);};
 const equal=(a,b)=>I.canonical(a)===I.canonical(b);
 ok("exact role set",equal(Object.keys(T).sort(),Object.keys(pins).sort()));
 ok("caller explicitly supplies forbidden-literal list",Array.isArray(forbiddenLiterals)&&forbiddenLiterals.every(x=>typeof x==="string"&&x.length>0));
 for(const[role,id]of Object.entries(pins)){
  ok("complete public input "+role,typeof T[role]==="string"&&equal(I.identity(T[role]),id));
  ok("public input privacy "+role,forbiddenLiterals.every(x=>!T[role].includes(x)));
 }
 const B=JSON.parse(T.bundle),M=JSON.parse(T.manifest),D=JSON.parse(T.discovery),F=B.files;
 const fixture="tests/fixtures/linux_bitmap_weight_andnot_v1/";
 const body=path=>{if(!F[path]||typeof F[path].content!=="string")throw Error("source path "+path);return F[path].content;};
 const fx=name=>body(fixture+name),json=name=>JSON.parse(fx(name));
 ok("exact 68 isolated files",B.source_count===68&&M.source_count===68&&Object.keys(F).length===68&&M.files.length===68);
 ok("unexecuted status",B.state==="UNEXECUTED_H0_CANDIDATE"&&M.state===B.state);
 for(const row of M.files){
  ok("whole source identity "+row.path,equal(I.identity(body(row.path)),{bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob,mode:row.mode}));
  ok("new path and mode "+row.path,row.state_before===null&&row.mode===420&&/^(src|compatibility|docs|tests)\//.test(row.path)&&!row.path.includes(".."));
 }
 ok("source and manifest exact path set",equal(Object.keys(F).sort(),M.files.map(x=>x.path).sort()));
 ok("unchanged common infrastructure",!Object.keys(F).some(x=>x==="tests/linux_time64_native.py"||x==="Makefile"||x==="README.md"||x.includes("default_runtime")));
 const hia=body("src/linux_bitmap_weight_andnot_v1.hepta"),abi=JSON.parse(body("compatibility/native-linux-bitmap-weight-andnot-v1-abi.json")),lock=JSON.parse(body("compatibility/native-linux-bitmap-weight-andnot-v1-linux-source-lock.json"));
 const inverse=(parent,child,p,label)=>{
  ok(label+" original identity",equal(I.identity(parent),p.parent_identity));
  let state=parent;
  for(let i=0;i<p.edits.length;i++){
   const e=p.edits[i];ok(label+" complete before "+i,equal(I.identity(state),e.state_before));
   ok(label+" exact old span "+i,state.slice(e.position,e.position+e.old.length)===e.old);
   ok(label+" exact byte position "+i,I.utf8(state.slice(0,e.position)).length===e.byte_position);
   state=state.slice(0,e.position)+e.new+state.slice(e.position+e.old.length);
   ok(label+" complete after "+i,equal(I.identity(state),e.state_after));
  }
  ok(label+" full candidate",state===child&&equal(I.identity(child),p.candidate_identity));
  for(const e of p.edits.slice().reverse()){
   ok(label+" reverse exact new span "+e.label,state.slice(e.position,e.position+e.new.length)===e.new);
   state=state.slice(0,e.position)+e.old+state.slice(e.position+e.new.length);
   ok(label+" reverse full intermediate "+e.label,equal(I.identity(state),e.state_before));
  }
  ok(label+" entire original restored",state===parent);
 };
 const hiaBuilder=eval("("+fx("hia-builder.js.txt")+")"),built=hiaBuilder(fx("parent-predicates.hepta.txt"),I);
 ok("HIA actual full qualified parent build",built.hia===hia);
 ok("HIA full proof identical",equal(built.whole_inverse,json("hia-whole-inverse.json")));
 ok("complete donor regions identical",equal(built.donors,json("donor-regions.json").donors));
 inverse(fx("parent-predicates.hepta.txt"),hia,json("hia-whole-inverse.json"),"HIA13");
 ok("thirteen direct HIA edits",json("hia-whole-inverse.json").edits.length===13);
 let builderState=T.parent_hia_builder;const hp=JSON.parse(T.hia_builder_inverse);
 for(let j=0;j<hp.stages.length;j++){const p=hp.stages[j];let child=builderState;for(const e of p.edits)child=child.slice(0,e.position)+e.new+child.slice(e.position+e.old.length);inverse(builderState,child,p,"builder stage "+j);builderState=child;}
 ok("builder complete final",builderState===fx("hia-builder.js.txt"));
 for(const[a,b,p,n]of [
  [T.parent_structure_checker,fx("static-structure-checker.js.txt"),JSON.parse(T.structure_inverse),"structure5"],
  [T.parent_cost_checker,fx("static-cost-checker.js.txt"),JSON.parse(T.cost_inverse),"cost1"],
  [T.parent_semantic_tools,fx("semantic-tools.js.txt"),JSON.parse(T.semantic_inverse),"semantic1"],
  [T.parent_metadata_builder,fx("metadata-builder.js.txt"),JSON.parse(T.metadata_builder_inverse),"metadata1"],
  [fx("parent-typed-vm.py.txt"),body("tests/linux_bitmap_weight_andnot_v1_typed_vm.py"),json("typed-vm-whole-inverse.json"),"VM7"],
  [fx("parent-reference.py.txt"),body("tests/linux_bitmap_weight_andnot_v1_reference.py"),json("reference-whole-inverse.json"),"reference3"],
  [fx("parent-cases.py.txt"),body("tests/linux_bitmap_weight_andnot_v1_cases.py"),json("cases-whole-inverse.json"),"cases2"]
 ])inverse(a,b,p,n);
 const inspect=eval("("+fx("static-structure-checker.js.txt")+")"),structure=inspect(hia,I);
 ok("1299 frozen structure checks complete byte equality",structure.check_count===1299&&I.canonical(structure)===T.structure_result);
 ok("exact two fn and budget shape",structure.functions.length===2&&structure.max.typed_parameters===15&&structure.max.physical_parameters===16&&structure.max.instructions_per_block===16);
 const cost=eval("("+fx("static-cost-checker.js.txt")+")")(hia,inspect,I);
 ok("exact full cost reproduction",I.canonical(cost)===fx("static-cost.json"));
 ok("complete positive domains covered",cost.positive_normalized_domain_checks===65536&&cost.local_check_count===38);
 for(const row of cost.exports){
  ok("maximum exact "+row.entry,equal(row.maximum,{blocks:6153,instructions:64563,loads:8192,stores:0}));
  ok("limits not enlarged "+row.entry,row.remaining_budget.instructions===973&&row.remaining_budget.blocks===2039);
  ok("all refusal and zero paths load nothing "+row.entry,Object.values(row.short_paths).every(x=>x.buffer_loads===0));
 }
 const linuxFiles={};
 ok("36 exact locked Linux originals",lock.files.length===36&&lock.definitions.length===16);
 for(const row of lock.files){
  const content=body(row.local_path);linuxFiles[row.upstream_path]=content;
  ok("entire original Linux "+row.upstream_path,equal(I.identity(content),{bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob,mode:row.mode})&&row.commit===lock.commit&&row.repository===lock.repository);
 }
 for(const d of lock.definitions){
  const text=linuxFiles[d.upstream_path].split("\n").slice(d.start_line-1,d.end_line).join("\n");
  ok("complete upstream definition "+d.name,text===d.text&&I.identity(text).git_blob===d.git_blob&&I.identity(text).sha256===d.sha256&&I.utf8(text).length===d.bytes);
 }
 const metadata=eval("("+fx("metadata-builder.js.txt")+")")({parent_abi:fx("parent-abi.json"),parent_lock:fx("parent-linux-source-lock.json"),hia,cost,linux_files:linuxFiles},I);
 ok("ABI entire reproduction",metadata.abi_text===body("compatibility/native-linux-bitmap-weight-andnot-v1-abi.json"));
 ok("lock entire reproduction",metadata.lock_text===body("compatibility/native-linux-bitmap-weight-andnot-v1-linux-source-lock.json"));
 for(const[k,p]of [["abi",metadata.abi_inverse],["lock",metadata.lock_inverse]]){
  const proof=k==="abi"?json("abi-whole-inverse.json"):json("linux-lock-whole-inverse.json");
  ok(k+" complete proof equality",equal(p,proof));
  ok(k+" full parent text inverse",p.whole_text_edit.position===0&&p.whole_text_edit.old===p.original_complete_text&&p.whole_text_edit.new===p.candidate_complete_text&&equal(I.identity(p.original_complete_text),p.parent_identity)&&equal(I.identity(p.candidate_complete_text),p.candidate_identity));
 }
 ok("exact ABI",abi.export_count===2&&abi.expected_metadata_bytes===672&&abi.import_count===0&&abi.exports.every(x=>equal(x.parameter_codes,[6,1,1])&&x.scalar_register_words===4&&x.effect_mask===10&&x.output_argument_index===null));
 ok("full paired arena and extent domain",abi.input.capture_max_bytes===8192&&abi.input.logical_bitmap_max_bytes===4096&&abi.input.max_nbits===32768&&abi.input.right_source_slice_may_overlap_left===true);
 const semantics=eval("("+fx("semantic-tools.js.txt")+")")(I),corpus=semantics.buildCorpus();
 ok("full exact 220 corpus reproduction",I.canonical(corpus)===fx("semantic-corpus.json"));
 const semantic=semantics.verifyCorpus(fx("semantic-corpus.json"));
 ok("all semantic controls exact",I.canonical(semantic)===fx("semantic-controls.json"));
 ok("complete finite math coverage",semantic.check_count===683&&semantic.exhaustive_byte_pairs===65536&&semantic.exhaustive_low16_swar===65536&&semantic.full_32bit_tail_mask_vectors===320&&semantic.strict_refusals.length===20);
 const census=eval("("+fx("case-census-checker.js.txt")+")")(body("tests/linux_bitmap_weight_andnot_v1_cases.py"),semantics,I);
 ok("complete 2042 cases census exact",I.canonical(census)===T.census);
 ok("planned offsets only",census.case_count===2042&&census.planned_eight_offset_calls===16336&&census.planned_complete_root_and_guards_one_state_bytes===7847032&&census.new_VM_calls===0&&census.new_native_calls===0);
 const correction=JSON.parse(T.census_correction),cp=correction.complete_inverse;let old=fx("case-census-checker.js.txt");for(const e of cp.edits.slice().reverse())old=old.slice(0,e.position)+e.old+old.slice(e.position+e.new.length);
 inverse(old,fx("case-census-checker.js.txt"),cp,"reader-only census BigInt correction");
 const controls=body("tests/linux_bitmap_weight_andnot_v1_controls.py"),plan=json("control-plan.json"),methods=[...controls.matchAll(/^    def (test_\d+_[^(]+)/gm)].map(x=>"linux_bitmap_weight_andnot_v1_controls.WeightAndNotControls."+x[1]);
 ok("20 explicit future methods",methods.length===20&&equal(methods,plan.methods));
 ok("six exact planned list counts",equal(plan.planned_list_counts,{OBSERVATIONS:2042,GOLDEN_OBSERVATIONS:220,REFUSAL_OBSERVATIONS:172,FUEL_OBSERVATIONS:6,PARSER_REFUSALS:9,DOMAIN_REFUSALS:22}));
 ok("normal list plan arithmetic",16+8+8+6+12+84+16+2+20===172);
 ok("fuel/call plan arithmetic",2042+220+172+8+2===2444&&2444-6===2438&&1+2+9===12);
 ok("no claimed future execution",Object.values(plan.execution).every(x=>x===0)&&plan.status==="UNEXECUTED");
 const vm=body("tests/linux_bitmap_weight_andnot_v1_typed_vm.py"),pvm=fx("parent-typed-vm.py.txt");
 function pyFunction(t,name){const re=new RegExp("^def "+name+"\\(","m"),m=re.exec(t);if(!m)throw Error("function "+name);let end=t.indexOf("\ndef ",m.index+1);if(end<0)end=t.length;return t.slice(m.index,end);}
 for(const name of ["require","annotation","parameters","arguments","checked_value"])ok("whole preserved VM helper "+name,pyFunction(vm,name)===pyFunction(pvm,name));
 for(const name of ["raw_word","byte_view"])ok("whole preserved reference helper "+name,pyFunction(body("tests/linux_bitmap_weight_andnot_v1_reference.py"),name)===pyFunction(fx("parent-reference.py.txt"),name));
 for(const name of ["row","cloned_arguments"])ok("whole preserved cases helper "+name,pyFunction(body("tests/linux_bitmap_weight_andnot_v1_cases.py"),name)===pyFunction(fx("parent-cases.py.txt"),name));
 const donorVM=fx("qualified-u8-typed-vm.py.txt");
 const guard='                    elif op in ("bit.and", "bit.or"):\n                        require(raw_annotation is None and typ in ("u64", "u8") and types == (typ, typ), "same-width bit operation types")\n                    elif op == "bit.not":\n                        require(raw_annotation is None and typ in ("u64", "u8") and types == (typ,), "same-width unary complement type")';
 const evalNot='                    elif op == "bit.not":\n                        value = (~operands[0]) & LIMITS[typ]\n';
 ok("qualified u8 parse guard exact complete donor span",vm.includes(guard)&&donorVM.includes(guard));
 ok("qualified u8 complement exact execution donor span",vm.includes(evalNot)&&donorVM.includes(evalNot));
 ok("actual published donor HIA contains u8 complement",T.qualified_replace_hia.includes(":u8 = bit.not("));
 ok("closed opcode unary integer same-width contract",T.opcode_spec.includes('OpcodeSpec("bit.not", ("integer",), ("=0",), semantic_rule="bit_not")'));
 ok("closed opcode generated same-width binary bitops",T.opcode_spec.includes('for operator in ("and", "or", "xor"):\n        rows.append(OpcodeSpec("bit." + operator, ("integer", "=0"), ("=0",), semantic_rule="bit_" + operator))'));
 ok("closed opcode integer widths include unsigned8",T.opcode_spec.includes('WIDTHS = MappingProxyType({**{f"{s}{n}": n for s in ("i", "u") for n in (8, 16, 32, 64)}'));
 const pred=JSON.parse(T.qualified_predicates_final),rep=JSON.parse(T.qualified_replace_final);
 ok("actual qualified Predicates four phases only parent",pred.actual_phases===4&&pred.completed_native_calls===90528&&pred.saved_calls===90528);
 ok("actual qualified Replace u8 donor phases",rep.status==="ACTUAL_PREP_BUILD_HOST_SAVED_PASS"&&rep.actual_subject_calls===26624&&Object.keys(rep.root_PHASES).length===4);
 ok("parent qualification is not new qualification",abi.qualification.state==="UNEXECUTED_H0_CANDIDATE"&&abi.qualification.parent_qualification_not_inherited===true&&abi.parent_constraints.weight_and_execution_qualification_inherited===false);
 ok("fresh full-source absence evidence",D.no_existing_named_export===true&&D.complete_existing_bitmap_sources.length===12&&D.actual_read_scope.all_four_trees_untruncated===true&&D.review_basis.commit===M.review_basis.commit);
 const negativeSpans=[
 ['l0_inverse:u8 = bit.not(l0_right8)','l0_inverse:u64 = bit.not(l0_right8)'],
 ['l0_inverse:u8 = bit.not(l0_right8)','l0_inverse:u8 = bit.not(l0_right8,l0_left)'],
 ['l0_both:u8 = bit.and(l0_left,l0_inverse)','l0_both:bool = bit.and(l0_left,l0_inverse)'],
 ['effects(read,trap)','effects(write,trap)'],
 ['l0_left:u8 = buffer.load(l0_data,l0_at)','l0_left:u8 = buffer.load(l0_data,l0_word)'],
 ['block return_zero()','block return_zero(unexpected:u64)']
 ];
 const refusals=[];
 for(const[old,next]of negativeSpans){ok("typed negative original span "+old,hia.includes(old));const at=hia.indexOf(old),text=hia.slice(0,at)+next+hia.slice(at+old.length);let error=null;try{inspect(text,I);}catch(e){error=String(e);}ok("static typed negative rejected "+old,error!==null);refusals.push({old,new:next,mutant_identity:I.identity(text),error});}
 const caught=new Set();for(const[left,right]of [[255,255],[255,0],[170,85],[128,0]]){let expected=0;for(let bit=0;bit<8;bit++)expected+=((left>>bit)&1)&&!((right>>bit)&1)?1:0;const pop=n=>{let c=0;for(let bit=0;bit<8;bit++)c+=(n>>bit)&1;return c;};for(const[name,value]of Object.entries({AND:pop(left&right),OR:pop(left|right),"NOT-left":pop((255-left)&right),boolean:+!!(left&~right)}))if(value!==expected)caught.add(name);}
 ok("four independent semantic mistakes distinguished",equal([...caught].sort(),["AND","OR","NOT-left","boolean"].sort()));
 return {schema:"heptakernel.bitmap-weight-andnot-complete-static-replay.v1",status:"PASS_STATIC_AND_MATH_ONLY",check_count:checks.length,checks,
 input_count:Object.keys(pins).length,input_bytes:Object.values(pins).reduce((a,x)=>a+x.bytes,0),
 source_count:68,source_bytes:M.files.reduce((a,x)=>a+x.bytes,0),whole_inverse_groups:13,
 structure_checks:structure.check_count,exact_cost_local_checks:cost.local_check_count,positive_normalized_domain_checks:cost.positive_normalized_domain_checks,
 semantic_checks:semantic.check_count,byte_pairs:65536,low16_swar:65536,tail_mask_vectors:320,
 complete_generated_cases:census.case_count,typed_negative_controls:refusals,
 planned_source_test_methods:20,planned_source_calls:2444,planned_source_returns:2438,planned_native_calls:16336,
 bounds:{instructions:64563,blocks:6153,loads:8192,stores:0,typed_parameters:15,physical_parameters:16},
 original_scope:{HIA_executions:0,VM_executions:0,Python_controls_executed:0,compiler_invocations:0,native_calls:0,H_calls:0,main_writes:0},
 qualification:"The direct qualified parents retain their original results; static WeightAnd is explicitly unqualified. This candidate has not obtained SOURCE20, adapter16 or any native result."};
}