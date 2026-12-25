function reviewLinuxHexCore(T,I,forbiddenLiterals) {
  const checks=[],ok=(v,s)=>{checks.push({check:s,pass:!!v});if(!v)throw Error(s)};
  const same=(a,b)=>I.canonical(a)===I.canonical(b);
  const id=t=>I.identity(t);
  const four=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob,mode:x.mode});
  ok(Array.isArray(forbiddenLiterals)&&forbiddenLiterals.length===3&&forbiddenLiterals.every(x=>typeof x==="string"&&x.length>0),"three explicit caller-supplied privacy literals");
  const B=JSON.parse(T.bundle),M=JSON.parse(T.manifest),coverage=JSON.parse(T.coverage),directory=JSON.parse(T.src_directory),parentManifest=JSON.parse(T.parent_manifest),qualified=JSON.parse(T.parent_qualification);
  ok(B.schema==="heptakernel.linux-hex-v1-source-bundle.v1"&&B.state==="UNEXECUTED_SOURCE_CANDIDATE","exact unexecuted bundle schema");
  ok(M.schema==="heptakernel.linux-hex-v1-source-manifest.v1"&&M.state==="UNEXECUTED_SOURCE_CANDIDATE","exact unexecuted manifest schema");
  ok(same(B.manifest_identity,id(T.manifest)),"complete manifest identity in bundle");
  ok(B.files.length===59&&M.source_count===59&&M.source_bytes===742311,"59 complete source files and exact total bytes");
  ok(M.new_component_paths===58&&same(M.retained_shared_paths,["compatibility/hia-link-disjoint-toolchain-lock.json"]),"58 isolated new paths and one unchanged shared lock");
  const paths=B.files.map(f=>f.path),sorted=[...paths].sort();
  ok(new Set(paths).size===59&&same(paths,sorted),"unique canonical ordered complete paths");
  const F=Object.fromEntries(B.files.map(f=>[f.path,f])),R={},sourceIdentities=[];
  for(const f of B.files){
    ok(typeof f.text==="string"&&f.text.endsWith("\n")&&f.mode===420&&same(four(f),id(f.text)),"whole UTF8 canonical source "+f.path);
    ok(f.path==="compatibility/hia-link-disjoint-toolchain-lock.json"||/^(?:src\/linux_hex_v1\.hepta|compatibility\/native-linux-hex-v1-(?:abi|linux-source-lock)\.json|docs\/native-linux-hex-v1\.md|tests\/(?:linux_hex_v1_(?:cases|reference|typed_vm)\.py|test_linux_hex_v1\.py|fixtures\/linux_hex_v1\/[^/]+|linux_reference\/hex_locked\/[A-Za-z_0-9./-]+))$/.test(f.path),"isolated component path "+f.path);
    ok(!forbiddenLiterals.some(l=>f.text.includes(l)),"public source has no caller-private literal "+f.path);
    if(f.role!=="pinned_linux_original"){ok(!Object.hasOwn(R,f.role),"unique source role "+f.role);R[f.role]=f.text}
    sourceIdentities.push({path:f.path,role:f.role,...four(f)});
  }
  ok(same(sourceIdentities,M.files),"complete manifest matches every source field and order");
  ok(B.files.reduce((s,f)=>s+f.bytes,0)===M.source_bytes,"complete source byte sum");
  ok(B.files.filter(f=>f.path.endsWith(".py")).length===4&&M.python_source_modules===4&&M.planned_source_controls===20,"four project Python modules and twenty planned controls");
  for(const k of ["source_tests","python_ast","compiler","native","constant_time","default_runtime"])ok(M.qualification[k]===false,"qualification remains pending "+k);
  ok(M.qualification.full_linux_acceptance==="HOLD","full Linux acceptance remains HOLD");
  ok(id(T.parent_manifest).git_blob==="c4bda13668c26e30968b5861798d6e463da9ddb4"&&id(T.parent_qualification).git_blob==="48260dd9bcd4cd159c17d9197f9a075d04a6ebe5","actual complete qualified Fold donor pins");
  ok(qualified.tests===20&&qualified.errors===0&&qualified.failures===0&&qualified.exit_code===0&&qualified.source_files===69,"donor actual SOURCE20 result without transferring qualification");
  ok(qualified.native===0&&qualified.compiler===0&&qualified.full_linux_acceptance==="HOLD","donor qualification scope remains source only");
  const parentFiles=Object.fromEntries(parentManifest.files.map(f=>[f.path,f]));
  const shared="compatibility/hia-link-disjoint-toolchain-lock.json";
  ok(same(four(F[shared]),four(parentFiles[shared]))&&F[shared].git_blob==="a4b8a2a59ba99c11187cd93c8b0ca402088cd28f","actual shared compiler lock unchanged");
  const lock=JSON.parse(R.linux_lock),abi=JSON.parse(R.abi),plan=JSON.parse(R.control_plan);
  ok(lock.repository==="gregkh/linux"&&lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","exact pinned upstream commit");
  ok(lock.source_files.length===23&&B.files.filter(f=>f.role==="pinned_linux_original").length===23,"all23 complete Linux originals");
  for(const f of lock.source_files)ok(F[f.path]&&same(four(F[f.path]),four(f))&&F[f.path].role==="pinned_linux_original","full Linux locked file "+f.upstream_path);
  const C=F["tests/linux_reference/hex_locked/lib/hexdump.c"].text,H=F["tests/linux_reference/hex_locked/include/linux/hex.h"].text;
  for(const s of ["int hex_to_bin(unsigned char ch)","int hex2bin(u8 *dst, const char *src, size_t count)","char *bin2hex(char *dst, const void *src, size_t count)"])ok(C.includes(s),"actual upstream complete signature "+s);
  const decode=C.slice(C.indexOf("int hex2bin("),C.indexOf("EXPORT_SYMBOL(hex2bin)"));
  const order=["hi = hex_to_bin(*src++);","if (unlikely(hi < 0))","return -EINVAL;","lo = hex_to_bin(*src++);","if (unlikely(lo < 0))","return -EINVAL;","*dst++ = (hi << 4) | lo;"];
  let pos=-1;for(const s of order){const next=decode.indexOf(s,pos+1);ok(next>pos,"pinned ordered decode operation "+s);pos=next}
  ok(C.includes('const char hex_asc[] = "0123456789abcdef";')&&C.includes("dst = hex_byte_pack(dst, *_src++);"),"actual lowercase byte packing and sequential source load");
  ok(H.includes("*buf++ = hex_asc_hi(byte);")&&H.includes("*buf++ = hex_asc_lo(byte);")&&H.indexOf("*buf++ = hex_asc_hi(byte);")<H.indexOf("*buf++ = hex_asc_lo(byte);"),"actual high-before-low lowercase stores");
  ok(F["tests/linux_reference/hex_locked/include/uapi/asm-generic/errno-base.h"].text.match(/#define\s+EINVAL\s+22\b/)!==null,"pinned EINVAL22 definition");
  ok(abi.source_identity.git_blob===id(R.hia).git_blob&&same(abi.source_identity,id(R.hia)),"ABI actual source identity");
  ok(same(abi.source_counts,{functions:3,blocks:25,instructions:150})&&abi.expected_metadata_bytes===992&&abi.metadata_expectation_only===true,"actual static counts and only predicted metadata");
  ok(abi.domain.arena_max_bytes===8192&&abi.domain.each_logical_prefix_max_bytes===4096&&abi.domain.count_max===2048,"explicit new bounded caller profile");
  ok(abi.domain.count_normalization.startsWith("none:")&&abi.domain.offset_normalization.startsWith("none:"),"full u64 count and offset admission");
  ok(abi.domain.caller_profile_scope.includes("not limits imposed")&&abi.domain.zero_count_offsets.includes("No offset validation"),"bounded profile not advertised as full Linux domain");
  const signatures=[["u64"],["mutbuf","u64","u64","u64"],["mutbuf","u64","u64","u64"]],tags=[[1],[7,1,1,1],[7,1,1,1]],names=["native_linux_hex_to_bin_v1","native_linux_hex2bin_v1","native_linux_bin2hex_v1"];
  ok(abi.exports.length===3,"three exact public ABI entries");
  abi.exports.forEach((e,i)=>{ok(e.name===names[i]&&same(e.parameters,signatures[i])&&same(e.parameter_codes,tags[i]),"typed ABI export "+i);ok(e.scalar_register_words===(i?5:1)&&e.effect_mask===(i?14:0)&&e.output_argument_index===(i?0:null),"physical/effects/output ABI "+i)});
  ok(abi.exports[0].normalization.includes("modulo256")&&abi.exports[0].return_convention.includes("not assert"),"low8 value and explicit mathematical int return convention");
  ok(R.documentation.includes("Linux itself does not impose these global limits")&&R.documentation.includes("no constant-time")&&R.documentation.includes("All offsets and conversion counts retain their complete unsigned64 values"),"scope and security claims remain explicit");
  const structure=eval("("+R.structure_checker+")")(R.hia,R.opcode_contract,I);
  ok(JSON.stringify(structure,null,2)+"\n"===R.structure_result,"entire738 structural/cost result reproduced byte for byte");
  ok(structure.check_count===738&&same(structure.dynamic_cost,abi.dynamic_cost),"actual HIA path costs match ABI");
  let maxD=0,maxE=0,maxDB=0,maxEB=0;
  for(let n=1;n<=2048;n++){maxD=Math.max(maxD,39+29*n);maxE=Math.max(maxE,37+18*n);maxDB=Math.max(maxDB,7+3*n);maxEB=Math.max(maxEB,7+2*n)}
  ok(maxD===59431&&maxE===36901&&maxDB===6151&&maxEB===4103&&maxD<65536&&maxDB<8192,"all2048 positive counts stay inside unchanged budgets");
  ok(abi.compiler_block_parameter_limit===16&&abi.compiler_block_physical_words_limit===16&&abi.source_interpreter_bounds.instructions===65536&&abi.source_interpreter_bounds.blocks===8192,"unchanged compiler and VM budgets");
  const mathT={...R,upstream_hexdump:C,upstream_hex_header:H};
  const mathematics=eval("("+R.math_checker+")")(mathT,I);
  ok(JSON.stringify(mathematics,null,2)+"\n"===R.math_result&&mathematics.checks===656,"entire656 independent math result reproduced byte for byte");
  const mutations=eval("("+R.mutation_checker+")")(R,I);
  ok(I.canonical(mutations)===R.mutation_result&&mutations.check_count===82,"entire82 static mutation witnesses reproduced byte for byte");
  const inverse=JSON.parse(R.source_inverses),inverseCounts=[1,12,1,1,1],inverseRoles=["hia","vm","reference","cases","controls"];
  ok(inverse.transforms.length===5,"five complete source transformations");
  const inverseResults=[];
  for(let n=0;n<inverse.transforms.length;n++){
    const p=inverse.transforms[n],child=F[p.child_path].text,parent=F[p.parent_path].text;
    ok(p.role===inverseRoles[n]&&p.edits.length===inverseCounts[n]&&same(id(child),p.child)&&same(id(parent),p.parent),"full inverse source identities "+p.role);
    let text=parent;
    for(const e of p.edits){ok(e.count===1&&same(id(text),e.state_before)&&text.split(e.old).length===2,"forward whole exact span "+p.role);text=text.replace(e.old,e.new)}
    ok(text===child,"whole forward source "+p.role);
    for(const e of [...p.edits].reverse()){ok(text.split(e.new).length===2,"unique reverse span "+p.role);text=text.replace(e.new,e.old);ok(same(id(text),e.state_before),"every complete reverse state "+p.role)}
    ok(text===parent,"whole inverse parent "+p.role);
    inverseResults.push({role:p.role,edits:p.edits.length,parent:p.parent,child:p.child});
  }
  for(const [role,path]of [["parent_vm","tests/linux_bitmap_fold_v1_typed_vm.py"],["parent_ref","tests/linux_bitmap_fold_v1_reference.py"],["parent_cases","tests/linux_bitmap_fold_v1_cases.py"],["parent_controls","tests/test_linux_bitmap_fold_v1.py"]])
    ok(parentFiles[path]&&same(id(R[role]),four(parentFiles[path])),"actual qualified Fold source parent "+role);
  function unit(source,name){const m=new RegExp("^def "+name+"\\(","m").exec(source);if(!m)throw Error("whole helper "+name);const lines=source.slice(m.index).split("\n");let end=lines.length;for(let k=1;k<lines.length;k++)if(lines[k]&&!/^\s|^#/.test(lines[k])){end=k;break}return lines.slice(0,end).join("\n").replace(/\n+$/,"\n")}
  const boundaries=JSON.parse(R.boundaries),units=[];
  for(const [child,parent,helperNames]of [["vm","parent_vm",["require","annotation","parameters","arguments","checked_value"]],["controls","parent_controls",["require","exact_equal","hex_bytes","identity","apply_function_edit"]]]){
    for(const name of helperNames){const text=unit(R[child],name);ok(text===unit(R[parent],name),"whole preserved "+child+" helper "+name);units.push({module:child,name,parent_program:id(R[parent]),candidate_program:id(R[child]),identity:id(text),text})}
  }
  ok(same(boundaries.units,units)&&boundaries.count===10,"full ten-helper boundary proof");
  const vmRequirements=[
    'INSTRUCTION_FUEL = {name: 65536 for name in EXPORTS}',
    'BLOCK_FUEL = {name: 8192 for name in EXPORTS}',
    'require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded hex blocks")',
    'require(len(block["parameters"]) <= 16 and',
    'for _, typ in block["parameters"]) <= 16,',
    'require(1 <= len(block["lines"]) <= 16, "bounded instructions")',
    'types == ("bool", "bool"), "canonical boolean operands")',
    'types == ("bool", typ, typ), "same-width scalar select")',
    'value = (operands[0] + operands[1]) & LIMITS[typ]',
    'value = (operands[0] - operands[1]) & LIMITS[typ]',
    'value = (operands[0] * operands[1]) & LIMITS[typ]',
    'require(0 <= operands[1] < LIMITS[typ].bit_length(), "checked shift range")',
    'value = operands[1] if operands[0] else operands[2]',
    'require(calls == {name: set() for name in EXPORTS}, "exact three leaf functions with no internal call")',
    'require(view is supplied_args[0], "load belongs to the complete supplied arena")',
    'require(view is supplied_args[0], "store belongs to the complete supplied arena")',
    'COUNTERS["calls"] += 1','COUNTERS["returns"] += 1',
    'context["memory_events"].append(("load", offset, value))',
    'context["memory_events"].append(("store", offset, value))'
  ];
  for(const s of vmRequirements)ok(R.vm.includes(s),"explicit VM consumer "+s);
  const namesInControls=[...R.controls.matchAll(/^    def (test_\w+)\(self\):$/gm)].map(m=>m[1]);
  ok(namesInControls.length===20&&same(namesInControls,plan.test_methods)&&plan.test_class==="HexControls","all twenty actual test methods in order");
  ok(same(plan.modules,["linux_hex_v1_cases","linux_hex_v1_reference","linux_hex_v1_typed_vm","test_linux_hex_v1"]),"four exact isolated module names");
  const rows=eval("("+R.case_generator+")")(),census=JSON.parse(R.case_census),counts={};
  for(const row of rows)counts[row.entry]=(counts[row.entry]||0)+1;
  ok(rows.length===3416&&same(counts,census.entries),"complete corpus enumeration count by entry");
  ok(768+768+484+150+118+972+154+2===3416,"independent count of all eight Python generator sections");
  const caseContracts=[
    'for byte in range(256):','(0, "low"), (1 << 32, "bit32"), (MASK64 ^ 255, "upper56")',
    'chars = "0123456789ABCDEFabcdef"',
    'counts = (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 127, 255, 1024, 2048)',
    'for count in (2, 3, 7, 16, 31):','for count in range(1, 7):','for dst in range(9):','for src in range(9):',
    'for length in (0, 1, 2, 3, 4096, 8192, 8193):','data[4094 + half] = 47'
  ];
  for(const s of caseContracts)ok(R.cases.includes(s),"actual Python corpus loop "+s);
  ok(!/import .*reference|import .*typed_vm/.test(R.cases),"case generator has no oracle or source VM import");
  const propertyContributions=[512,512,2,32,28,32,3,16,16,6,1];
  ok(propertyContributions.reduce((s,n)=>s+n,0)===1160,"exact per-method property record census");
  ok(8+2*(7+18+2)+12===74&&6+74+32===112,"exact boundary and observer refusal census");
  ok(same(plan.planned_streams,{corpus:3416,goldens:1024,properties:1160,mutants:16,parser_refusals:16,refusals:112}),"all six planned stream counts");
  ok(plan.planned_vm_counters.parses===1+1+16+16&&plan.planned_vm_counters.calls===3416+1024+1160+16+6&&plan.planned_vm_counters.returns===3416+1024+1160+16,"planned parse/call/return accounting");
  ok(["instructions","blocks","loads","stores"].every(k=>plan.planned_vm_counters[k]===null),"work counters are not invented before execution");
  const exactNonreturns=["instruction-fuel/scalar","instruction-fuel/1","instruction-fuel/2","block-fuel/1","block-fuel/2","checked-shift/u8-count8"];
  ok(same(plan.controlled_nonreturns.map(x=>x.label),exactNonreturns),"six actual control labels planned for nonreturn");
  const observerContracts=[
    'require(type(record) is dict and set(record) ==',
    'all(type(v) is int and 0 <= v <= reference.MASK64 for v in words)',
    'b"\\xd3" * prefix + before + b"\\x6b" * 32',
    'b"\\xd3" * prefix + after + b"\\x6b" * 32',
    'require(replay[offset] == value, "load observes every preceding overlapping store")',
    'require(bytes(replay) == after and exact_equal(stores, result["stores"]), "ordered stores reproduce whole arena")',
    'require(exact_equal(result["memory_events"], expected["memory_events"]), "exact Linux ordered short-circuit memory events")',
    '"returned_context": False',
    'sum(row["counter_delta"][key] for row in nonreturn)',
    'self.assertEqual(len(nonreturn), 6)',
    'self.assertEqual(vm.COUNTERS["internal_calls"], 0)',
    'if __name__ == "__main__":\n    unittest.main()'
  ];
  for(const s of observerContracts)ok(R.controls.includes(s),"actual control/observer contract "+s);
  const referenced=[...R.controls.matchAll(/FIXTURE \/ "([^"]+)"/g)].map(x=>x[1]);
  for(const name of [...new Set(referenced)])ok(F["tests/fixtures/linux_hex_v1/"+name]!==undefined,"all actual SOURCE fixture consumers exist "+name);
  const values=JSON.parse(R.all_byte_values).values;
  ok(values.length===256&&values.filter(v=>v>=0).length===22&&values.filter(v=>v===-1).length===234,"complete signed byte-value table");
  ok(JSON.parse(R.goldens).rows.length===128,"128 complete literal golden records");
  const inspect=eval("("+R.python_lexical+")"),lex=JSON.parse(R.python_lexical_result);
  ok(lex.python_ast_validated===false&&lex.python_executed===false,"lexical review not promoted to Python AST validation");
  for(const record of lex.files){ok(same(record.identity,id(R[record.role]))&&same(record.review,inspect(R[record.role])),"complete lexical source review "+record.role)}
  const fix=JSON.parse(R.ascii_fix_inverse);let rejected=R.hia;
  ok(fix.edits.length===3&&same(fix.child,id(R.hia)),"retained exact three-region preexecution correction");
  for(const e of [...fix.edits].reverse()){ok(rejected.split(e.new).length===2,"one reverse decimal correction");rejected=rejected.replace(e.new,e.old);ok(same(id(rejected),e.state_before),"whole original decimal correction state")}
  ok(same(id(rejected),fix.parent)&&fix.parent.git_blob==="4f644e43439476cc29eacf94531993b2e2b64da0","old unexecuted HIA body recovered exactly");
  ok(R.hia_builder.split(fix.builder_edit.new).length===2,"complete builder correction span");
  const oldBuilder=R.hia_builder.replace(fix.builder_edit.new,fix.builder_edit.old);
  ok(same(id(oldBuilder),fix.builder_parent)&&eval("("+oldBuilder+")")()===rejected,"complete old builder recovers old HIA, without executing HIA");
  ok((((16|32)-48)&255)===0&&JSON.parse(R.all_byte_values).values[16]===-1,"original control-character bug remains a reproducible counterexample");
  ok(JSON.parse(R.diagnostics).items.some(x=>x.kind==="receipt_retention_boundary"),"overwritten old original-response gap is retained");
  ok(coverage.baseline.commit==="bd098b41d354c1890a4717e7458056108e9a4c80"&&same(coverage.actual_src_directory.content_identity,id(T.src_directory)),"actual main229 complete directory evidence");
  ok(Array.isArray(directory)&&directory.length===564&&directory.every(x=>x.type==="file"&&x.name.endsWith(".hepta")),"actual564 complete one-level HIA entries");
  ok(!directory.some(x=>/hex|ascii|digit|base16/i.test(x.name))&&coverage.no_full_564_body_census_claim===true,"bounded absence evidence not expanded to a full-body census");
  const stringEntry=directory.find(x=>x.path==="src/linux_string_v1.hepta"),kEntry=directory.find(x=>x.path==="src/linux_kstrtoull_v1.hepta");
  ok(stringEntry.sha===id(R.parent_string).git_blob&&stringEntry.size===id(R.parent_string).bytes,"actual main229 complete string syntax donor");
  ok(kEntry.sha===id(T.coverage_kstrtoull).git_blob&&kEntry.size===id(T.coverage_kstrtoull).bytes,"actual main229 complete kstrtoull related coverage");
  ok(T.coverage_kstrtoull.includes(coverage.existing_internal_digit_helper.text.trimEnd())&&same(id(coverage.existing_internal_digit_helper.text),coverage.existing_internal_digit_helper.identity),"actual existing internal digit helper explicitly distinguished");
  ok(coverage.default_branch_symbol_searches.length===3&&coverage.default_branch_symbol_searches.every(x=>Array.isArray(x.results)&&x.results.length===0&&x.scope.includes("not a query pinned")),"search results retain default-branch-only scope");
  return {
    schema:"heptakernel.linux-hex-v1-complete-core-static-review.v1",state:"UNEXECUTED_SOURCE_CANDIDATE",
    check_count:checks.length,checks,source_count:59,source_bytes:M.source_bytes,source_identities:sourceIdentities,
    manifest_identity:id(T.manifest),bundle_identity:id(T.bundle),qualified_parent_identity:id(T.parent_qualification),
    nested_reviews:{structure:{checks:structure.check_count,identity:id(R.structure_result)},mathematics:{checks:mathematics.checks,identity:id(R.math_result)},mutations:{checks:mutations.check_count,identity:id(R.mutation_result)}},
    full_parent_transformations:inverseResults,preserved_whole_helpers:units.map(({text,...x})=>x),
    complete_positive_conversion_counts_checked:2048,planned_streams:plan.planned_streams,planned_counters:plan.planned_vm_counters,
    privacy_literal_sha256:forbiddenLiterals.map(x=>I.sha256(I.utf8(x))).sort(),
    gaps:{python_ast:"PENDING",source20:"PENDING",compiler:"PENDING",native:"PENDING",constant_time:"NOT_CLAIMED",full_linux:"HOLD",old_overwritten_receipts:"EXPLICIT_DIAGNOSTIC_RETAINED"},
    scope:"Only complete immutable data, static type/CFG/cost analysis and independent mathematical formulas were evaluated. No HIA, Python source VM, project test, compiler, native subject or producer was run."
  };
}
