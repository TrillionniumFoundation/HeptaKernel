function reviewBitmapReplaceSourceOuter(texts, workspace, I) {
  const checks=[];
  const check=(ok,label,details=null)=>{checks.push({label,passed:!!ok,...(details===null?{}:{details})});if(!ok)throw Error(label);};
  const equal=(a,b)=>I.canonical(a)===I.canonical(b);
  const ident=(a,b)=>["bytes","sha256","git_blob","mode"].every(k=>a[k]===b[k]);
  const parse=role=>JSON.parse(texts[role]);
  function unit(text,name,level=0,isClass=false){
    const lead=" ".repeat(level),needle=lead+(isClass?"class ":"def ")+name+(isClass?":":"("),lines=text.split(/(?<=\n)/);
    const at=lines.findIndex(line=>line.startsWith(needle));if(at<0)throw Error("missing complete unit "+name);
    let end=at+1;while(end<lines.length){const line=lines[end];if(line.trim()&&!line.startsWith(lead+"    "))break;end++;}
    return lines.slice(at,end).join("");
  }
  function inverse(proof,parent,candidate,count,editKeys,label){
    check(ident(I.identity(parent),proof.parent_identity)&&ident(I.identity(candidate),proof.candidate_identity),label+" whole identities");
    check(Array.isArray(proof.edits)&&proof.edits.length===count,label+" complete edit count");
    let current=parent;
    for(const [index,e]of proof.edits.entries()){
      check(equal(Object.keys(e).sort(),editKeys)&&Number.isInteger(e.position)&&e.position>=0&&
        typeof e.label==="string"&&typeof e.old==="string"&&e.old.length>0&&typeof e.new==="string"&&e.old!==e.new&&
        (!Object.hasOwn(e,"count")||(typeof e.count==="number"&&e.count===1))&&
        current.split(e.old).length===2&&current.slice(e.position,e.position+e.old.length)===e.old,label+" exact region "+index);
      current=current.slice(0,e.position)+e.new+current.slice(e.position+e.old.length);
    }
    check(current===candidate,label+" whole forward");
    for(const [index,e]of [...proof.edits].reverse().entries()){
      check(current.slice(e.position,e.position+e.new.length)===e.new,label+" reverse region "+index);
      current=current.slice(0,e.position)+e.old+current.slice(e.position+e.new.length);
    }
    check(current===parent,label+" whole reverse");
  }
  const spec=parse("spec"),parentSpec=parse("parent-spec"),selection=parse("selection-template"),bundle=parse("bundle");
  check(I.sha256(I.utf8(workspace))===spec.binding_sha256.workspace,"explicit existing workspace identity");
  check(bundle.schema==="heptakernel.bitmap-replace.v1-complete-source-bundle.v1"&&bundle.status==="UNEXECUTED"&&
    bundle.source_count===53&&bundle.inputs.length===53,"actual53 six-field source-array schema");
  const sourceByPath=Object.fromEntries(bundle.inputs.map(row=>[row.path,row.text]));
  const selected=Object.fromEntries(selection.files.map(row=>[row.path,row]));
  check(Object.keys(sourceByPath).length===53&&Object.keys(selected).length===53,"complete unique source mapping");
  for(const row of bundle.inputs)check(equal(Object.keys(row).sort(),["bytes","git_blob","mode","path","sha256","text"])&&
    ident(I.identity(row.text),row)&&ident(row,selected[row.path]),"frozen original source "+row.path);
  check(bundle.inputs.reduce((sum,row)=>sum+row.bytes,0)===2306294,"all53 source byte total");
  check(selection.author_pins.length===42&&selection.author_pins.every(row=>ident(row,selected[row.path])),"42 original author data pins");
  check(new Set(selection.author_pins.map(row=>row.path)).size===42,"all42 pin paths distinct");
  const hia=sourceByPath["src/linux_bitmap_replace_v1.hepta"];
  const abi=JSON.parse(sourceByPath["compatibility/native-linux-bitmap-replace-v1-abi.json"]);
  const lockPath=Object.keys(sourceByPath).find(path=>path.endsWith("linux-source-lock.json"));
  const lock=JSON.parse(sourceByPath[lockPath]);
  check(equal(Object.keys(lock).sort(),["commit","definitions","exact_source_notes","files","repository","schema","scope","selected_functions"]),
    "actual flat eight-key Linux lock");
  check(lock.repository==="gregkh/linux"&&lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"&&
    lock.files.length===23&&lock.definitions.length===12,"fixed upstream and complete23/12 regions");
  for(const row of lock.files)check(equal(Object.keys(row).sort(),["bytes","git_blob","local_path","mode","sha256","upstream_path"])&&
    row.local_path==="tests/linux_reference/bitmap_replace_locked/"+row.upstream_path&&ident(row,selected[row.local_path]),"actual Linux row "+row.upstream_path);
  for(const row of lock.definitions){
    const parent=sourceByPath["tests/linux_reference/bitmap_replace_locked/"+row.upstream_path];
    check(equal(Object.keys(row).sort(),["bytes","first_line","git_blob","mode","sha256","text","upstream_path"])&&
      !/[^\x00-\x7f]/.test(parent)&&parent.split(row.text).length===2&&
      parent.slice(0,parent.indexOf(row.text)).split("\n").length===row.first_line&&ident(I.identity(row.text),row),
      "complete definition byte/line consumer "+row.upstream_path+":"+row.first_line);
  }
  check(equal(abi,selection.abi_expected)&&abi.source_identity.bytes===I.identity(hia).bytes&&
    abi.source_identity.sha256===I.identity(hia).sha256&&abi.source_identity.git_blob===I.identity(hia).git_blob&&
    Object.keys(abi.source_identity).length===3,"actual ABI three-field source identity");
  check(abi.exports.length===2&&abi.expected_metadata_bytes===672&&abi.exports.every(row=>
    equal(row.parameter_codes,[7,1,1,1])&&row.scalar_register_words===5&&row.effect_mask===14&&row.output_argument_index===0),
    "two five-word single-arena exports,672-byte expected metadata");
  const staticShape=eval("("+sourceByPath["tests/fixtures/linux_bitmap_replace_v1/static-shape-checker.js.txt"]+")");
  const bridge=eval("("+texts["shape-bridge"]+")");
  const shapes=bridge(hia,staticShape);
  check(equal(shapes,selection.hia_shape_census),"PREP detailed inert shape consumer exactly matches all frozen fields");
  for(const row of shapes)check(row.maximum_typed<=16&&row.maximum_physical<=16&&row.maximum_block_instructions<=16,"unchanged compiler caps "+row.entry);
  for(const row of selection.lineages){
    const proof=JSON.parse(sourceByPath[row.proof.path]),metadata=Object.fromEntries(Object.entries(proof).filter(([key])=>key!=="edits"));
    check(equal(Object.keys(proof).sort(),row.proof_keys)&&equal(metadata,row.proof_metadata),"actual proof top-level schema "+row.role);
    inverse(proof,sourceByPath[row.parent.path],sourceByPath[row.candidate.path],row.edits,row.edit_keys,"core "+row.role);
    for(const name of selection.whole_unchanged_functions[row.role]||[]){
      const before=unit(sourceByPath[row.parent.path],name).trimEnd(),after=unit(sourceByPath[row.candidate.path],name).trimEnd();
      check(before===after,"whole preserved core function "+row.role+"."+name);
    }
  }
  for(const [role,count]of[["prepare",4],["auditor",6],["bootstrap",2],["assembler",1],["selection",1],["spec",1]]){
    const current=role==="selection"?"selection-template":role;
    const parent=role==="selection"?"parent-selection":"parent-"+role;
    inverse(parse(role+"-inverse"),texts[parent],texts[current],count,["count","label","new","old","position"],"outer "+role);
  }
  const helperProof=parse("helper-proof");
  check(helperProof.count===22&&helperProof.rows.length===22,"all22 complete outer units");
  for(const row of helperProof.rows){
    const before=unit(texts["parent-"+row.role],row.name,row.nested?4:0,!!row.complete_class);
    const after=unit(texts[row.role],row.name,row.nested?4:0,!!row.complete_class);
    check(before===after&&after===row.complete_equal_body&&ident(I.identity(after),row.candidate)&&ident(row.parent,row.candidate),
      "complete outer helper "+row.role+"."+row.name);
  }
  const controls=sourceByPath["tests/test_linux_bitmap_replace_v1.py"];
  check(equal([...controls.matchAll(/^    def (test_[A-Za-z_0-9]+)\(self\):$/gm)].map(match=>match[1]),selection.test_methods)&&
    selection.test_methods.length===20,"all20 original named control methods retained");
  check(equal(Object.keys(sourceByPath).filter(path=>path.endsWith(".py")).map(path=>path.split("/").pop().slice(0,-3)).sort(),selection.expected_project_modules),
    "allfive concrete project modules");
  const semantic=JSON.parse(sourceByPath["tests/fixtures/linux_bitmap_replace_v1/semantic-mutants.json"]);
  const parser=JSON.parse(sourceByPath["tests/fixtures/linux_bitmap_replace_v1/parser-refusals.json"]);
  for(const [kind,rows,plans]of[["semantic",semantic.observations,selection.mutation_plan],["parser",parser.rows,selection.parser_plan]]){
    check(rows.length===plans.length&&rows.length===(kind==="semantic"?50:32),"complete original "+kind+" descriptors");
    for(const [index,row]of rows.entries()){
      const start=hia.indexOf("fn "+row.entry+"("),end=hia.indexOf("\nend\n",start)+5,region=hia.slice(start,end);
      check(equal(row,plans[index].descriptor)&&region.split(row.old).length===2,"original descriptor and unique scoped region "+kind+index);
      const changed=hia.slice(0,start)+region.replace(row.old,row.new)+hia.slice(end);
      check(ident(I.identity(changed),plans[index].mutated_source),"whole original mutated source identity "+kind+index);
    }
  }
  const literal=sourceByPath["tests/fixtures/linux_bitmap_replace_v1/literal-goldens.py.txt"];
  const facts=[...literal.matchAll(/^    \("([^"]+)", "([^"]+)", "([0-9a-f]*)", ([0-9]+), ([0-9]+), ([0-9]+), ([0-9]+), (None|[0-9]+), "([0-9a-f]*)"\),$/gm)];
  check(facts.length===128&&facts.filter(row=>row[8]==="None").length===20&&
    new Set(facts.map(row=>row[1]+"/"+row[2])).size===128,"actual128 original nine-field literal schema and20 refusals");
  check(facts.every(row=>[4,5,6,7].every(index=>BigInt(row[index])>=0n&&BigInt(row[index])<1n<<64n)),
    "all original literal carriers stay full-width decimal integers");
  check(selection.planned_counter_subset.parses===83&&selection.planned_counter_subset.calls===6104&&
    selection.planned_counter_subset.returns===6098&&selection.planned_admitted_nonreturns.total===6,
    "original nonreturn deficit stays six; all counters remain plans");
  for(const fragment of ['"instructions"], sum(row["instructions"] for row in returned) + 44',
    '"blocks"], sum(row["blocks"] for row in returned) + 14',
    '("corpus", CORPUS_OBSERVATIONS), ("goldens", GOLDEN_OBSERVATIONS)',
    '("properties", PROPERTY_OBSERVATIONS), ("mutants", MUTANT_OBSERVATIONS)',
    '("parser-refusals", PARSER_OBSERVATIONS)',
    '("python-observer-pin-refusals", REFUSAL_OBSERVATIONS)'])
    check(controls.includes(fragment),"original core report/counter contract "+fragment);
  function assemble(spec,role){
    const bindings={workspace,base:workspace+spec.binding_recipe.base_suffix,
      prep_key:spec.binding_recipe.prep_key,source_key:spec.binding_recipe.source_key};
    const prefix=role?"parent-":"";
    const map={"bootstrap.py":texts[prefix+"bootstrap"],"prepare.py":texts[prefix+"prepare"],
      "selection-template.json":texts[prefix+(role?"selection":"selection-template")],
      "source-audit.py":texts[prefix+"auditor"],"source-bundle.json":texts[role?"parent-bundle":"bundle"]};
    return eval(texts[prefix+"assembler"])(spec,map,bindings,I);
  }
  const parentAssembly=assemble(parentSpec,true),assembly=assemble(spec,false);
  check(I.identity(parentAssembly.prep_request_raw).git_blob==="ad9b533a4b42f077d6f5b61abf9364d4fef46c7c"&&
    I.identity(parentAssembly.source_request_raw).git_blob==="fa05e3c91bcc10e553c3bd3995b0e6decc2db674","full original actually-qualified Cut47 requests independently restored");
  check(I.identity(assembly.prep_request_raw).git_blob==="ac874ea6b564c79b251feec6bc0206fc4e465807"&&
    I.identity(assembly.source_request_raw).git_blob==="c7239f23f7d274e979b22e184eaa252adcd91e04","both new complete computed-only requests");
  const projection=eval("("+texts["projection-helper"]+")"),privateBindings={workspace};
  for(const [role,field]of[["prep-request","prep_request_raw"],["source-request","source_request_raw"],["selection-exact","selection_raw"],["inputs-exact","predicted_inputs_raw"]])
    check(projection("restore",parse(role+"-projection"),privateBindings,I)===assembly[field],"full original lexical projection "+role);
  const requestProof=JSON.parse(projection("restore",parse("request-inverse-projection"),privateBindings,I));
  for(const row of requestProof.phases){
    const field=row.phase==="PREP"?"prep_request_raw":"source_request_raw",
      original=JSON.parse(parentAssembly[field]),candidate=JSON.parse(assembly[field]),forward={...original},reverse={...candidate};
    check(ident(I.identity(parentAssembly[field]),row.parent_identity)&&ident(I.identity(assembly[field]),row.candidate_identity),
      row.phase+" whole exact request proof identities");
    check(equal(Object.keys(original).sort(),row.request_fields)&&equal(Object.keys(candidate).sort(),row.request_fields),
      row.phase+" exact original and candidate field sets");
    for(const e of row.edits){check(equal(original[e.field],e.before)&&equal(candidate[e.field],e.after),row.phase+" complete field "+e.field);
      forward[e.field]=e.after;reverse[e.field]=e.before;}
    check(I.canonical(forward)===assembly[field]&&I.canonical(reverse)===parentAssembly[field],row.phase+" complete request forward/reverse equality");
  }
  const prep=JSON.parse(assembly.prep_request_raw),source=JSON.parse(assembly.source_request_raw);
  check(prep.memory_max_bytes===1073741824&&source.memory_max_bytes===1073741824&&prep.timeout_seconds===300&&
    source.timeout_seconds===1200&&prep.nice===10&&source.nice===10&&!Object.hasOwn(prep,"cpu_quota_percent")&&
    !Object.hasOwn(source,"cpu_quota_percent")&&!Object.hasOwn(source,"stdin"),"all original limits and omitted fields retained");
  check(I.utf8(prep.stdin).length===619440&&I.utf8(prep.stdin).length<=1048576,"exact bounded PREP stdin");
  const payload=JSON.parse(prep.stdin);
  check(payload.files.length===3&&!payload.files.some(row=>row.name==="source-bundle.json"),"three inline programs/selection; source bundle remains external");
  const bootstrapExpected=JSON.parse(/EXPECTED = json.loads\(r'''([\s\S]*?)'''\)/.exec(texts.bootstrap)[1]);
  for(const row of payload.files)check(ident(I.identity(row.content),row)&&ident(row,bootstrapExpected[row.name]),"bootstrap exact inline consumer "+row.name);
  check(ident(I.identity(texts.bundle),bootstrapExpected["source-bundle.json"]),"bootstrap whole source bundle consumer");
  const parts=JSON.parse(/EXTERNAL_BUNDLE_PARTS = json.loads\(r'''([\s\S]*?)'''\)/.exec(texts.bootstrap)[1]);
  check(equal(parts,payload.external_bundle.parts)&&equal(parts,spec.external_bundle.parts.map(({name,identity})=>({name,identity}))),"allthree fixed external part consumer identities");
  const plan=eval("("+texts["staging-helper"]+")")(assembly,I);
  check(plan.parts.length===3&&plan.parts.map(row=>row.identity.bytes).join(",")==="900000,900000,633094"&&
    plan.parts.every(row=>row.write_request.expected_version==="absent"&&row.identity.mode===384)&&
    ident(plan.whole_identity,I.identity(texts.bundle))&&plan.process_starts===0,"data-only exact original staging proposal; zero writes or processes");
  return {schema:"heptakernel.bitmap-replace.outer-pure-review.v1",status:"STATIC_PASS_NOT_EXECUTION",check_count:checks.length,
    checks,computed_requests:assembly.computed,source_files:53,source_bytes:2306294,original_core_unchanged:true,
    whole_outer_inverse_counts:{prepare:4,auditor:6,bootstrap:2,assembler:1,selection:1,spec:1},
    whole_outer_units:22,source_tests_executed:0,HIA_VM_calls:0,process_starts:0,H_calls:0,
    limitations:["Only inert source text, original schema, complete-byte transformations and pure JS assembly were checked.",
      "PREP AST/module checks and SOURCE20 all-list/audit/counter postconditions remain unexecuted. No static result substitutes for those original phases."]};
}
