/* Independent comparison of saved original98 ELF data.
 * Derived from e507c47313b0340b23f1e13441841117abb503e2 main and
 * 63f85384b3175342ee32e2003afee36ad24f670e verify_link.
 * Consumes byte arrays and the frozen generic ELF data readers only.
 * No filesystem, process, source interpreter, native loading or instruction execution.
 */
function compareOriginal98GraphData(graphFiles, retiredFiles, readers, hashBytes) {
  const need=(ok,why)=>{if(!ok)throw Error("original98 saved data: "+why);};
  const equal=(a,b)=>{
    if(typeof a!==typeof b)return false;
    if(a===null||b===null||typeof a!=="object")return a===b;
    if(Array.isArray(a)!==Array.isArray(b))return false;
    const ak=Object.keys(a).sort(),bk=Object.keys(b).sort();
    return ak.length===bk.length&&ak.every((k,i)=>k===bk[i]&&equal(a[k],b[k]));
  };
  const identical=(a,b,why)=>need(equal(a,b),why);
  const ascii=bytes=>{
    let s="";
    for(let i=0;i<bytes.length;i++){need(bytes[i]<128&&bytes[i]!==0,"ASCII JSON");s+=String.fromCharCode(bytes[i]);}
    return s;
  };
  const hex=bytes=>Array.from(bytes,x=>x.toString(16).padStart(2,"0")).join("");
  const identityOnly=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
  const byteEqual=(a,b,why)=>readers.bytesEqual(a,b,why);
  const inputCopies=[];
  function read(name,expected,expectedMode=384) {
    const row=graphFiles.get(name);
    need(row&&row.bytes instanceof Uint8Array,"complete raw graph member "+name);
    need(row.mode===expectedMode,"original member mode "+name);
    const identity=hashBytes(row.bytes);
    if(expected)identical(identity,identityOnly(expected),"whole original graph file "+name);
    inputCopies.push({path:name,...identity,mode:row.mode});
    return row.bytes;
  }
  const rawReport=read("report.json",{
    bytes:399799,sha256:"799380622ade03e3d472840292cea28df097a4ccb37d63d2317cf30c8826502e",
    git_blob:"1ddd2018e10e2f8509c95115ab4b9b9d8dcbc467"});
  const report=JSON.parse(ascii(rawReport));
  need(report.schema==="heptakernel.combined-outline-vm-account-analysis-graph.v1"&&report.status==="PASS","original schema/status");
  need(report.candidate_object_count===98&&report.unique_exports===109&&report.import_record_count===93&&
    report.actual_external_CALL_relocations===130&&report.actual_static_linker_calls===1,"actual reported counts");
  need(report.retained_prior_objects===94&&report.replaced_prior_objects===2&&report.retained_accounting_objects===2,
    "exact original role composition");
  need(Object.keys(report.original_inputs).length===111&&Object.keys(report.original_snapshots).length===11&&
    Object.keys(report.artifacts).length===112,"original complete ledgers");
  identical([...graphFiles.keys()].sort(),[...Object.keys(report.artifacts),"report.json"].sort(),"complete 113 files");
  for(const [name,expected] of Object.entries(report.artifacts)) {
    need(expected.mode===384,"original graph nonexecutable mode");
    read(name,expected,expected.mode);
  }
  const getJSON=name=>JSON.parse(ascii(graphFiles.get(name).bytes));
  const original96=getJSON("inputs/base-graph-report.json");
  const accounting=getJSON("inputs/original-compile-report.json");
  const accountingReview=getJSON("inputs/accounting-compile-independent-review.json");
  const outline=getJSON("inputs/outline-compile-report.json");
  const outlineReview=getJSON("inputs/outline-compile-independent-review.json");
  for(const [field,name] of [
    ["graph_parent","base-graph-report.json"],
    ["graph_parent_review","base-graph-independent-review.json"],
    ["compiler_receipt","original-compile-report.json"],
    ["independent_compiler_review","accounting-compile-independent-review.json"],
    ["outline_compiler_receipt","outline-compile-report.json"],
    ["outline_independent_compiler_review","outline-compile-independent-review.json"],
    ["prior_unexecuted_98_design","unexecuted-98-design.py"]
  ])identical(report[field],hashBytes(graphFiles.get("inputs/"+name).bytes),"original snapshot linkage "+field);
  const fixedSnapshots={
    "adapter.py":"65cfba0e87f35a9198b6e823ee21bfa3f291d99e",
    "base-graph-report.json":"9e1dcc93f5f396a8a9dec3144058132987bd8074",
    "base-graph-independent-review.json":"6d857114f35d187bce1ac84c53fb9787ed4d31fb",
    "original-compile-report.json":"2dd1d2a53b93b07ad933cfe7603fb403b3207b03",
    "accounting-compile-independent-review.json":"b69323ee57dcea5143f225110e3cf474b8031309",
    "outline-compile-report.json":"d00dc270a9af9c62ed29e4cbe088c574f2ddc33f",
    "outline-compile-independent-review.json":"f50931f1e9171933b5cd483a72848320e4cda2e3",
    "unexecuted-98-design.py":"8dc8b901bd1d7eb8537f26da782b4b6076e5be19",
    "graph-reader.py":"fdaff1b60ff138feb264bcb0cbd68e3f3998836c",
    "scalar-reader.py":"def4050e08d9a2b64489d4c39e3739a8f0f7853e",
    "linker":"6d18c4bf72892c9c4b92ffa368da1353b696878a"
  };
  for(const [name,blob] of Object.entries(fixedSnapshots))
    need(hashBytes(graphFiles.get("inputs/"+name).bytes).git_blob===blob,"fixed original snapshot "+name);
  for(const [path,id] of Object.entries(report.original_snapshots))
    identical(hashBytes(graphFiles.get("inputs/"+path.split("/").at(-1)).bytes),id,"whole original snapshot");
  need(outline.schema==="heptakernel.stack-decomposed-sharded-original-objects.v1"&&outline.status==="PASS"&&
    outline.actual_original_compiler_calls===4,"original sharded compiler receipt");
  need(outlineReview.schema==="heptakernel.stack-decomposed-sharded-original-objects-independent-review.v1"&&
    outlineReview.status==="PASS"&&equal(outlineReview.blocking_findings,[])&&
    outlineReview.confirmed_original_compiler_invocations===4,"actual FOUR review");
  identical(outlineReview.original_report,hashBytes(graphFiles.get("inputs/outline-compile-report.json").bytes),
    "actual FOUR original report");
  need(outline.all_inputs_reread===true&&outline.all_saved_input_copies_reread===true&&
    outline.original_toolchain_files_reread===598&&outline.original_command_streams_reread_unchanged===true,
    "original four-call custody");
  const lineageBlobs={observer:"a8cfb95a95071661e4c08357b72cdeeeee305e80",
    source_catalog:"0817975671313a2377339eb71d7bb6d45230f549",prerequisites:"421ddc052d4e5db8c2463b1a77a1e8d961a830c7"};
  for(const [file,key] of [["observer.py.in","observer"],["source-catalog.json","source_catalog"],["prerequisites.json","prerequisites"]])
    need(outline.saved_input_copies["inputs/"+file].git_blob===lineageBlobs[key]&&
      outline.saved_input_copies["inputs/"+file].mode===384,"original sharded source lineage "+key);
  /* The complete original frozen prerequisite dictionary remains bound through
     the full d00dc raw identity. Check its current semantic qualification flags;
     no fixture/source-model or saved-union logic is executed here. */
  need(outline.source_prerequisites.union_saved_data_qualified===true&&
    outline.source_prerequisites.original_single_run_qualified===false&&
    outline.source_prerequisites.model_rerun===false&&outline.source_prerequisites.VM_source_interpreted===false&&
    outline.source_prerequisites.union_math_or_fixture_replayed_by_this_observer===false&&
    outline.source_prerequisites.original_profile_limits_unchanged===true,"original six-role qualification boundaries");
  need(original96.status==="PASS"&&original96.candidate_object_count===96&&original96.candidate_objects.length===96,
    "original96 graph");
  need(accounting.status==="PASS"&&accounting.actual_original_compiler_calls===4&&
    accounting.scope.subject_entries===0&&accounting.scope.linker_calls===0,"original accounting compile receipt");
  const knownCopies=new Map();
  for(const [name,file] of graphFiles)knownCopies.set(hashBytes(file.bytes).git_blob,{name,bytes:file.bytes,mode:file.mode});
  need(retiredFiles.size===2,"two original retired inputs required");
  for(const [label,file] of retiredFiles) {
    need(file.bytes instanceof Uint8Array&&file.mode===384,"original retired raw file/mode");
    knownCopies.set(hashBytes(file.bytes).git_blob,{name:"retired/"+label+".o",bytes:file.bytes,mode:file.mode});
  }
  const originalInputBindings=[];
  for(const [path,expected] of Object.entries(report.original_inputs)) {
    const copy=knownCopies.get(expected.git_blob);
    need(copy,"complete original input raw copy "+path);
    identical(hashBytes(copy.bytes),expected,"complete original input identity "+path);
    originalInputBindings.push({original_path:path,verified_original_copy:copy.name,...expected,copy_mode:copy.mode});
  }
  const objects=new Map(),parsed=new Map(),rows=report.candidate_objects;
  need(rows.length===98&&new Set(rows.map(x=>x.label)).size===98,"98 unique original objects");
  for(const row of rows) {
    const source=graphFiles.get("objects/"+row.label+".o");
    const checked=readers.objectRecord(source.bytes);
    for(const key of ["identity","text","exports","metadata"])identical(checked.record[key],row[key],"whole object record "+row.label+" "+key);
    objects.set(row.label,checked.record);parsed.set(row.label,checked.parsed);
  }
  const replacements={ "original-58":{profile:"ordinary",label:"anon-map-outlined",ordinal:58},
    "brk-mlock-vm-frame":{profile:"vm",label:"brk-mlock-stack-vm-frame",ordinal:93}};
  let retained=0;const changed=[];
  const recordKeys=["identity","text","exports","metadata"];
  for(let i=0;i<96;i++) {
    const old=original96.candidate_objects[i],current=rows[i],change=replacements[old.label];
    if(!change) {
      need(old.label===current.label,"retained role order");
      for(const key of recordKeys)identical(old[key],current[key],"retained original record "+old.label);
      retained++;continue;
    }
    need(i===change.ordinal&&current.label===change.label,"fixed replacement position");
    const retired=readers.objectRecord(retiredFiles.get(old.label).bytes).record;
    const retiredReported=report.retired_objects.find(x=>x.label===old.label);
    need(retiredReported,"retired original record");
    for(const key of recordKeys) {
      identical(retired[key],old[key],"original retired actual bytes "+old.label);
      identical(retired[key],retiredReported[key],"retired report "+old.label);
    }
    identical(current.identity,outline.profiles[change.profile].object,"replacement actual compiler object");
    identical(current.identity,outlineReview.independently_checked_objects[change.profile].object,"replacement reviewed actual object");
    need(outline.profiles[change.profile].complete_outputs_identical===true&&
      outline.profiles[change.profile].unchanged_original_profile_and_allowlist===true&&
      outline.profiles[change.profile].source_or_compiler_rewritten===false,"original unchanged compiler rules");
    identical(Object.keys(old.exports).sort(),Object.keys(current.exports).sort(),"unchanged public names");
    need(old.metadata.section===current.metadata.section,"unchanged metadata profile");
    for(const kind of ["imports","exports"]) {
      identical(Object.keys(old.metadata[kind]).sort(),Object.keys(current.metadata[kind]).sort(),"unchanged typed roles");
      for(const name of Object.keys(old.metadata[kind])) for(const key of ["parameters","result","effects","calls","contract"])
        identical(old.metadata[kind][name][key],current.metadata[kind][name][key],"unchanged original signature "+name);
    }
    const calls=row=>row.metadata.relocations.map(x=>[x.name,x.addend]).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
    identical(calls(old),calls(current),"unchanged original import call roles");
    changed.push({ordinal:i,profile:change.profile,retired_label:old.label,retired_identity:retired.identity,
      replacement_label:current.label,replacement_identity:current.identity});
  }
  need(retained===94&&changed.length===2&&report.retired_objects.length===2,"94 retained/two replaced");
  for(const [index,profile] of ["disabled","enabled"].entries()) {
    const row=rows[96+index];
    need(row.label==="linux-vm-stat-account-shadow-"+profile,"exact appended accounting role");
    identical(row.identity,accounting.profiles[profile].object,"exact accounting original object");
    identical(row.identity,accountingReview.independently_checked_objects[profile].object,"reviewed accounting actual object");
    need(accounting.profiles[profile].complete_outputs_identical===true,"duplicate compiler outputs equal");
  }
  identical(report.terminal_byte_bindings,original96.terminal_byte_bindings,"unchanged original terminal dictionary");
  need(report.commands.length===1,"one historical linker command");
  const command=report.commands[0],prefix=["/usr/bin/x86_64-linux-gnu-ld.bfd","-shared","--no-undefined","-Bsymbolic","-z","noexecstack","-e","0","-o"];
  identical(command.argv.slice(0,9),prefix,"fixed original linker arguments");
  need(command.argv.length===108&&command.argv[9]===command.cwd+"/analysis.elf"&&
    command.started===true&&command.exit_code===0&&command.timeout_seconds===60,"exact original linker invocation");
  identical(command.environment,{PATH:"",LC_ALL:"C"},"fixed original linker environment");
  for(let i=0;i<98;i++)need(command.argv[10+i]===command.cwd+"/objects/"+rows[i].label+".o","whole ordered linker objects");
  for(const stream of ["stdout","stderr"]) {
    const bytes=graphFiles.get("link."+stream).bytes;
    need(bytes.length===0,"original empty linker streams");
    identical(hashBytes(bytes),command[stream],"whole original linker stream identity");
  }
  const imageBytes=graphFiles.get("analysis.elf").bytes;
  identical(hashBytes(imageBytes),report.image,"complete original image identity");
  const image=readers.linkedImage(imageBytes),elf=image.parsed,section=elf.sections[".text"];
  need(section,"original text");
  identical(Object.keys(elf.symbolTables).sort(),[".dynsym",".symtab"],"only both original symbol tables");
  for(const [tag] of image.dynamic)need(![1,12,13,25,26,32].includes(tag),"original63f no dependency/entry-hook tag");
  const definitions=Object.create(null),publicTables=Object.create(null),allNames=new Set();
  for(const obj of objects.values())for(const name of Object.keys(obj.exports)){need(!allNames.has(name),"unique object exports");allNames.add(name);}
  for(const [name,records] of Object.entries(elf.symbolTables)) {
    const visible=Object.create(null);
    for(let index=0;index<records.length;index++) {
      const symbol=records[index];
      need(index===0||symbol.section!==0,"no undefined linked symbol");
      if(symbol.info>>4) {
        need(symbol.info===18&&symbol.other===0&&symbol.section===section.index&&
          !Object.hasOwn(visible,symbol.name),"unique defined global function");
        visible[symbol.name]=symbol;
      }
    }
    identical(Object.keys(visible).sort(),[...allNames].sort(),"complete public symbols "+name);
    publicTables[name]=visible;
  }
  identical(publicTables[".dynsym"],publicTables[".symtab"],"both complete public symbol tables");
  Object.assign(definitions,publicTables[".symtab"]);
  need(Object.keys(definitions).length===109,"109 actual exports");
  identical(hashBytes(section.data),report.text,"whole linked text identity");
  need(section.address===report.text_virtual_address,"actual text virtual address");
  const spans=[],rewrites=[],metadataParts=Object.fromEntries(Object.keys(readers.profiles).map(name=>[name,[]]));
  for(const row of rows) {
    const object=objects.get(row.label),original=parsed.get(row.label),text=original.sections[".text"].data;
    const bases=new Set(Object.entries(object.exports).map(([name,symbol])=>definitions[name].value-symbol.value));
    need(bases.size===1,"all original exports agree on actual object base");
    const base=[...bases][0],patched=text.slice(),view=new DataView(patched.buffer,patched.byteOffset,patched.byteLength),occupied=new Set();
    for(const relocation of object.metadata.relocations) {
      need(Object.hasOwn(definitions,relocation.name),"complete relocated target");
      const offset=relocation.offset,target=definitions[relocation.name].value;
      for(let i=0;i<4;i++){need(!occupied.has(offset+i),"disjoint original relocation operands");occupied.add(offset+i);}
      const displacement=target+relocation.addend-(base+offset);
      need(Number.isSafeInteger(displacement)&&displacement>=-2147483648&&displacement<2147483648,"signed rel32");
      view.setInt32(offset,displacement,true);
      rewrites.push({caller:row.label,name:relocation.name,operand_address:base+offset,target,
        before_hex:hex(text.slice(offset,offset+4)),after_hex:hex(patched.slice(offset,offset+4))});
    }
    const at=base-section.address;
    need(Number.isSafeInteger(at)&&at>=0&&at<=section.data.length&&patched.length<=section.data.length-at,"linked object extent");
    byteEqual(patched,section.data.slice(at,at+patched.length),"complete original linked text "+row.label);
    for(const [name,symbol] of Object.entries(object.exports)) {
      const actual=definitions[name];
      need(actual.value===base+symbol.value&&actual.size===symbol.size&&actual.section===section.index&&actual.other===0,
        "complete original export extent "+name);
    }
    for(const [name,content] of Object.entries(original.sections))if(name.startsWith(".hia.")) {
      need(Object.hasOwn(metadataParts,name),"only original metadata profile");
      metadataParts[name].push(content.data);
    }
    spans.push({label:row.label,base,end:base+text.length,original_text:hashBytes(text),linked_text:hashBytes(patched)});
  }
  spans.sort((a,b)=>a.base-b.base);
  need(spans[0].base===section.address&&spans.at(-1).end===section.address+section.data.length,"whole text extent");
  const gaps=[];
  for(let i=1;i<spans.length;i++) {
    const a=spans[i-1],b=spans[i];
    need(a.end<=b.base&&b.base-a.end<16,"disjoint text with original alignment gaps");
    if(a.end!==b.base)gaps.push({start:a.end,end:b.base,hex:hex(section.data.slice(a.end-section.address,b.base-section.address))});
  }
  identical(spans,report.bound_object_texts,"all original bound object texts");
  identical(rewrites,report.bound_CALL_relocations,"all actual external CALL rewrites");
  need(rewrites.length===130,"130 actual declared external CALL operands");
  identical(gaps,report.linker_alignment_gaps,"every original linker gap byte");
  const metadata=Object.create(null);
  for(const [name,parts] of Object.entries(metadataParts)) {
    const data=new Uint8Array(parts.reduce((n,a)=>n+a.length,0));let at=0;
    for(const part of parts){data.set(part,at);at+=part.length;}
    need(elf.sections[name],"all four linked metadata sections");
    byteEqual(data,elf.sections[name].data,"complete ordered metadata concatenation "+name);
    metadata[name]=hashBytes(data);
  }
  identical(Object.keys(elf.sections).filter(name=>name.startsWith(".hia.")).sort(),Object.keys(metadata).sort(),"only exact metadata sections");
  identical(metadata,report.bound_metadata_sections,"all metadata identities");
  const providerByName=Object.create(null);
  for(const [label,object] of objects)for(const name of Object.keys(object.exports))providerByName[name]=label;
  const signature=record=>[record.parameters,record.result,record.effects];
  const terminals={
    native_disk_init_anon_publish:[[6,7,6],1,30],
    native_disk_init_anon_zero:[[6,6,6],1,30],
    native_disk_init_usercopy:[[6,6,7],1,30]
  };
  const imports=[];
  for(const row of rows)for(const [name,im] of Object.entries(objects.get(row.label).metadata.imports)) {
    need(Object.hasOwn(providerByName,name),"all imported names have providers");
    const providerLabel=providerByName[name],provider=objects.get(providerLabel);let binding;
    if(Object.hasOwn(terminals,name)) {
      const fixed=report.terminal_byte_bindings[name];
      identical(signature(im),terminals[name],"original terminal signature");
      identical(provider.identity,fixed.identity,"whole original terminal object");
      identical(provider.text,fixed.text,"whole original terminal text");
      need(provider.exports[name].value===fixed.entry_offset,"original terminal entry");
      binding="fixed-original-terminal-bytes";
    } else {
      need(provider.metadata.exports[name],"typed original provider");
      identical(signature(im),signature(provider.metadata.exports[name]),"complete typed import signature");
      binding="exact-typed-metadata";
    }
    const rels=objects.get(row.label).metadata.relocations.filter(x=>x.name===name);
    need(rels.length===im.calls,"all original import call counts");
    imports.push({caller:row.label,name,provider:providerLabel,signature:im,binding,CALL_relocations:rels});
  }
  identical(imports,report.import_bindings,"all original typed import bindings");
  need(imports.length===93,"93 actual typed import records");
  for(const key of ["compiler_calls","subject_entries","provider_entries","native_prelink_entries","native_libraries_loaded","guest_executions","source_model_entries"])
    need(report[key]===0,"original link-only scope "+key);
  for(const key of ["runtime_activation","assembly_object_included","whole_assembly_callsite_binding","current_task_authority_qualified",
    "physical_transactions_qualified","full_integrated_stack_proved","original_profile_gates_changed",
    "candidate_native_stack_bound_measured","mapping_scalar_objects_included","actual_runtime_shadow_stack_config_selected",
    "live_MM_counter_capture_or_publication_qualified"])
    need(report[key]===false,"conditional original scope "+key);
  need(report.full_linux_acceptance==="HOLD"&&report.accounting_profiles_alternative_not_joint_updates===true,
    "original component-only qualification");
  const roots=["native_disk_init_brk_mlock_admission","native_disk_init_brk_mlock_syscall","native_linux_may_expand_vm",
    "native_linux_vm_stat_account_shadow_disabled","native_linux_vm_stat_account_shadow_enabled"];
  need(roots.every(name=>Object.hasOwn(definitions,name)),"all five later stack roots");
  return {
    schema:"heptakernel.combined-outline-vm-account-original-image-independent-review.v1",
    status:"PASS",blocking_findings:[],original_report:hashBytes(rawReport),
    original_adapter:hashBytes(graphFiles.get("inputs/adapter.py").bytes),image:hashBytes(imageBytes),
    candidate_objects:98,unique_exports:109,typed_import_records:93,external_CALL_relocations:130,
    retained_original_objects:94,replaced_original_objects:changed,accounting_alternative_objects:2,
    original_input_count:111,original_output_files_including_report:113,original_snapshots:11,
    whole_text:hashBytes(section.data),whole_metadata:metadata,complete_text_spans:spans,
    complete_CALL_bindings:rewrites,complete_import_bindings:imports,alignment_gaps:gaps,
    alignment_gap_bytes:gaps.reduce((n,x)=>n+x.end-x.start,0),alignment_padding_instruction_semantics_checked:false,
    both_symbol_tables_complete_exports_bound:true,complete_public_symbol_tables:publicTables,
    program_headers:image.programs,dynamic_tags:image.dynamic,section_names:Object.keys(elf.sections),
    undefined_symbols:[],weak_symbols:[],unresolved_relocations:[],dynamic_entry_hooks:[],needed_libraries:[],
    image_type:elf.header[1],image_entry:elf.header[4],nonexecutable_GNU_stack:true,nonexecutable_original_graph_modes:true,
    complete_original_input_copy_bindings:originalInputBindings,original_graph_member_identities:inputCopies,
    exact_original_linker_command:command,actual_original_linker_calls:1,linker_streams_full_bytes_verified:true,
    root_entry_addresses:Object.fromEntries(roots.map(name=>[name,definitions[name].value])),
    original_reports_reserialized:false,old_image_positions_or_stack_predictions_used:false,
    reviewer_new_compiler_linker_objdump_Analyzer_model_subject_provider_library_guest_calls:0,
    full_integrated_stack_proved:false,runtime_activation:false,full_linux_acceptance:"HOLD",
    method:"Complete saved-byte ELF/ABI/RELA reading and original-text reconstruction; no project modules or source-model execution.",
    limitations:["This is an inert linked component image, not a running kernel or executed subject.",
      "No instruction semantics, physical provider transaction, live authority, interrupt nesting or stack bound is qualified here.",
      "The two accounting alternatives do not select a runtime shadow-stack configuration."]
  };
}
return compareOriginal98GraphData;
