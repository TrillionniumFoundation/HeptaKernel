function verifyOntoRepositoryEntry(I,t,q,driver,manifestText,templateText){
 const checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b),ck=(name,pass)=>{if(!pass)throw Error(name);checks.push({check:name,pass:true});};
 const absolute=s=>typeof s==="string"&&s.startsWith("/")&&!s.includes("\0")&&!s.includes("//")&&(s==="/"||s.slice(1).split("/").every(x=>x&&x!=="."&&x!==".."));
 const inside=(p,r)=>p===r||p.startsWith(r==="/"?"/":r+"/");
 ck("exact three complete preparation texts",eq(Object.keys(t).sort(),["entry","inputs","selection"])&&Object.values(t).every(x=>typeof x==="string"));
 ck("frozen manifest whole identity",I.identity(manifestText).git_blob==="c3abb9ad6af82ec2c22f76d15ed991b5bbe26b00");
 ck("frozen selection template whole identity",I.identity(templateText).git_blob==="84e85c234c1328e351d566106d799e60efef78ff");
 ck("exact corrected complete installed launcher",eq(driver,{bytes:100090,sha256:"7f85c0f6e972ec72be0d7fbfffbb408b1b258c0d2f59ce884656cce4661727ef",git_blob:"4d55d18a98adbe98fd96b91c9d97e529cdbac5d6",mode:384}));
 ck("exact nine SOURCE CLI request fields",eq(Object.keys(q).sort(),["args","cwd","env","executable","host","idempotency_key","memory_max_bytes","nice","timeout_seconds"]));
 ck("ordinary isolated assertion-enabled Python argv",q.host==="desktop"&&q.executable==="/usr/bin/python3"&&q.args.length===10&&eq(q.args.slice(0,3),["-I","-S","-B"])&&q.args.every(x=>typeof x==="string"));
 ck("exact ordered standalone arguments and explicit profile",q.args[4]==="--root"&&q.args[6]==="--output"&&q.args[8]==="--profile"&&q.args[9]==="onto-source-correctness-v1");
 ck("fixed resources and locale",q.memory_max_bytes===1073741824&&q.timeout_seconds===1200&&q.nice===10&&eq(q.env,{LC_ALL:"C",TZ:"UTC"}));
 const checkout=q.args[5],output=q.args[7],base=output+"/linux-bitmap-onto-v1-source-r1",root=base+"/HeptaKernel";
 ck("canonical absolute path spellings",absolute(checkout)&&absolute(output)&&absolute(q.cwd)&&absolute(q.args[3]));
 ck("disjoint checkout and output locations",!inside(output,checkout)&&!inside(checkout,output));
 const m=JSON.parse(manifestText),template=JSON.parse(templateText),e=JSON.parse(t.entry),inputs=JSON.parse(t.inputs),selection=JSON.parse(t.selection);
 const expected=Object.fromEntries(m.files.map(f=>[f.path,{bytes:f.bytes,sha256:f.sha256,git_blob:f.git_blob,mode:f.mode}]));
 ck("complete 78 pinned source identities",m.files.length===78&&Object.keys(expected).length===78&&m.files.reduce((s,f)=>s+f.bytes,0)===1554768&&m.files.every(f=>f.mode===420));
 delete template.runtime_binding;template.schema="heptakernel.bitmap-onto-source-selection.v1";template.base=base;template.root=root;
 template.execution_scope="Fresh repository invocation of the unchanged Onto20 suite with explicit onto-source-correctness-v1 (524288 instructions/65536 blocks). Original-performance remains 65536/8192 and BLOCKED; no native or default-runtime qualification.";
 ck("entire standalone selection derived from frozen template",eq(selection,template));
 ck("entire exact isolated inputs manifest",eq(inputs,{schema:"heptakernel.linux-bitmap-onto-v1-source-inputs.v1",root,files:expected}));
 const wanted={schema:"heptakernel.repository-onto-source-entry.v1",state:"PREPARED_NOT_YET_RUN",argv:q.args.slice(3),cwd:q.cwd,checkout,isolated_source:root,output:base+"/source-controls-r1",launcher:driver,auditor_parent_git:"1d6197ba844d0a7ec4b3f266fb896af249217776",core_final_git:"5d48c6d90781a30938744227e97c7720d5c930da",source_manifest_git:"c3abb9ad6af82ec2c22f76d15ed991b5bbe26b00",selection_template_git:"84e85c234c1328e351d566106d799e60efef78ff",source_inputs_before:expected,source_inputs_after_copy:expected,source_inputs:78,selection:I.identity(t.selection),inputs:I.identity(t.inputs),explicit_profile:"onto-source-correctness-v1",source_correctness_profile:selection.explicit_source_correctness_profile,original_performance_contract:selection.original_performance_contract,source_tests_planned:20,future_process_requests_created:0,result_authority:"linux-bitmap-onto-v1-source-r1/source-controls-r1/report.json",scope:"Fresh source interpreter checks only; no compiler, native, guest or performance qualification."};
 ck("exact complete entry record field set",eq(Object.keys(e).sort(),Object.keys(wanted).sort()));
 for(const k of Object.keys(wanted).sort())ck("entire original entry field "+k,eq(e[k],wanted[k]));
 return{schema:"heptakernel.onto-repository-entry.preparation-record-review.v1",state:"VERIFIED_ENTRY_PREPARATION_RECORD",checks,complete_original_outputs:{entry:I.identity(t.entry),inputs:I.identity(t.inputs),selection:I.identity(t.selection)},source_files:78,source_bytes:1554768,original_checkout_observed_scope:"before_and_after_copy",isolated_source_copy_exact:true,source_tests_planned:20,source_test_result_qualified_by_this_reader:false,future_process_requests_created:0,original_performance_qualification:false,native_qualification:false};
}
