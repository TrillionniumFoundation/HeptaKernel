function verifyArr64Host(I,r,b,buildId,rawMetadata){
 const checks=[],eq=(a,b)=>I.canonical(a)===I.canonical(b),ck=(check,pass)=>{if(!pass)throw Error(check);checks.push({check,pass:true});};
 ck("original ordinary Arr64 HOST successful",r.schema==="heptakernel.linux-time64-native-host.v2"&&r.status==="PASS"&&r.component==="bitmap_arr64");
 ck("exact original BUILD report bound",r.build_report.path===b.output+"/report.json"&&r.build_report.bytes===buildId.bytes&&r.build_report.sha256===buildId.sha256&&r.build_report.mode===384);
 ck("all2784 cases and eight exact alignment offsets",r.case_count===2784&&eq(r.alignments,[0,1,2,3,4,5,6,7]));
 ck("actual22272 machine calls",r.completed_calls===22272&&r.completed_calls===r.case_count*r.alignments.length);
 const exports=b.static_object.abi.map(x=>x.name);ck("all and only four expected exports",exports.length===4&&eq(Object.keys(r.calls_by_export).sort(),exports.slice().sort())&&eq(Object.keys(r.loaded.function_addresses).sort(),exports.slice().sort()));
 for(const name of exports){ck("actual5568 calls "+name,r.calls_by_export[name]===5568);ck("exact loaded function offset "+name,Number.isSafeInteger(r.loaded.function_addresses[name])&&r.loaded.function_addresses[name]===r.loaded.load_base+b.text_binding.export_offsets[name]);}
 ck("one actual sealed subject library load",r.native_library_loads===1&&r.loaded.sealed_input===true);
 ck("actual loaded full machine text equals BUILD",r.loaded.text_bytes===16192&&r.loaded.text_sha256===b.static_object.text_sha256&&r.loaded.text_address===r.loaded.load_base+b.graph.linked.bindings[0].text_base);
 ck("complete original two-root census single-state span",r.complete_root_and_guard_bytes_compared===15928352);
 ck("only actual observation and journal files",eq(Object.keys(r.artifact_files).sort(),["journal.jsonl","observations.jsonl"]));
 for(const name of ["journal.jsonl","observations.jsonl"]){const a=r.artifact_files[name];ck("original raw path and0600 "+name,a.path===r.output+"/"+name&&a.mode===384&&a.bytes>0&&/^[0-9a-f]{64}$/.test(a.sha256));}
 ck("only two independent original raw metadata pairs",eq(Object.keys(rawMetadata).sort(),["journal.jsonl","observations.jsonl"]));for(const name of ["journal.jsonl","observations.jsonl"]){const x=rawMetadata[name],a=r.artifact_files[name];ck("whole original raw metadata unchanged "+name,eq(x.before,x.after)&&x.before.path===a.path&&x.before.size===a.bytes&&x.before.sha256===a.sha256&&x.before.mode===384&&x.before.metadata.link_count===1);} 
 ck("native scope no guest syscall or default-runtime promotion",r.guest_executions===0&&r.syscall_complete===false&&r.default_runtime_integrated===false&&r.full_linux_acceptance==="HOLD");
 return{schema:"heptakernel.arr64-native-r1-host-root-functional.v1",checks,actual_calls:22272,actual_subject_library_loads:1,case_count:2784,root_single_state_bytes:15928352,root_before_after_images_bytes:31856704,raw_metadata_only_bytes:Object.values(r.artifact_files).reduce((n,x)=>n+x.bytes,0),raw_full_archive_complete:false};
}