/* Pure byte-data custody comparison for already archived graph inputs.
 * Requires utility blob 8cdd750096410928facad2c5b9c70dba5d21f880.
 * No I/O, subprocess, imports of project code, or subject interpretation.
 */
function inspectRetainedAccountingInputs(manifestRaw, partTexts, compileRaw, reviewRaw, graphRaw, graphManifestRaw, graphInspectionRaw) {
  const eq=(a,b)=>a.bytes===b.bytes&&a.sha256===b.sha256&&a.git_blob===b.git_blob;
  const fixed=(raw,blob)=>{const x=identityData(utf8Data(raw));requireData(x.git_blob===blob,"fixed raw input "+blob);return x;};
  const manifestId=fixed(manifestRaw,"10e49b0019914ba21b3859dd40c3b491aa34fede");
  const compileId=fixed(compileRaw,"2dd1d2a53b93b07ad933cfe7603fb403b3207b03");
  const reviewId=fixed(reviewRaw,"b69323ee57dcea5143f225110e3cf474b8031309");
  const graphId=fixed(graphRaw,"9e1dcc93f5f396a8a9dec3144058132987bd8074");
  fixed(graphManifestRaw,"55b6eb2f070298b390d842f1197790a3ccf125e0");
  const inspectionId=fixed(graphInspectionRaw,"6ef61cfd69638b7424c292dae433f8c43316babd");
  const m=JSON.parse(manifestRaw),a=JSON.parse(compileRaw),review=JSON.parse(reviewRaw),g=JSON.parse(graphRaw),gm=JSON.parse(graphManifestRaw),gi=JSON.parse(graphInspectionRaw);
  const archive=new Uint8Array(m.archive.bytes),partRows=[];let pos=0;
  for(const p of m.parts){
    const raw=partTexts[p.sha];requireData(typeof raw==="string"&&raw.endsWith("\n"),"part raw");
    const outer=identityData(utf8Data(raw));requireData(outer.bytes===p.bytes&&outer.git_blob===p.sha&&outer.sha256===p.sha256,"part transport");
    const bytes=decode64Data(raw.slice(0,-1)),id=identityData(bytes);
    requireData(eq(id,p.raw_chunk)&&p.raw_offset===pos&&pos+bytes.length<=archive.length,"part chunk");
    archive.set(bytes,pos);pos+=bytes.length;partRows.push({path:p.path,transport:outer,raw_chunk:id,raw_offset:pos-bytes.length});
  }
  requireData(pos===archive.length&&eq(identityData(archive),m.archive),"full accounting archive");
  const decoded=gunzipData(archive),members=tarData(decoded.data),expected=new Set(m.files.map(f=>f.archive_member));expected.add("custody.json");
  requireData(members.size===m.archive_members&&members.size===expected.size,"complete member set");
  const identities={};for(const [name,row]of members){requireData(expected.has(name),"declared member");identities[name]=identityData(row.bytes);}
  const byPath=new Map(),byLogical=new Map();
  for(const f of m.files){
    requireData(eq(identities[f.archive_member],f)&&!byPath.has(f.original_path)&&!byLogical.has(f.logical_path),"complete distinct original");
    byPath.set(f.original_path,f);byLogical.set(f.logical_path,f);
  }
  requireData(eq(identities["custody.json"],m.custody),"custody identity");
  const c=JSON.parse(asciiData(members.get("custody.json").bytes,0,members.get("custody.json").bytes.length));
  requireData(c.original_files.length===m.files.length,"all custody rows");
  const fields=["archive_member","bytes","git_blob","logical_path","original_mode","original_path","sha256"];
  for(let i=0;i<m.files.length;i++)for(const field of fields)requireData(c.original_files[i][field]===m.files[i][field],"custody fields");
  requireData(a.status==="PASS"&&review.status==="PASS"&&review.blocking_findings.length===0&&eq(review.original_report,compileId),"original accounting review");
  requireData(a.actual_original_compiler_calls===4&&review.confirmed_original_compiler_invocations===4,"historical compiler count");
  const compilerPrefix=a.original_toolchain_root+"/",compilerRows=m.files.filter(f=>f.original_path.startsWith(compilerPrefix));
  const expectedCompiler=Object.entries(a.original_toolchain_files);
  requireData(compilerRows.length===43&&expectedCompiler.length===43,"exact compiler directory count");
  for(const [path,id]of expectedCompiler)requireData(eq(byPath.get(compilerPrefix+path),id),"complete original compiler file");
  requireData(compilerRows.reduce((n,f)=>n+f.bytes,0)===8727023,"original compiler directory bytes");
  const sources=Object.entries(a.inputs);requireData(sources.length===47,"all accounting source inputs");
  for(const [name,id]of sources)requireData(eq(byPath.get(id.path),id),"complete accounting source "+name);
  const outputPrefix="workspace/vm-stat-account-compile-run-01/original-run/";
  requireData(Object.keys(a.artifacts).length===101,"all original accounting artifacts");
  for(const [name,id]of Object.entries(a.artifacts)){
    const row=byLogical.get(outputPrefix+name);
    requireData(eq(row,id)&&parseInt(row.original_mode.slice(2),8)===id.mode,"complete retained artifact and recorded mode");
  }
  requireData(eq(byLogical.get(outputPrefix+"report.json"),compileId),"original report complete raw preserved");
  requireData(g.status==="PASS"&&g.candidate_object_count===96&&g.candidate_objects.length===96,"predecessor graph");
  const retained=[];
  for(const o of g.candidate_objects){
    const row=gm.files.find(f=>f.logical_path==="brk-mlock-analysis-01/objects/"+o.label+".o");
    requireData(row&&eq(row,o.identity)&&eq(gi.complete_raw_member_identities[row.archive_member],o.identity),"full original graph object");
    retained.push({label:o.label,object:o.identity,archive_member:row.archive_member});
  }
  const added={};
  for(const profile of ["disabled","enabled"]){
    const id=a.profiles[profile].object,row=byLogical.get(outputPrefix+profile+"/original.o");
    requireData(eq(row,id)&&eq(review.independently_checked_objects[profile].object,id),"two actual original accounting objects");
    added[profile]={object:id,archive_member:row.archive_member};
  }
  const sourceChecks=[
    ["graph_readers","20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f"],
    ["scalar_elf_reader","a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7"],
    ["original_linker","d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b"],
    ["original_graph_review","bf7c30a12724f97cf3c7fc9ac5e883e6cc178e9374d64c92944573b648928154"]
  ];
  const fixedGraphInputs={};
  for(const [role,sha]of sourceChecks){
    const row=gm.files.find(f=>f.sha256===sha);
    requireData(row&&eq(gi.complete_raw_member_identities[row.archive_member],row),"fixed graph input available");
    fixedGraphInputs[role]={bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob,archive_member:row.archive_member};
  }
  return {
    schema:"heptakernel.original-graph-and-accounting-archive-availability.v1",status:"ARCHIVED_INPUT_DATA_CHECK_PASS",
    original_graph_report:graphId,original_graph_archive_inspection:inspectionId,
    original_accounting_manifest:manifestId,original_accounting_compile_report:compileId,independent_accounting_compile_review:reviewId,
    accounting_archive:m.archive,parts:partRows,gzip_uncompressed_bytes:decoded.size,gzip_crc32:decoded.crc32,
    original_files:m.files.length,regular_members:members.size,all_original_custody_fields_match:true,
    complete_accounting_member_identities:identities,
    original_views_compiler_files:43,original_views_compiler_directory_bytes:8727023,original_views_compiler:a.original_compiler,
    accounting_source_inputs:47,original_artifacts:101,original_output_files_including_report:102,
    original_96_objects:retained,additional_accounting_objects:added,fixed_graph_inputs:fixedGraphInputs,
    linker_dependency_library_files_in_accounting_archive:m.files.filter(f=>/ld-linux|libbfd|\/lib\/|\/lib64\/|libc\.so|libctf\.so|libjansson\.so/.test(f.logical_path+" "+f.original_path)),
    new_compiler_calls:0,new_linker_calls:0,new_object_model_provider_library_guest_calls:0,
    original_reports_reserialized:false,restored_to_filesystem:false,actual_98_link_result_available:false
  };
}
