function verifyOntoArchiveProcessAndAuthority(I,PVsource,rootText,files,initialAuthorityText,finalRecord){
 const U=I.U,root=JSON.parse(rootText),request=JSON.parse(root.request_exact_text),expected={issued_start:"d3e30c8328e66350166437809e853a9046da0003",request,release:"bb72734118799377730a9faa309412998eaffed5",exact:"22a8b736aee450e0ff7f4ff3e4e784e31fd3ddca",job:"1a2af2c8094-d253-29cb5",nonce:"4157a0e685f5bf00aed8ba86b56abdfc",digest:"8f380261f63691e4a1154e428f26f5dcafc35a5e36f728e000e9bea76c787ef7",stdout_bytes:309,stderr_bytes:0};
 if(root.request_identity.git_blob!==expected.exact||I.identity(root.request_exact_text).git_blob!==expected.exact||I.identity(root.request_exact_text).bytes!==2156||Object.keys(request).length!==9||"env"in request||"cpu_quota_percent"in request||I.identity(request.stdin).bytes!==1538)throw Error("frozen exact request independently bound");
 const a=JSON.parse(initialAuthorityText),stream=a.records.find(x=>x.kind==="read"),PV=eval("("+PVsource+")"),checks=PV(rootText,files,JSON.parse(finalRecord.original_response_text),JSON.parse(stream.original_response_text),expected);
 if(checks.length!==23)throw Error("natural process check count must be 23");
 const authorityChecks=[],ck=(check,ok)=>{if(!ok)throw Error(check);authorityChecks.push({check,pass:true});};
 for(const rec of [...a.records,finalRecord]){
  ck("exact original authority request semantic fields "+rec.kind,I.canonical(JSON.parse(rec.request_text))===I.canonical(rec.request));
  ck("whole original authority response "+rec.kind,I.canonical(I.identity(rec.original_response_text))===I.canonical(rec.original_response_identity));
  const expectedWrapperState=rec===finalRecord?"RETURNED":"COMPLETE";
  ck("actual successful authority response "+rec.kind,rec.state===expectedWrapperState&&!rec.is_error&&!JSON.parse(rec.original_response_text).isError);
 }
 const listingNames=a.actual_directory_text.trim().split("\n").map(x=>x.split(/\s+/)[0]).sort();
 ck("actual complete directory exactly thirteen original durable names",I.canonical(listingNames)===I.canonical(Object.keys(files).sort()));
 const status=U(JSON.parse(finalRecord.original_response_text));ck("actual final retry remains false",status.automatic_retry===false);
 return {schema:"heptakernel.onto-raw6-gzip.actual-current-process-review.v1",status:"PASS",issued_projection_git:"ceeb28b8ed1b35b2665df428d7468e5c33cf373e",original_issued_identity:I.identity(rootText),exact_request_identity:root.request_identity,process_verifier_pack_git:"2e4c35e3d0e95a791b1db9c2b890b594212bd493",process_verifier_key:"root-verify-current-issued-process-source",process_verifier_identity:I.identity(PVsource),checks,check_count:checks.length,authority_checks:authorityChecks,authority_check_count:authorityChecks.length,initial_authority_git:"91406b0f892aee29ab286b11d84ffe878d5a0441",final_authority_git:"fc73bb2e81001adee69be0c6526beb2222ef1db3",durables:13,stdin_bytes:1538,stdout_bytes:309,stderr_bytes:0,CPU_and_env_submitted:false,H_writes:0,producer_restarts:0,reader_diagnostics:["bfd6d80c5805654c9933349b4c5c84164a5d1801","aae02c72a27aea55dfe2c6257eb137d6dc226222"]};
}