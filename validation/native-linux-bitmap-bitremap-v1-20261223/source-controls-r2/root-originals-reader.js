function verifyBitmapBitremapR2Originals(I,D){
 const U=I.U,eq=(a,b)=>I.canonical(a)===I.canonical(b),checks=[];
 function ck(check,pass){if(!pass)throw Error(check);checks.push({check,pass:true});}
 function record(r,label,allowError=false){const req=r.request??r.original_request,rt=r.request_text??r.original_request_text,raw=JSON.parse(r.original_response_text);ck(label+" whole original response",eq(I.identity(r.original_response_text),r.original_response_identity));ck(label+" whole original request",eq(JSON.parse(rt),req));ck(label+" actual MCP state",raw.isError===allowError);if(r.original_response!==undefined)ck(label+" parsed response agrees",eq(raw,r.original_response));return{req,raw};}
 const request=JSON.parse(JSON.parse(D.issued).request_exact_text),start=U(JSON.parse(D.issued).original_start),durable=JSON.parse(D.durableTexts["request.json"]);
 const first=record(D.first,"first authority"),last=record(D.last,"final authority"),stream=record(D.stream,"dual EOF"),directory=record(D.directory,"job directory");
 const fs=U(first.raw),ls=U(last.raw),st=U(stream.raw),job=start.job;
 ck("both exact authority requests",eq(first.req,{host:"desktop",job_id:job.id})&&eq(last.req,first.req));
 ck("original start launched exactly once",start.reused===false&&start.launch.ok===true&&job.id==="1a2adb0bd9e-d253-274ba");
 ck("entire first and final terminal authorities agree",eq(fs,ls)&&fs.state==="succeeded"&&fs.exit_code===0&&fs.output_complete&&fs.output_durable&&!fs.cancelled&&!fs.timed_out);
 ck("original request CPU remains omitted and durable null",!Object.hasOwn(request,"cpu_quota_percent")&&durable.cpu_quota_percent===null);
 ck("original request stdin remains omitted",!Object.hasOwn(request,"stdin")&&!Object.hasOwn(D.durableTexts,"stdin.bin")&&Object.keys(D.durableTexts).length===12);
 ck("exact full directory request",eq(directory.req,{path:"ssh://"+job.ssh_target+job.remote_job_dir,full:true,include_hidden:true,max_depth:1}));
 const listing=directory.raw.content.filter(x=>x.type==="text").map(x=>x.text).join("\n"),names=listing.split("\n").filter(Boolean).map(x=>x.split("\t")[0]);
 ck("actual complete directory has exact twelve files",names.length===12&&new Set(names).size===12&&eq(names.slice().sort(),Object.keys(D.durableTexts).sort()));
 ck("exact complete dual EOF request",eq(stream.req,{host:"desktop",job_id:job.id,stdout_offset:0,stderr_offset:0,limit:16384}));
 for(const role of ["stdout","stderr"]){const x=st[role],s=D.durableTexts[role+".log"],b=I.utf8(s);ck("entire "+role+" bytes hex and cursors",x.offset===0&&x.next_offset===b.length&&x.size===b.length&&x.eof===true&&x.bytes_hex===b.map(v=>v.toString(16).padStart(2,"0")).join("")&&x.text===s);}
 ck("all original process modes retained",Object.entries(D.durableFiles).every(([k,f])=>f.identity.mode===(k==="runner.py"?448:384)));
 let records=4;
 for(const [n,x]of D.rawMetadata.entries()){for(const side of ["before","after"]){const v=record(x[side],"raw "+n+" "+side);ck("raw exact metadata request "+n+" "+side,eq(v.req,{host:"desktop",path:x.declared_source_report.path}));records++;}}
 const recovery=D.recovery,failed=record(recovery.failed_before,"retained original metadata failure",true),prior=record(recovery.original_after_success,"original metadata after"),recovered=record(recovery.new_recovery,"single later metadata recovery");
 ck("actual internal error preserved",failed.raw.content.some(x=>x.type==="text"&&x.text.includes("-32603: Internal error")));
 ck("same-request metadata recovery only",eq(failed.req,prior.req)&&eq(failed.req,recovered.req)&&recovery.producer_restarted===false);
 const parser=D.rawMetadata.find(x=>x.role==="PARSER_OBSERVATIONS");
 ck("later recovered before and original after preserve exact provenance",parser.before.original_response_text===recovery.new_recovery.original_response_text&&parser.after.original_response_text===recovery.original_after_success.original_response_text);
 ck("recovery chronology explicitly retained",recovery.chronology==="Original before failed. Original after then succeeded. The authorized recovery occurred later; no raw body was read.");
 records++;
 const pins={
 "new-auditor":{file:"review-r1/source-audit-r2.py",bytes:65467,sha256:"7ca25586e2e76c5d5cc7ea349e505f93e339f42bb5a07510b125526466c1f32a",mode:384,version:"2050:51170235:65467:1798210302582394253:1798210302754161922"},
 "old-auditor":{file:"review-r1/source-audit.py",bytes:65357,sha256:"a56b891e8d27822fcd3ca98f3ee74cff9a5f350a950d4279fa25224e37f39833",mode:420,version:"2050:51182080:65357:1798207187966625884:1798207187966625884"},
 "selection":{file:"review-r1/selection.json",bytes:270404,sha256:"fcfe9af152f259eef4b1448b1263cb2ada311c3059a44122d106b62db6eaf503",mode:420,version:"2050:51182079:270404:1798207187965032532:1798207187965032532"},
 "inputs":{file:"preparation-r1/inputs.json",bytes:17601,sha256:"80895d251dbf74195c11c8417de7d829936871368f0d23ec8751c2cb47eb0fb1",mode:420,version:"2050:51182137:17601:1798207188896508641:1798207188896508641"}};
 ck("four distinct actual boundary roles",eq(D.boundaries.map(x=>x.role).sort(),Object.keys(pins).sort()));
 for(const x of D.boundaries){const v=record(x,"boundary "+x.role),m=U(v.raw),p=pins[x.role],path=D.base+"/"+p.file;ck("complete pinned boundary "+x.role,eq(v.req,{host:"desktop",path})&&m.path===path&&m.size===p.bytes&&m.sha256===p.sha256&&m.mode===p.mode&&m.version===p.version&&m.metadata.link_count===1);records++;}
 const boundary=Object.fromEntries(D.boundaries.map(x=>[x.role,U(JSON.parse(x.original_response_text))]));
 ck("terminal selection and input match complete captured bodies",boundary.selection.sha256===I.identity(D.selectionText).sha256&&boundary.inputs.sha256===I.identity(D.criticalTexts.inputs).sha256);
 const all={...D.criticalFiles,...D.durableFiles};
 ck("seventeen complete nonduplicate file roles",Object.keys(all).length===17&&new Set(Object.values(all).map(x=>x.path)).size===17);
 const sums={files:17,file_bytes:0,pages:0,file_originals:0};for(const f of Object.values(all)){sums.file_bytes+=f.identity.bytes;sums.pages+=f.pages.length;sums.file_originals+=f.pages.length+2;}
 ck("exact seventeen-file byte and page totals",sums.file_bytes===183490&&sums.pages===18&&sums.file_originals===52);
 ck("exact distinct original H response inventory",records===21&&sums.file_originals+records===73);
 const stdout=JSON.parse(D.durableTexts["stdout.log"]),report=JSON.parse(D.criticalTexts.report);
 ck("actual outer stdout binds complete report",stdout.report===D.base+"/source-controls-r2/report.json"&&stdout.report_sha256===I.identity(D.criticalTexts.report).sha256&&stdout.status==="PASS"&&stdout.tests===20&&stdout.errors===0&&stdout.failures===0&&stdout.source_inputs===65&&stdout.project_modules===5);
 ck("actual source root and output stay exact",report.root===D.base+"/HeptaKernel"&&report.output===D.base+"/source-controls-r2");
 return{schema:"heptakernel.bitmap-bitremap-source-r2-root-originals.v1",checks,originals:{...sums,total_original_H_responses:73,raw_metadata_successes:12,retained_raw_metadata_error:1},producer_starts:0,raw_full_body_archive:false,old_PREP_repeated:false,old_failed_R1_promoted:false};
}