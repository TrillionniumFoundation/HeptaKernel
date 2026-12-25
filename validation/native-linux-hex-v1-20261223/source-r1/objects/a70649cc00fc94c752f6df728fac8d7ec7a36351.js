async function hexPreparationReadOnlyCall(key,kind,request){
 const R="hex_prep_actual:",I=eval(load("standard_integrity_util_v2")),auth=load(R+"authorization"),plan=load(R+"plan");
 if(load(R+"active_read_permission")!==true)throw Error("No active readonly release");
 const allowed=new Set([...plan.critical,...plan.durables].map(r=>r.path));
 if(kind==="info"||kind==="binary"){if(request.host!=="desktop"||!allowed.has(request.path))throw Error("Read outside frozen eighteen files");}
 else if(kind==="batch"){if(request.host!=="desktop"||!Array.isArray(request.paths)||request.paths.some(p=>!allowed.has(p)))throw Error("Batch outside frozen eighteen files");}
 else if(kind==="read"){if(request.host!=="desktop"||request.job_id!==auth.job)throw Error("Different process");}
 else if(kind==="view"){if(request.path!=="ssh://desktop"+auth.jobdir||request.full!==true||request.include_hidden!==true||request.max_depth!==1)throw Error("Different original job directory");}
 else throw Error("Not an authorized readonly operation");
 const old=load(key+"-record");if(old)throw Error("Do not redispatch or silently reuse an existing capture key");
 const record={kind,request,request_text:JSON.stringify(request),collector_dispatch_status:"AWAITING_RESPONSE"};store(key+"-record",record);
 const fn={info:tools.mcp__codex_apps__h_file_info,binary:tools.mcp__codex_apps__h_binary_read,batch:tools.mcp__codex_apps__h_read_multiple_files,read:tools.mcp__codex_apps__h_process_read,view:tools.mcp__codex_apps__h_view}[kind];
 let raw;try{raw=await fn(request);}catch(error){record.collector_dispatch_status="THREW";record.original_thrown_text=String(error);store(key+"-record",record);throw error;}
 record.original_response_text=JSON.stringify(raw);record.original_response_identity=I.identity(record.original_response_text);record.is_error=raw.isError===true;record.collector_dispatch_status="RECEIVED";store(key+"-record",record);store(key+"-response",raw);
 const calls=load(R+"call_keys")||[];calls.push(key);store(R+"call_keys",calls);
 if(raw.isError)throw Error("Actual readonly error preserved "+key);
 return raw;
}