async function readIrqArchivePacketText(pin){
 const N="irq_archive_actual:",I=eval(load(N+"Itext")),state=load(N+"state");
 if(!state||state.state!=="ENTRY_RUNNING"||state.entry_invocations!==1)throw Error("IRQ archive callback requires the one authorized active entry");
 if(!pin||Object.keys(pin).sort().join(",")!=="bytes,git_blob,mode,sha256"||!Number.isSafeInteger(pin.bytes)||pin.bytes<=0||pin.mode!==420||!/^[0-9a-f]{64}$/.test(pin.sha256)||!/^[0-9a-f]{40}$/.test(pin.git_blob))throw Error("complete public immutable packet/index identity required");
 state.packet_callback_invocations=(state.packet_callback_invocations||0)+1;store(N+"state",state);
 const seen=load(N+"actual_get_seen")||{},records=load(N+"actual_get_records")||[];
 if(seen[pin.git_blob])throw Error("duplicate packet/index read within one actual replay");
 seen[pin.git_blob]=true;store(N+"actual_get_seen",seen);
 const ordinal=records.length,request={url:"https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/git/blobs/"+pin.git_blob},requestText=JSON.stringify(request);
 records.push({ordinal,pin,request_text:requestText,request_identity:I.identity(requestText),state:"DISPATCHED"});store(N+"actual_get_records",records);
 let response;
 try{response=await tools.mcp__codex_apps__github_fetch(request);}
 catch(error){records[ordinal].state="REPLY_UNKNOWN";records[ordinal].error=String(error);store(N+"actual_get_records",records);throw error;}
 const originalResponseText=JSON.stringify(response);
 records[ordinal].state="RETURNED_UNVALIDATED";records[ordinal].original_response_text=originalResponseText;records[ordinal].original_response_identity=I.identity(originalResponseText);store(N+"actual_get_records",records);
 try{
  if(response.isError){records[ordinal].state="RETURNED_ERROR";throw Error("Git packet GET returned an error");}
  const u=I.U(response);let body;
  if(typeof u.content==="string"&&I.gitBlob(u.content)===pin.git_blob)body=u.content;
  else{const p=typeof u.content==="string"?JSON.parse(u.content):u;if(p.encoding!=="base64")throw Error("Unexpected complete Git packet transport");body=I.utf8Decode(I.base64Decode(p.content.replace(/\s+/g,"")));}
  if(typeof body!=="string"||I.canonical(I.identity(body))!==I.canonical(pin))throw Error("Full Git packet identity mismatch");
  let projection=originalResponseText;const replacements=[];
  for(let depth=3;depth>=0;depth--){
   let value=body;for(let d=0;d<depth;d++)value=JSON.stringify(value).slice(1,-1);
   if(projection.includes(value)){const token="<PUBLIC_IRQ_ARCHIVE_ACTUAL_GET_"+ordinal+"_"+depth+">";if(body.includes(token)||originalResponseText.includes(token))throw Error("Public factor collision");projection=projection.split(value).join(token);replacements.push({token,json_string_content_escape_depth:depth});}
  }
  if(replacements.length===0)throw Error("This actual GET transport needs an explicit bounded factor adapter");
  let restored=projection;
  for(const x of replacements){let value=body;for(let d=0;d<x.json_string_content_escape_depth;d++)value=JSON.stringify(value).slice(1,-1);restored=restored.split(x.token).join(value);}
  if(restored!==originalResponseText)throw Error("Entire original GET factor roundtrip");
  records[ordinal]={ordinal,pin,origin:{kind:"ACTUAL_NEW_GIT_GET"},state:"COMPLETE_ORIGINAL_GET_AND_FULL_BODY_VERIFIED",request_text:requestText,request_identity:I.identity(requestText),response_projection:projection,original_response_identity:I.identity(originalResponseText),public_body_donor:pin,replacements};
  store(N+"actual_get_records",records);
  store(N+"actual_progress",{complete_public_bodies:records.filter(x=>x.state==="COMPLETE_ORIGINAL_GET_AND_FULL_BODY_VERIFIED").length,last_public_git:pin.git_blob,actual_semantic_result:"RUNNING_NOT_YET_QUALIFIED"});
  if((ordinal+1)%4===0)notify({irq_archive_public_bodies_verified:ordinal+1,last_git:pin.git_blob,semantic_result:"pending final"});
  return body;
 }catch(error){
  if(records[ordinal].state!=="RETURNED_ERROR")records[ordinal].state="RETURNED_VALIDATION_FAILED";
  records[ordinal].original_response_text=originalResponseText;records[ordinal].original_response_identity=I.identity(originalResponseText);records[ordinal].error=String(error);store(N+"actual_get_records",records);throw error;
 }
}