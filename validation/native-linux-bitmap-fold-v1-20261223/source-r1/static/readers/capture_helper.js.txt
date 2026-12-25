async function captureOriginalArchiveRead(prefix,role,kind,request){
 const I=eval(load("standard_integrity_util_v2")),names={status:"mcp__codex_apps__h_process_status",read:"mcp__codex_apps__h_process_read",info:"mcp__codex_apps__h_file_info",binary:"mcp__codex_apps__h_binary_read",batch:"mcp__codex_apps__h_read_multiple_files",view:"mcp__codex_apps__h_view"},tool=names[kind],key=prefix+role;
 if(!tool||load(key))throw Error("existing attempt or unknown readonly kind");
 const base={kind,tool,request,request_text:JSON.stringify(request)},dispatched={...base,state:"DISPATCHED"};
 store(key,dispatched);
 try{
  const response=await tools[tool](request),text=JSON.stringify(response);
  const record={...base,state:"RETURNED",is_error:!!response.isError,original_response_text:text,original_response_identity:I.identity(text)};
  store(key,record);return record;
 }catch(error){store(key,{...base,state:"THREW",observed_error:String(error)});throw error;}
}