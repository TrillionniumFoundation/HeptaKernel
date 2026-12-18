return async function receive_waitid_archive_local(first,count){
 const root="/workspace/scratch/284970d60e09/waitid-archive-recovery-20261217";
 const quote=s=>"'"+s.replace(/'/g,"'\\''")+"'";
 const {sha256}=Function(load("waitid_archive:hash_helper"))();
 function utf8(text){
  const result=[];
  for(const ch of text){
   const c=ch.codePointAt(0);
   if(c>=0xd800&&c<=0xdfff)throw Error("invalid Unicode");
   if(c<128)result.push(c);
   else if(c<2048)result.push(192|(c>>6),128|(c&63));
   else if(c<65536)result.push(224|(c>>12),128|((c>>6)&63),128|(c&63));
   else result.push(240|(c>>18),128|((c>>12)&63),128|((c>>6)&63),128|(c&63));
  }
  return new Uint8Array(result);
 }
 async function command(cmd){
  const initial=await tools.exec_command({cmd,workdir:root,max_output_tokens:4000});
  let r=initial,output=initial.output,observations=[initial];
  while(r.session_id!==undefined&&r.exit_code===undefined){
   r=await tools.write_stdin({session_id:r.session_id,chars:"",yield_time_ms:1000,max_output_tokens:4000});
   observations.push(r);output+=r.output;
  }
  const complete={...r,output,execution_observations:observations};
  if(r.exit_code!==0){store("waitid_archive:local_command_failure",complete);throw Error("local evidence command failed; inspect retained result");}
  return complete;
 }
 let pending=load("waitid_archive:local_pending");
 if(pending&&(pending.first!==first||pending.count!==count))throw Error("different local batch pending");
 if(!pending){
  const result=await command("python3 -I -S -B "+quote(root+"/receive-local.py")+" prepare --first "+first+" --count "+count);
  const prep=JSON.parse(result.output);
  pending={first,count,prep,preparation_execution:result};
  store("waitid_archive:local_pending",pending);
 }
 if(pending.raw===undefined){
  let result,exception;
  try{result=await tools.mcp__codex_apps__h_read_multiple_files(pending.prep.request);}
  catch(error){exception=String(error);}
  pending.raw=exception===undefined?result.content.filter(x=>x.type==="text").map(x=>x.text).join("\n"):exception;
  pending.captured=JSON.stringify(exception===undefined?result:{transport_exception_text:exception},null,2)+"\n";
  pending.is_error=exception!==undefined||!!result?.isError;
  pending.transport_exception=exception!==undefined;
  store("waitid_archive:local_pending",pending);
 }
 const writer=[
  "from pathlib import Path",
  "import hashlib,json,os,sys",
  "os.umask(0o077);v=json.loads(sys.argv[1]);root=Path(v['root']);path=Path(v['path'])",
  "assert path.parent==root/'responses' and not path.is_symlink()",
  "data=v['content'].encode('utf-8');offset=v['offset']",
  "if not path.exists():",
  " assert offset==0",
  " with path.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())",
  "else:",
  " assert path.is_file() and path.stat().st_nlink==1",
  " existing=path.read_bytes();assert len(existing)>=offset",
  " overlap=min(len(data),len(existing)-offset);assert existing[offset:offset+overlap]==data[:overlap]",
  " if overlap<len(data):",
  "  assert len(existing)==offset+overlap",
  "  with path.open('ab') as f:f.write(data[overlap:]);f.flush();os.fsync(f.fileno())",
  "if v['final']:",
  " raw=path.read_bytes();assert len(raw)==v['bytes'] and hashlib.sha256(raw).hexdigest()==v['sha256']",
  " print(json.dumps({'path':str(path),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\\0'+raw).hexdigest()}))",
  "else:print(json.dumps({'retained_prefix':path.stat().st_size}))"
 ].join("\n");
 async function persist(path,text){
  const bytes=utf8(text),sum=sha256(bytes),chars=Array.from(text);
  const chunkSize=bytes.length===text.length?48000:16000;
  let offset=0,finalIdentity;
  for(let i=0;i<chars.length;i+=chunkSize){
   const part=chars.slice(i,i+chunkSize).join("");
   const payload={root,path,content:part,offset,final:i+chunkSize>=chars.length,bytes:bytes.length,sha256:sum};
   const r=await command("python3 -I -S -B -c "+quote(writer)+" "+quote(JSON.stringify(payload)));
   offset+=utf8(part).length;
   if(payload.final)finalIdentity=JSON.parse(r.output);
  }
  if(offset!==bytes.length||!finalIdentity)throw Error("incomplete local response retention");
  return finalIdentity;
 }
 if(!pending.text_identity){
  pending.text_identity=await persist(pending.prep.response_path,pending.raw);
  store("waitid_archive:local_pending",pending);
 }
 if(!pending.captured_identity){
  pending.captured_identity=await persist(pending.prep.captured_result_path,pending.captured);
  store("waitid_archive:local_pending",pending);
 }
 const outcome={
  attempt:pending.prep.attempt,is_error:pending.is_error,
  transport_exception:pending.transport_exception,
  original_native_response_available:!pending.transport_exception,
  original_text:pending.text_identity,captured_tool_result:pending.captured_identity,
  Git_uploaded:false,Git_requests:0
 };
 if(!pending.outcome_identity){
  pending.outcome_identity=await persist(pending.prep.outcome_path,JSON.stringify(outcome,null,2)+"\n");
  store("waitid_archive:local_pending",pending);
 }
 const final=await command("python3 -I -S -B "+quote(root+"/receive-local.py")+" finish --attempt "+quote(pending.prep.attempt)+" --outcome "+quote(pending.prep.outcome_path));
 const result=JSON.parse(final.output);
 store("waitid_archive:last_local_execution",final);
 store("waitid_archive:last_local_result",result);
 store("waitid_archive:local_pending",null);
 return result;
};