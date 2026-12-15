async function uploadSequential(rows) {
 const unwrap=eval("("+load("github_unwrap_source")+")");
 for(const row of rows){
  if(load("bounded_upload_"+row.git_blob)===row.git_blob)continue;
  if(!/^\/(?:tmp|workspace)\/[A-Za-z0-9_./-]+$/.test(row.local_path)||!Number.isSafeInteger(row.bytes)||row.bytes<0||row.bytes>10485760||!/^[0-9a-f]{64}$/.test(row.sha256)||!/^[0-9a-f]{40}$/.test(row.git_blob))throw Error("invalid artifact row");
  const offsets=[];for(let n=0;n<row.bytes;n+=360000)offsets.push(n);
  const results=await Promise.allSettled(offsets.map(async offset=>{
   const count=Math.min(360000,row.bytes-offset);
   const code="import pathlib,base64,hashlib,json\np=pathlib.Path("+JSON.stringify(row.local_path)+")\na=p.stat();b=p.read_bytes();z=p.stat()\nassert (a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_size,z.st_mtime_ns,z.st_ctime_ns)\nassert len(b)=="+row.bytes+" and hashlib.sha256(b).hexdigest()=="+JSON.stringify(row.sha256)+" and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\\0'+b).hexdigest()=="+JSON.stringify(row.git_blob)+"\nprint(json.dumps(dict(offset="+offset+",count="+count+",base64=base64.b64encode(b["+offset+":"+ (offset+count)+"]).decode())))\n";
   let r=await tools.exec_command({cmd:"python3 -I -S -B - <<'PY'\n"+code+"PY",login:false,yield_time_ms:1000,max_output_tokens:500000}),out=r.output;
   while(r.session_id!==undefined){r=await tools.write_stdin({session_id:r.session_id,chars:"",yield_time_ms:1000,max_output_tokens:500000});out+=r.output;}
   if(r.exit_code!==0||out.startsWith("Warning:"))throw Error("artifact transport incomplete "+row.path);
   const data=JSON.parse(out);
   if(data.offset!==offset||data.count!==count||data.base64.length!==4*Math.ceil(count/3)||!/^[A-Za-z0-9+/]*={0,2}$/.test(data.base64))throw Error("chunk binding "+row.path);
   return data.base64;
  }));
  for(const x of results)if(x.status!=="fulfilled")throw Error(String(x.reason));
  const content=results.map(x=>x.value).join("");
  if(content.length!==4*Math.ceil(row.bytes/3))throw Error("whole encoded count");
  const result=unwrap(await tools.mcp__codex_apps__github_create_blob({repository_full_name:"TrillionniumFoundation/HeptaKernel",encoding:"base64",content}));
  if(result.sha!==row.git_blob)throw Error("remote blob mismatch "+row.path+" "+result.sha);
  store("bounded_upload_"+row.git_blob,result.sha);
 }
 return rows.map(row=>({...row,sha:row.git_blob}));
}