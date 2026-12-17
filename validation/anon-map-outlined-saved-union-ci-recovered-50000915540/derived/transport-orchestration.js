async function fetchOriginalChunkBatch(label,maximum=3){
 const u=new Function(load("recovered:byte-utils")+"\nreturn {decode64Data,identityData};")();
 const state=load("zip-recovery-02:cursor:"+label);if(!state)throw Error("Unknown original file");
 function parsed(r){if(r.isError)throw Error(r.content?.find(x=>x.type==="text")?.text||JSON.stringify(r.structuredContent));return r.structuredContent||JSON.parse(r.content.find(x=>x.type==="text").text);}
 function decode(s){const arr=[];let n=0;for(let i=0;i<s.length;i+=4096){const b=u.decode64Data(s.slice(i,i+4096));arr.push(b);n+=b.length;}const b=new Uint8Array(n);let at=0;for(const p of arr){b.set(p,at);at+=p.length;}return b;}
 const offsets=[];
 for(let offset=state.next_offset;offset<state.expected.bytes&&offsets.length<maximum;offset+=65536)if(!state.chunks[String(offset)])offsets.push(offset);
 if(!state.version&&offsets.length>1)offsets.splice(1);
 const rows=await Promise.allSettled(offsets.map(async offset=>{
  const args={host:"ai395",path:state.path,offset,limit:65536};
  if(state.version)args.expected_version=state.version;
  const r=await tools.mcp__codex_apps__h_binary_read(args);const p=parsed(r);
  if(p.offset!==offset||p.size!==state.expected.bytes||(state.version&&p.version!==state.version))throw Error("Source version/size/offset differs");
  const b=decode(p.data_base64),id=u.identityData(b);
  if(id.sha256!==p.chunk_sha256||offset+b.length!==p.next_offset||p.eof!==(p.next_offset===state.expected.bytes))throw Error("Original chunk digest/bounds differ");
  return{p,identity:id};
 }));
 const failures=[];
 for(let i=0;i<rows.length;i++){
  const result=rows[i];if(result.status!=="fulfilled"){failures.push({offset:offsets[i],error:String(result.reason)});continue;}
  const {p,identity}=result.value;
  if(!state.version)state.version=p.version;
  if(p.version!==state.version)throw Error("Mixed versions");
  store("zip-recovery-02:chunk:"+label+":"+p.offset,p.data_base64);
  state.chunks[String(p.offset)]={offset:p.offset,next_offset:p.next_offset,eof:p.eof,version:p.version,...identity};
 }
 while(state.chunks[String(state.next_offset)])state.next_offset=state.chunks[String(state.next_offset)].next_offset;
 state.last_read_errors=failures;state.complete=state.next_offset===state.expected.bytes;
 store("zip-recovery-02:cursor:"+label,state);
 return{label,next_offset:state.next_offset,size:state.expected.bytes,complete:state.complete,new_successful_chunks:rows.length-failures.length,failed_reads:failures};
}

async function sealAvailableOriginalTraceParts(){
 const u=new Function(load("recovered:byte-utils")+"\nreturn {utf8Data,decode64Data,encode64Data,identityData};")();
 const state=load("zip-recovery-02:cursor:union-trace");
 const parts=load("zip-recovery-02:trace-parts")||[];
 const width=393216;
 while(parts.length*width<state.next_offset){
  const start=parts.length*width,end=Math.min(start+width,state.expected.bytes);
  if(state.next_offset<end)break;
  const bytes=new Uint8Array(end-start);
  for(let offset=start;offset<end;offset+=65536){
   const raw=load("zip-recovery-02:chunk:union-trace:"+offset);if(typeof raw!=="string")throw Error("Missing verified chunk");
   let at=offset-start;
   for(let k=0;k<raw.length;k+=4096){const b=u.decode64Data(raw.slice(k,k+4096));bytes.set(b,at);at+=b.length;}
  }
  const binary=u.identityData(bytes),textRaw=u.encode64Data(bytes)+"\n",transport=u.identityData(u.utf8Data(textRaw));
  const created=await tools.mcp__codex_apps__github_create_blob({repository_full_name:"TrillionniumFoundation/HeptaKernel",content:textRaw,encoding:"utf-8"});
  if(created.structuredContent?.sha!==transport.git_blob)throw Error("Part create identity differs");
  const back=await tools.mcp__codex_apps__github_fetch_blob({repository_full_name:"TrillionniumFoundation/HeptaKernel",blob_sha:transport.git_blob});
  if(back.structuredContent?.content!==textRaw)throw Error("Complete original part remote readback differs");
  const record={index:parts.length,offset:start,end_offset:end,original_compressed_bytes:binary,transport_encoding:"strict base64 ASCII plus one LF",transport,repo_path:"validation/anon-map-outlined-saved-union-ci-recovered-50000915540/derived/trace-parts/part-"+String(parts.length).padStart(6,"0")+".b64",whole_remote_transport_readback:true,source_version:state.version};
  parts.push(record);store("zip-recovery-02:trace-parts",parts);
 }
 return{parts:parts.length,sealed_original_bytes:parts.length?parts.at(-1).end_offset:0,source_read_cursor:state.next_offset,source_bytes:state.expected.bytes};
}
