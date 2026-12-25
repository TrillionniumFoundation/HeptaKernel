async function readPos61FixedBatch(prefix,index,offsets,role){
 const I=eval(load("standard_integrity_util_v2")),C=eval("("+load("safe_git_create_read_function_v3")+")"),plan=load(prefix+"part"+index+":plan"),before=load(prefix+"part"+index+":before_metadata");
 const funcs=eval("(()=>{"+load(prefix+"capsule_protection_source").text+";return {protectPos61StagingCapsule,factorPos61ExactBase64};})()");
 const sourceBytes=I.utf8(load(prefix+"bundle").text),records=[];
 for(const offset of offsets){
  if(!Number.isInteger(offset)||offset<0||offset>=plan.identity.bytes||offset%65536!==0)throw Error("exact fixed page offset");
  const key=prefix+"part"+index+":page:"+offset;
  if(load(key+":dispatched"))throw Error("page already dispatched; inspect original response");
  const request={host:"desktop",path:plan.path,offset,limit:65536,expected_version:before.version};
  store(key+":request_original",JSON.stringify(request));store(key+":dispatched",true);
  let r;try{r=await tools.mcp__codex_apps__h_binary_read(request);}catch(e){store(key+":exception_original",JSON.stringify({name:e.name,message:e.message,stack:e.stack}));throw e;}
  const raw=JSON.stringify(r);store(key+":response_original",raw);store(key+":response_identity",I.identity(raw));
  if(r.isError)throw Error("original page error "+index+":"+offset);
  const v=I.U(r),bytes=I.base64Decode(v.data_base64),expectedLength=Math.min(65536,plan.identity.bytes-offset);
  if(v.path!==plan.path||v.version!==before.version||v.offset!==offset||v.size!==plan.identity.bytes||bytes.length!==expectedLength||v.next_offset!==offset+bytes.length||v.eof!==(v.next_offset===plan.identity.bytes)||I.sha256(bytes)!==v.chunk_sha256)throw Error("page original metadata/hash "+index+":"+offset);
  for(let k=0;k<bytes.length;k++)if(bytes[k]!==sourceBytes[plan.offset+offset+k])throw Error("original source slice differs "+index+":"+offset+":"+k);
  const rawIdentity=I.identity(bytes,384),factored=funcs.factorPos61ExactBase64(raw,v.data_base64,"<ORIGINAL_BASE64_POS61_PART_"+index+"_OFFSET_"+offset+">",{source_bundle:load(prefix+"bundle").identity,byte_offset:plan.offset+offset,bytes:bytes.length,raw_identity:rawIdentity},I);
  const row={offset,next_offset:v.next_offset,eof:v.eof,chunk_sha256:v.chunk_sha256,version:v.version,raw_identity:rawIdentity};
  store(key+":verified",row);store(key+":response_factored",factored);
  records.push({request_original:JSON.stringify(request),response_original_factored:factored,verified:row});
 }
 const payload={schema:"heptakernel.pos61-staging-fixed-page-batch.v1",part:index,plan,before_metadata_request_original:load(prefix+"part"+index+":before_request_original"),before_metadata_response_original:load(prefix+"part"+index+":before_response_original"),pages:records,all_actual_original_page_bytes_equal_frozen_ranges:true,producer_starts:0,main_writes:0};
 const envelope=funcs.protectPos61StagingCapsule(payload,load(prefix+"private_bindings"),I),t=I.canonical(envelope);
 store(prefix+role,{text:t,identity:I.identity(t)});const id=await C(prefix,role);
 store(prefix+role+":page_offsets",offsets);return{part:index,offsets,original_bytes:records.reduce((s,r)=>s+r.verified.raw_identity.bytes,0),capsule:id};
}
