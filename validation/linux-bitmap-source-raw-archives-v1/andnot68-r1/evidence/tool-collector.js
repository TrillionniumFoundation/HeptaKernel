async function collectSourceGzipOpaquePart(phase,name) {
 const Q="source_raw_gzip_peer:",I=eval(load("standard_integrity_util_v2")),cap=eval("("+load(Q+"capture_source")+")"),seal=eval("("+load(Q+"seal_source")+")");
 const info=load(Q+phase+":gzip_info:"+name);if(!info)throw Error("actual metadata absent");
 const key=Q+phase+":opaque_progress:"+name,progress=load(key)||{schema:"heptakernel.opaque-original-gzip-parts-progress.v1",phase,name,next_offset:0,page_count:0,parts:[],file_size:info.size,version:info.version,complete:false};
 if(progress.complete||progress.next_offset>=info.size)throw Error("file already complete");
 const partIndex=progress.parts.length,begin=progress.next_offset,end=Math.min(info.size,begin+6*65536),part=new Uint8Array(end-begin),pages=[],sourceKeys=[];
 const offsets=[];for(let offset=begin;offset<end;offset+=65536)offsets.push(offset);
 for(let first=0;first<offsets.length;first+=2){
  const group=offsets.slice(first,first+2);
  const settled=await Promise.allSettled(group.map(offset=>cap(Q+phase+":","gzip_page:"+name+":"+offset,"binary",{host:"desktop",path:info.path,expected_version:info.version,offset,limit:65536})));
  for(const s of settled)if(s.status!=="fulfilled")throw Error("fixed-page read orchestration rejected: "+String(s.reason));
 }
 for(let offset=begin;offset<end;offset+=65536){
  const role="gzip_page:"+name+":"+offset,r=load(Q+phase+":"+role);
  sourceKeys.push(Q+phase+":"+role);
  if(r.state!=="RETURNED"||r.is_error)throw Error("opaque original read not complete at "+offset);
  const u=I.U(JSON.parse(r.original_response_text)),b=new Uint8Array(I.base64Decode(u.data_base64)),n=Math.min(65536,info.size-offset);
  if(u.path!==info.path||u.version!==info.version||u.size!==info.size||u.offset!==offset||u.next_offset!==offset+n||b.length!==n||u.eof!==(offset+n===info.size)||I.sha256(b)!==u.chunk_sha256||I.base64Encode(b)!==u.data_base64)throw Error("complete original binary page identity");
  part.set(b,offset-begin);
  const token=I.base64Encode("OPAQUE_GZIP_ORIGINAL_PAGE_"+phase+"_"+name+"_"+offset);
  if(r.original_response_text.includes(token)||r.original_response_text.split(u.data_base64).length!==2)throw Error("unique opaque page factor");
  const template=r.original_response_text.replace(u.data_base64,token);
  if(template.replace(token,u.data_base64)!==r.original_response_text)throw Error("opaque page inverse");
  pages.push({kind:r.kind,tool:r.tool,request:r.request,request_text:r.request_text,state:r.state,is_error:r.is_error,original_response_identity:r.original_response_identity,original_response_template:template,opaque_token_base64:token,opaque_base64:u.data_base64,opaque_bytes:b.length,chunk_sha256:u.chunk_sha256});
 }
 const partIdentity=I.identity(part,384),content=I.base64Encode(part),request={repository_full_name:"TrillionniumFoundation/HeptaKernel",content,encoding:"base64"},requestText=JSON.stringify(request),createKey=Q+phase+":opaque_create:"+name+":"+partIndex;
 if(load(createKey))throw Error("do not resend immutable CREATE with an existing attempt record");
 store(createKey,{state:"DISPATCHED",request_text:requestText,request_identity:I.identity(requestText),part_identity:partIdentity});
 const response=await tools.mcp__codex_apps__github_create_blob(request),responseText=JSON.stringify(response);
 store(createKey,{state:"RETURNED",request_text:requestText,request_identity:I.identity(requestText),original_response_text:responseText,original_response_identity:I.identity(responseText),part_identity:partIdentity,is_error:!!response.isError});
 if(response.isError||I.U(response).sha!==partIdentity.git_blob)throw Error("binary CREATE returned wrong or error ACK");
 const createToken=I.base64Encode("OPAQUE_GZIP_EXACT_CREATE_CONTENT_"+phase+"_"+name+"_"+partIndex);
 if(requestText.includes(createToken)||requestText.split(content).length!==2)throw Error("unique original CREATE request factor");
 const requestTemplate=requestText.replace(content,createToken);if(requestTemplate.replace(createToken,content)!==requestText)throw Error("exact CREATE request inverse");
 const envelope={schema:"heptakernel.source-raw-gzip-complete-opaque-original-part.v1",phase,name,part_index:partIndex,begin,end,file_size:info.size,frozen_file_metadata:info,part_identity:partIdentity,pages,original_binary_create:{tool:"mcp__codex_apps__github_create_blob",request_template:requestTemplate,content_token_base64:createToken,request_identity:I.identity(requestText),content_derivation:"concatenate exact opaque page bytes in ascending original offsets; encode canonical base64",original_response_text:responseText,original_response_identity:I.identity(responseText),actual_sha:partIdentity.git_blob,actual_ack:true},text_decoding_of_opaque_bytes:false,whole_file_create_claim:false,full_file_digest_pending:true};
 const role=phase+"_opaque_"+name.replace(/[^a-z0-9]/g,"_")+"_part_"+String(partIndex).padStart(3,"0");
 await seal(Q,role,envelope);
 const body=load(Q+role),read=load(Q+role+":READBACK");
 const factor=eval("("+load("bitmap_weight_andnot_candidate:outer:factor_read_source")+")");
 const factoredGET=factor(read,body);
 const entry={part_index:partIndex,begin,end,bytes:part.length,original_page_offsets:pages.map(x=>x.request.offset),part_identity:partIdentity,capsule_identity:body.identity,binary_create_original_response_identity:I.identity(responseText),capsule_original_create:load(Q+role+":CREATE"),capsule_original_full_get:factoredGET};
 progress.parts.push(entry);progress.next_offset=end;progress.page_count+=pages.length;progress.complete=end===info.size;store(key,progress);
 for(const k of sourceKeys)store(k,null);
 store(createKey,{state:"RETURNED_PERSISTED",part_identity:partIdentity,actual_sha:partIdentity.git_blob,capsule_identity:body.identity});
 store(Q+role,{identity:body.identity,text:null});store(Q+role+":private_original",null);store(Q+role+":READBACK",null);store(Q+role+":READBACK_factored",factoredGET);
 return {phase,name,part_index:partIndex,begin,end,pages:pages.length,part_identity:partIdentity,capsule_identity:body.identity,complete:progress.complete};
}
