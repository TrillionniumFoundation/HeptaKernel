async function preserveAggregateOpaqueGzipPackets(key,capture,canonicalPrefix){
 const I=eval(load("recovery-integrity-helpers").content),U=I.U,C=eval("("+load("root-create-verified-source")+")"),P=eval("("+load("root-lexical-projector-text")+")"),bindings=load("aggregate-source-238-projection-bindings"),strip=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
 if(load(key+"-preservation-dispatched"))throw Error("archive preservation already dispatched");
 store(key+"-preservation-dispatched",true);
 const rows=[],name=capture.path.split("/").pop(),whole=strip(capture.identity);
 for(let i=0;i<capture.pages.length;i+=6){
  const original=capture.pages.slice(i,i+6),records=[],payloads=[],partBytes=[];let first=null,end=null;
  for(let j=0;j<original.length;j++){const r=JSON.parse(JSON.stringify(original[j])),v=U(JSON.parse(r.original_response_text)),bytes=I.base64Decode(v.data_base64);
   if(first===null)first=v.offset;if(end!==null&&end!==v.offset)throw Error("noncontiguous packet");end=v.next_offset;partBytes.push(...bytes);
   const marker=I.base64Encode(I.utf8("AGGREGATE_OPAQUE_GZIP_PAGE_REFERENCE_V1:"+name+":"+v.offset+":"+bytes.length));
   if(r.original_response_text.includes(marker))throw Error("payload marker collision");
   const occurrences=r.original_response_text.split(v.data_base64).length-1;if(!v.data_base64||occurrences<1)throw Error("opaque payload missing");
   r.original_response_template=r.original_response_text.split(v.data_base64).join(marker);delete r.original_response_text;
   records.push(r);payloads.push({page_index:i+j,packet_record_index:j,offset:v.offset,bytes:bytes.length,content_base64:v.data_base64,reference_base64:marker,occurrences});
  }
  const partIdentity=I.identity(partBytes,384),partNumber=rows.length,partName=name+".part-"+String(partNumber).padStart(3,"0"),bk=key+"-part-"+partNumber;
  const packet={schema:"heptakernel.actual-opaque-binary-page-packet.v1",name,packet_number:partNumber,whole_computed_identity:whole,first_offset:first,end_offset:end,part_identity:partIdentity,records,payloads,representation:"Original H response templates plus exact opaque base64 payloads; restore every original response string before provenance verification."};
  const privateText=I.canonical(packet),publicText=P(privateText,bindings,"project",I).text;if(P(publicText,bindings,"restore",I).text!==privateText)throw Error("packet full lexical inverse");
  const restored=JSON.parse(P(publicText,bindings,"restore",I).text);
  for(let j=0;j<restored.records.length;j++){const p=restored.payloads[j],r=restored.records[j];const textValue=r.original_response_template.split(p.reference_base64).join(p.content_base64);if(textValue!==original[j].original_response_text||I.canonical(I.identity(textValue))!==I.canonical(r.original_response_identity))throw Error("whole original opaque response inverse");}
  const request={repository_full_name:"TrillionniumFoundation/HeptaKernel",content:I.base64Encode(partBytes),encoding:"base64"};
  store(bk+"-binary-request",request);store(bk+"-binary-create-dispatched",true);
  const ack=await tools.mcp__codex_apps__github_create_blob(request);store(bk+"-binary-create-original",ack);if(ack.isError||U(ack).sha!==partIdentity.git_blob)throw Error("actual binary part CREATE acknowledgement");
  store(bk+"-binary-identity",partIdentity);store(bk+"-binary-base64",request.content);
  await C(bk+"-packet-public",publicText);store(bk+"-packet-private-text",privateText);
  const ackText=JSON.stringify(ack),row={index:partNumber,name:partName,path:canonicalPrefix+"/parts/"+partName,first_offset:first,end_offset:end,identity:partIdentity,packet_identity:load(bk+"-packet-public-identity"),packet_path:canonicalPrefix+"/captures/"+name+".pages-"+String(partNumber).padStart(3,"0")+".json",original_packet_identity:I.identity(privateText),binary_create_request_identity:I.identity(JSON.stringify(request)),binary_create_original_text:ackText,binary_create_original_identity:I.identity(ackText),binary_create_acknowledged:true,binary_GET:false,packet_complete_Git_GET:true};
  rows.push(row);store(key+"-packet-rows",rows);notify({archive:name,stored_parts:rows.length,total_parts:Math.ceil(capture.pages.length/6),complete_bytes:end});
 }
 const captureRecords={path:capture.path,identity:capture.identity,version:capture.version,before:capture.before,pages:capture.pages,after:capture.after};
 const index={schema:"heptakernel.complete-original-gzip-packet-index.v1",name,path:capture.path,identity:capture.identity,version:capture.version,before:capture.before,after:capture.after,page_count:capture.pages.length,part_limit_bytes:393216,parts:rows,complete_original_records_identity:I.identity(I.canonical(captureRecords)),whole_git_object_created:rows.length===1&&rows[0].identity.git_blob===whole.git_blob,binary_GET:false,Git_packet_full_GET:true,representation:rows.length===1?"One actual Git binary part equals the whole compressed file; complete UTF8 original-page packet was GET-verified.":"Ordered actual Git binary fragments and independently retrievable UTF8 original-page packets. Whole identity is computed from all captured original bytes, not a whole Git CREATE acknowledgement.",scope:"Complete original compressed bytes; independent inflation and raw semantics are separate gates."};
 const privateText=I.canonical(index),publicText=P(privateText,bindings,"project",I).text;if(P(publicText,bindings,"restore",I).text!==privateText)throw Error("index full lexical inverse");
 store(key+"-index-private-text",privateText);await C(key+"-index-public",publicText);store(key+"-preservation-complete",true);
 return{name,parts:rows.length,pages:capture.pages.length,identity:capture.identity,index:load(key+"-index-public-identity"),binary_create_count:rows.length,binary_GET:false,complete_packet_GETs:rows.length};
}