function restoreReplaceStagingCapture(record,partText,workspace,I,projector){
  const require=(ok,msg)=>{if(!ok)throw Error(msg);};
  const same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
  require(record.schema==="heptakernel.bitmap-replace53.original-staging-capture.v1"&&same(I.identity(partText),record.part_identity),"exact original source part");
  const bytes=I.utf8(partText),texts={
    request:projector("restore",record.request_projection,{workspace},I),
    response:projector("restore",record.response_projection,{workspace},I)};
  for(const sub of record.substitutions){
    const segment=bytes.slice(sub.offset,sub.offset+sub.bytes);
    require(segment.length===sub.bytes&&I.sha256(segment)===sub.sha256,"complete original slice for raw response");
    require(texts[sub.target].split(sub.marker).length-1===sub.occurrences,"exact raw base64 substitution count");
    texts[sub.target]=texts[sub.target].split(sub.marker).join(I.base64Encode(segment));
  }
  require(same(I.identity(texts.request),record.original_request_identity)&&same(I.identity(texts.response),record.original_response_identity),"complete original serialized request and response");
  return {request_text:texts.request,response_text:texts.response,request:JSON.parse(texts.request),response:JSON.parse(texts.response)};
}
