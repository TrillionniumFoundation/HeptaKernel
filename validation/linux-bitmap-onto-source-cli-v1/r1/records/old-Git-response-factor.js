function factoredPublicGitReplyV1(I){
 function map(v,text,marker,reverse){
  if(typeof v==="string"){
   const a=reverse?marker:text,b=reverse?text:marker;
   if(v===a)return b;
   const quoted=JSON.stringify(a),replacement=JSON.stringify(b);
   return v.includes(quoted)?v.split(quoted).join(replacement):v;
  }
  if(Array.isArray(v))return v.map(x=>map(x,text,marker,reverse));
  if(v&&typeof v==="object")return Object.fromEntries(Object.entries(v).map(([k,x])=>[k,map(x,text,marker,reverse)]));
  return v;
 }
 function factor(raw,publicText){
  const id=I.identity(publicText),marker="<COMPLETE_PUBLIC_GIT_BLOB_"+id.git_blob+">",serialized=JSON.stringify(raw);
  if(serialized.includes(marker))throw Error("marker collision");
  const factored=JSON.stringify(map(raw,publicText,marker,false));
  const record={public_text_identity:id,marker,retained_original_response_serialization_identity:I.identity(serialized),factored_response_text:factored};
  if(restore(record,publicText)!==serialized)throw Error("whole Git reply roundtrip");
  return record;
 }
 function restore(record,publicText){
  if(I.canonical(I.identity(publicText))!==I.canonical(record.public_text_identity))throw Error("complete public blob identity");
  const original=JSON.stringify(map(JSON.parse(record.factored_response_text),publicText,record.marker,true));
  if(I.canonical(I.identity(original))!==I.canonical(record.retained_original_response_serialization_identity))throw Error("retained original GET object serialization");
  return original;
 }
 return{factor,restore};
}
