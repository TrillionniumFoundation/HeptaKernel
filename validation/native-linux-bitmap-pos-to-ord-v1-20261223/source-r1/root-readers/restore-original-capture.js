function restorePos61OriginalCapture(graph,bindings,I){
 "use strict";
 if(!graph||graph.schema!=="heptakernel.original-capture-lexical-graph.v1"||!Array.isArray(graph.nodes)||typeof graph.root_id!=="string")throw Error("exact original capture graph");
 const restored=new Map(),identities=[],counts={private_slots:0,splices:0};
 function replaceExact(text,marker,value,count){if(typeof marker!=="string"||!marker.length||!Number.isInteger(count)||count<1||text.split(marker).length-1!==count)throw Error("complete unique recorded marker census");return text.split(marker).join(value);}
 for(const node of graph.nodes){
  if(!node||typeof node.id!=="string"||restored.has(node.id)||typeof node.template!=="string"||!Array.isArray(node.private_slots)||!Array.isArray(node.splices)||!node.original_identity)throw Error("complete declared original node");
  let raw=node.template;
  for(const slot of node.private_slots){
   const value=bindings[slot.binding_alias];
   if(typeof value!=="string"||!["bytes","sha256","git_blob","mode"].every(k=>I.identity(value)[k]===slot.value_identity[k]))throw Error("explicit actual private binding");
   raw=replaceExact(raw,slot.marker,value,slot.occurrences);counts.private_slots++;
  }
  for(const splice of node.splices){
   if(!restored.has(splice.node))throw Error("original dependencies must precede their use");
   const value=restored.get(splice.node);let encoded;
   if(splice.codec==="literal")encoded=value;
   else if(splice.codec==="json-string-content")encoded=JSON.stringify(value).slice(1,-1);
   else if(splice.codec==="base64-original-byte-slice"){
    const original=I.utf8(value);
    if(!Number.isInteger(splice.offset)||!Number.isInteger(splice.bytes)||splice.offset<0||splice.bytes<0||splice.offset+splice.bytes>original.length)throw Error("exact original byte slice");
    const part=original.slice(splice.offset,splice.offset+splice.bytes);
    if(I.sha256(part)!==splice.chunk_sha256)throw Error("original fixed page chunk identity");
    encoded=I.base64Encode(part);
   }else throw Error("unsupported lexical splice codec");
   raw=replaceExact(raw,splice.marker,encoded,splice.occurrences);counts.splices++;
  }
  const actual=I.identity(raw,node.original_identity.mode);
  if(!["bytes","sha256","git_blob","mode"].every(k=>actual[k]===node.original_identity[k]))throw Error("whole original node identity");
  restored.set(node.id,raw);identities.push({id:node.id,identity:actual,whole_original_equal:true});
 }
 if(!restored.has(graph.root_id))throw Error("complete original root absent");
 return {original_text:restored.get(graph.root_id),identity:identities.find(x=>x.id===graph.root_id).identity,nodes:identities,counts,scope:"Exact original strings only; no JSON number reserialization, guessed data, network, filesystem, process or producer action."};
}
