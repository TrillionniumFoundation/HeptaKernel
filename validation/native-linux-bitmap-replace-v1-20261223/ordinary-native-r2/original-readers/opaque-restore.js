function restoreWholeFileFactoredCapture(envelope,bindings,I,lexicalProjector){
 if(envelope.schema!=="heptakernel.complete-original-file-capture-factored-reversible.v1")throw Error("capture schema");
 const same=(a,b)=>I.canonical(a)===I.canonical(b);
 const factored=lexicalProjector(envelope.projection,bindings,"restore",I).text;
 if(!same(I.identity(factored),envelope.factored_original_identity))throw Error("complete factored original identity");
 const files=JSON.parse(factored).files;
 let original=factored;
 for(const item of envelope.page_factors){
  if(!files[item.file_role]||!Number.isSafeInteger(item.offset)||!Number.isSafeInteger(item.length)||item.offset<0||item.length<0)throw Error("whole file factor");
  const file=files[item.file_role];
  const isBinary=typeof file.body_base64==="string";
  if(isBinary=== (typeof file.body_text==="string"))throw Error("exactly one complete text or opaque binary body");
  const bytes=isBinary?I.base64Decode(file.body_base64):I.utf8(file.body_text);
  if(item.offset+item.length>bytes.length)throw Error("page range");
  const slice=bytes.slice(item.offset,item.offset+item.length);
  if(I.sha256(slice)!==item.chunk_sha256)throw Error("original page chunk SHA");
  const body=I.base64Encode(slice);
  if(original.split(item.placeholder_base64).length-1!==item.original_occurrences)throw Error("original response placeholder multiplicity");
  original=original.split(item.placeholder_base64).join(body);
 }
 if(!same(I.identity(original),envelope.original_identity))throw Error("whole original capture identity");
 return {text:original,value:JSON.parse(original)};
}
