(function restoreOriginalFileCapture(envelope,bindings,projector,I){
 for(const slot of envelope.private_slots){const value=bindings[slot.slot];if(typeof value!=="string"||I.utf8(value).length!==slot.bytes||I.sha256(I.utf8(value))!==slot.sha256)throw Error("Private slot identity");}
 const originalText=projector(envelope.whole_file_projection,bindings,"restore",I).text;
 const id=I.identity(originalText);
 if(id.bytes!==envelope.original_identity.bytes||id.sha256!==envelope.original_identity.sha256||id.git_blob!==envelope.original_identity.git_blob)throw Error("Whole original identity");
 if(projector(originalText,bindings,"project",I).text!==envelope.whole_file_projection)throw Error("Whole projection forward");
 const originals=[];
 for(const capture of envelope.captures){
  const skeleton=projector(capture.projection,bindings,"restore",I).text;
  let restored=skeleton;
  const factor=capture.file_base64_factor;
  if(factor){
   const bytes=I.utf8(originalText).slice(factor.offset,factor.offset+factor.bytes);
   if(bytes.length!==factor.bytes||I.sha256(bytes)!==factor.sha256)throw Error("Original slice identity");
   if(skeleton.split(factor.marker).length-1!==factor.occurrences)throw Error("Factor occurrence count");
   restored=skeleton.split(factor.marker).join(I.base64Encode(bytes));
  }
  const actual=I.identity(restored),expected=capture.original_identity;
  if(actual.bytes!==expected.bytes||actual.sha256!==expected.sha256||actual.git_blob!==expected.git_blob)throw Error("Complete serialized capture identity");
  if(projector(skeleton,bindings,"project",I).text!==capture.projection)throw Error("Capture forward projection");
  originals.push(restored);
 }
 return {original_text:originalText,original_identity:id,serialized_original_captures:originals};
})