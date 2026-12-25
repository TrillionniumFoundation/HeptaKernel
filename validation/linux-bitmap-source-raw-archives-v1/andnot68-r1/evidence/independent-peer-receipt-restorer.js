function restoreFoldGitReceipt(record,bodies,I){
  let raw=record.projection;
  for(const factor of record.factors){
    const body=bodies[factor.identity.git_blob];
    if(typeof body!=="string"||I.canonical(I.identity(body))!==I.canonical(factor.identity))throw Error("factor identity "+factor.identity.git_blob);
    let encoded=body;
    for(let n=0;n<factor.json_escape_depth;n++)encoded=JSON.stringify(encoded).slice(1,-1);
    const count=raw.split(factor.marker).length-1;
    if(count!==factor.occurrences)throw Error("factor multiplicity");
    raw=raw.split(factor.marker).join(encoded);
  }
  if(I.canonical(I.identity(raw))!==I.canonical(record.original_serialization_identity))throw Error("original record identity");
  return {serialization:raw,value:JSON.parse(raw)};
}
