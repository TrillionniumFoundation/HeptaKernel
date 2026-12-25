function replaceOuterPrivateProjection(mode,value,bindings,I) {
  const marker="{{PRIVATE_WORKSPACE}}";
  const expected="3d6770ca4226d9ec2e5c063a7a6ec0bf915ab2b454ebadaaaabeb6c7c610a1c7";
  const require=(ok,message)=>{if(!ok)throw Error(message);};
  const same=(a,b)=>["bytes","sha256","git_blob","mode"].every(k=>a[k]===b[k]);
  require(bindings&&Object.keys(bindings).length===1&&typeof bindings.workspace==="string","exact private workspace binding");
  const workspace=bindings.workspace;
  require(I.sha256(I.utf8(workspace))===expected,"fixed workspace identity");
  if(mode==="project"){
    require(typeof value==="string"&&!value.includes(marker),"original text and reserved marker");
    const occurrences=value.split(workspace).length-1;
    const projected=value.split(workspace).join(marker);
    return {schema:"heptakernel.bitmap-replace.outer-lexical-private-projection.v1",
      status:"EXPLICIT_PROJECTION_NOT_ORIGINAL_AND_NOT_EXECUTABLE",
      original_identity:I.identity(value),projection_identity:I.identity(projected),
      original_storage:"COMPUTED_ONLY; no original operational Git object claimed",
      substitutions:[{slot:"PRIVATE_WORKSPACE",marker,occurrences,
        original_utf8_bytes:I.utf8(workspace).length,original_sha256:expected}],
      projection_text:projected};
  }
  require(mode==="restore"&&value&&value.schema==="heptakernel.bitmap-replace.outer-lexical-private-projection.v1","projection mode/schema");
  require(value.status==="EXPLICIT_PROJECTION_NOT_ORIGINAL_AND_NOT_EXECUTABLE"&&typeof value.projection_text==="string","explicit projection boundary");
  require(Array.isArray(value.substitutions)&&value.substitutions.length===1,"one fixed substitution");
  const slot=value.substitutions[0];
  require(slot.slot==="PRIVATE_WORKSPACE"&&slot.marker===marker&&slot.original_sha256===expected&&slot.original_utf8_bytes===I.utf8(workspace).length,"complete private-slot identity");
  require(Number.isSafeInteger(slot.occurrences)&&slot.occurrences>=0&&value.projection_text.split(marker).length-1===slot.occurrences,"exact replacement census");
  require(same(I.identity(value.projection_text),value.projection_identity),"full projection identity");
  const original=value.projection_text.split(marker).join(workspace);
  require(same(I.identity(original),value.original_identity),"full restored original identity");
  return original;
}
