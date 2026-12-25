function derivePos72SharedComparisonReference(base,I) {
 const id4=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob,mode:x.mode});
 const selection_identity=I.identity(base.private_raw.texts.selection);
 if(selection_identity.git_blob!=="331029e02d5a787d0360837725e40f18726ee4c9"||selection_identity.bytes!==439260)throw Error("original qualified selection");
 return {selection_identity,
  available_sources:Object.fromEntries(Object.entries(base.private_raw.selection.available_sources).map(([p,v])=>[p,id4(v)])),
  qualification_tools:Object.fromEntries(Object.entries(base.private_raw.selection.qualification_tools).map(([p,v])=>[p,id4(v)])),
  planned_host:base.planned_host,
  source_qualification_root:"69bd56a4919354c9638bc41fbc364b095f11b1f9",
  original_full_static_root:"c5ce863464a727b347f347b1f76a924ef93c9b4b"};
}