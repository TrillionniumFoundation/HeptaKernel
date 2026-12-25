function planBitmapReplaceSourceStaging(assembly,I) {
  const require=(ok,message)=>{if(!ok)throw Error(message);};
  const same=(a,b)=>["bytes","sha256","git_blob","mode"].every(k=>a[k]===b[k]);
  require(assembly&&assembly.executed===false&&Array.isArray(assembly.external_parts)&&assembly.external_parts.length===3,"exact unexecuted three-part assembly");
  let complete="",offset=0;
  const parts=assembly.external_parts.map((part,index)=>{
    require(typeof part.text==="string"&&typeof part.path==="string","complete original part and path");
    const data=I.utf8(part.text),identity={...I.identity(part.text),mode:384};
    require(data.length<=1048576&&same(identity,part.identity),"bounded complete original part identity");
    require(part.path.endsWith("/"+part.name)&&part.name.includes(identity.git_blob),"exact content-addressed fixed basename");
    if(Object.hasOwn(part,"offset"))require(part.offset===offset,"original byte order");
    const write_request={host:"desktop",path:part.path,expected_version:"absent",data_base64:I.base64Encode(data)};
    const row={index,offset,path:part.path,identity,write_request,
      write_request_identity:I.identity(I.canonical(write_request)),
      expected_postconditions:{mode:384,nlink:1,type:"regular",full_original_byte_readback:true},
      execution_status:"NOT_STAGED_NOT_AUTHORIZED_FOR_AUTOMATIC_DISPATCH"};
    complete+=part.text;offset+=data.length;return row;
  });
  require(complete===assembly.external_bundle_raw,"full original-byte concatenation");
  require(I.utf8(complete).length===offset,"no split codepoint or separator");
  return {schema:"heptakernel.bitmap-replace.source-original-staging-plan.v1",
    parts,whole_identity:I.identity(complete),process_starts:0,automatic_write:false,
    boundary:"Data-only proposal. Root reviews and separately authorizes any create-only write. Stop on an existing target or ambiguous ACK; never overwrite or retry an uncertain write."};
}
