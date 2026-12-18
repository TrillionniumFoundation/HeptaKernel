function reviewLibraryExtensionObjects(specs, manifest, sources, values, identityData, utf8Data, decode64Data, encode64Data) {
  function need(v,m){if(!v)throw Error(m);}
  const same=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
  const rows=[];
  for(const spec of specs){
    const item=manifest.components.find(x=>x.id===spec.id);
    const text64=values[spec.b64Key];
    const raw=decode64Data(text64.trim());
    need(encode64Data(raw)+"\n"===text64,"Canonical B64 "+spec.id);
    const id=identityData(raw), prior=spec.report[spec.objectKey];
    need(JSON.stringify(id)===JSON.stringify({bytes:prior.bytes,sha256:prior.sha256,git_blob:prior.git_blob}),"Whole original object "+spec.id);
    need(raw.length===item.expected_object.bytes&&id.sha256===item.expected_object.sha256,"Manifest object "+spec.id);
    const dv=new DataView(raw.buffer,raw.byteOffset,raw.byteLength);
    const q=p=>{const v=dv.getBigUint64(p,true);need(v<=BigInt(Number.MAX_SAFE_INTEGER),"Safe data extent");return Number(v);};
    need(same(raw.slice(0,7),new Uint8Array([127,69,76,70,2,1,1]))&&dv.getUint16(16,true)===1&&dv.getUint16(18,true)===62,"ELF64 relocatable shape");
    const at=q(40);need(dv.getUint16(58,true)===64&&dv.getUint16(60,true)===8&&at+512===raw.length,"Eight section extent");
    const ext=n=>({offset:q(at+64*n+24),bytes:q(at+64*n+32)});
    const text=ext(1),meta=ext(7),rela=ext(6);
    need(text.offset===64&&text.offset+text.bytes<=at&&meta.offset+meta.bytes===at&&rela.bytes===0,"Data section extents");
    const predicted=new Uint8Array(32+item.exports.length*320), out=new DataView(predicted.buffer);
    predicted.set(utf8Data("HIALVW01"));[1,item.exports.length,320].forEach((v,i)=>out.setBigUint64(8+8*i,BigInt(v),true));
    item.exports.forEach((x,i)=>{
      const base=32+i*320,n=utf8Data(x.name);
      need(n.length<=128&&x.parameters.length<=16,"Metadata shape");
      [2,n.length,x.parameters.length,x.result,x.effects].forEach((v,k)=>out.setBigUint64(base+k*8,BigInt(v),true));
      x.parameters.forEach((v,k)=>out.setBigUint64(base+40+8*k,BigInt(v),true));
      predicted.set(n,base+168);
      [i+2,x.call_sites,1].forEach((v,k)=>out.setBigUint64(base+296+8*k,BigInt(v),true));
    });
    need(meta.bytes===predicted.length&&same(raw.slice(meta.offset,meta.offset+meta.bytes),predicted),"Whole predicted metadata "+spec.id);
    const actualText=identityData(raw.slice(text.offset,text.offset+text.bytes)),actualMeta=identityData(predicted),canonical=spec.report[spec.canonicalKey];
    for(const [kind,actual] of [["text",actualText],["metadata",actualMeta]]){
      const priorIdentity=canonical[kind],expected=item["expected_"+kind];
      need(actual.bytes===priorIdentity.bytes&&actual.sha256===priorIdentity.sha256&&actual.git_blob===priorIdentity.git_blob,"Canonical report identity "+kind);
      need(actual.bytes===expected.bytes&&actual.sha256===expected.sha256,"Manifest identity "+kind);
    }
    const src=sources.find(x=>x.id===spec.id),lines=src.content.split("\n");
    need(lines[0]===manifest.source_profile&&lines[1]==="exports("+item.exports.map(x=>x.name).join(",")+")","Source export profile/order");
    rows.push({id:spec.id,source:{path:src.path,...identityData(utf8Data(src.content))},original_object:id,original_object_base64:identityData(utf8Data(text64)),text:actualText,metadata:actualMeta,all_metadata_bytes_independently_reencoded_equal:true,zero_external_relocations:true,typed_exports:item.exports,original_canonical_record:identityData(utf8Data(values[spec.reportKey]))});
  }
  return {schema:"heptakernel.hia-library-eight-object-binding-review.v1",status:"SAVED_BYTES_AND_COMPLETE_METADATA_BINDINGS_PASS",rows,complete_source_bytes_used:true,all_three_original_objects_whole_byte_identity_checked:true,metadata_independent_reconstruction_bytes:rows.reduce((a,r)=>a+r.metadata.bytes,0),scope:"Saved original ELF data only. This reader checks whole-object identities, data extents and all metadata bytes; complete canonical ELF checks are bound to the original reports. It does not execute the builder, compiler, candidate object or native fixture.",builder_executions:0,new_HIA_compiler_calls:0,GCC_calls:0,native_entries:0,guest_entries:0,refs_moved:0,full_linux_acceptance:"HOLD"};
}