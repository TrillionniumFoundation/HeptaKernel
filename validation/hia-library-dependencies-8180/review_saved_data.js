function reviewDependencyData(manifest, legacy, fixtures, helpers) {
  const need=(value,message)=>{if(!value)throw Error(message);};
  const {identityData,utf8Data,decode64Data}=helpers;
  need(manifest.schema==="heptakernel.hia-library-components.v2","v2 data schema");
  need(JSON.stringify(manifest.components.slice(0,9))===JSON.stringify(legacy.components),"nine exact original rows");
  need(manifest.components.length===10,"ten manifest rows");
  const byId=new Map(manifest.components.map(row=>[row.id,row])),owners=new Map();
  need(byId.size===10,"unique component identifiers");
  for(const row of manifest.components)for(const e of row.exports){
    need(!owners.has(e.name),"unique global export");
    owners.set(e.name,{provider:row.id,export:e});
  }
  const bindings=[];
  for(const row of manifest.components)for(const imp of row.imports||[]){
    const provider=owners.get(imp.name);
    need(provider&&byId.has(imp.provider)&&provider.provider===imp.provider,"explicit provider");
    const signature=(x,c)=>JSON.stringify([x.name,x.parameters,x.result,x.effects,c]);
    need(signature(imp,imp.contract)===signature(provider.export,manifest.metadata_profile.contract),"typed signature excluding call counts");
    bindings.push({consumer:row.id,provider:imp.provider,name:imp.name,
                   consumer_call_sites:imp.call_sites,provider_call_sites:provider.export.call_sites});
  }
  const needed=new Set(["ether-crc"]);let changed=true;
  while(changed){changed=false;for(const id of [...needed])for(const imp of byId.get(id).imports||[])
    if(!needed.has(imp.provider)){needed.add(imp.provider);changed=true;}}
  const ordered=[],done=new Set();
  while(done.size<needed.size){
    const next=manifest.components.find(row=>needed.has(row.id)&&!done.has(row.id)&&
      (row.imports||[]).every(imp=>done.has(imp.provider)));
    need(next,"acyclic frozen closure");done.add(next.id);ordered.push(next.id);
  }
  need(JSON.stringify(ordered)===JSON.stringify(["crc32","bitrev","ether-crc"]),"three frozen providers-first nodes");
  const objectRecords=[];let objectBytes=0,textBytes=0,metadataBytes=0,exports=0,imports=0,relocations=0;
  for(const id of ordered){
    const row=byId.get(id),saved=fixtures.objects.find(x=>x.id===id),raw=decode64Data(saved.base64);
    const actual=identityData(raw);
    need(JSON.stringify(actual)===JSON.stringify(saved.object),"complete original object identity");
    need(actual.bytes===row.expected_object.bytes&&actual.sha256===row.expected_object.sha256,"manifest complete object");
    const d=new DataView(raw.buffer,raw.byteOffset,raw.byteLength);
    const u64=p=>Number(d.getBigUint64(p,true));
    need(raw[0]===127&&raw[1]===69&&raw[2]===76&&raw[3]===70&&d.getUint16(16,true)===1&&
         d.getUint16(18,true)===62&&d.getUint16(58,true)===64&&d.getUint16(60,true)===8,"frozen ELF64 ET_REL");
    const sh=u64(40),section=i=>({offset:u64(sh+i*64+24),bytes:u64(sh+i*64+32)});
    const text=section(1),rel=section(6),meta=section(7);
    const textId=identityData(raw.slice(text.offset,text.offset+text.bytes));
    need(textId.bytes===row.expected_text.bytes&&textId.sha256===row.expected_text.sha256,"complete expected text");
    const order=[...row.exports.map(x=>({kind:2,row:x})),...(row.imports||[]).map(x=>({kind:1,row:x}))];
    const encoded=new Uint8Array(32+320*order.length),view=new DataView(encoded.buffer);
    encoded.set(utf8Data("HIALVW01"));const put=(p,n)=>view.setBigUint64(p,BigInt(n),true);
    put(8,1);put(16,order.length);put(24,320);
    for(let index=0;index<order.length;index++){
      const item=order[index],sig=item.row,p=32+index*320,name=utf8Data(sig.name);
      for(const [j,value]of [item.kind,name.length,sig.parameters.length,sig.result,sig.effects].entries())put(p+j*8,value);
      for(const [j,value]of sig.parameters.entries())put(p+40+j*8,value);
      encoded.set(name,p+168);put(p+296,index+2);put(p+304,sig.call_sites);put(p+312,1);
    }
    need(meta.bytes===encoded.length&&encoded.every((b,i)=>b===raw[meta.offset+i]),"all typed metadata bytes");
    const metaId=identityData(encoded);need(metaId.bytes===row.expected_metadata.bytes&&metaId.sha256===row.expected_metadata.sha256,"metadata pin");
    const expected=row.expected_relocations||[],counts=Object.fromEntries((row.imports||[]).map(x=>[x.name,0]));
    need(rel.bytes===expected.length*24,"complete relocation table extent");
    let end=0;const actualRel=[];
    for(let i=0;i<expected.length;i++){
      const e=expected[i],at=rel.offset+i*24,target=u64(at),info=d.getBigUint64(at+8,true),
        symbol=Number(info>>32n),type=Number(info&0xffffffffn),addend=Number(d.getBigInt64(at+16,true));
      const expectedSymbol=2+row.exports.length+(row.imports||[]).findIndex(x=>x.name===e.import);
      need(target===e.offset&&symbol===expectedSymbol&&type===e.type&&type===4&&addend===e.addend&&addend===-4,"complete PLT32 record");
      need(target>0&&target+4<=text.bytes&&target>=end,"bounded nonoverlapping patch");
      need(raw[text.offset+target-1]===0xe8&&raw.slice(text.offset+target,text.offset+target+4).every(x=>x===0),"E8 and four original zero bytes");
      end=target+4;counts[e.import]++;actualRel.push({offset:target,import:e.import,symbol_index:symbol,type,addend});
    }
    for(const imp of row.imports||[])need(counts[imp.name]===imp.call_sites,"per-consumer call tally");
    objectRecords.push({id,object:actual,text:textId,metadata:metaId,relocations:actualRel,consumer_call_counts:counts});
    objectBytes+=actual.bytes;textBytes+=textId.bytes;metadataBytes+=metaId.bytes;
    exports+=row.exports.length;imports+=(row.imports||[]).length;relocations+=expected.length;
  }
  need(objectBytes===13712&&textBytes===7780&&metadataBytes===3296&&exports===8&&imports===2&&relocations===3,"frozen closure totals");
  return {schema:"heptakernel.hia-library-dependency-saved-data-review.v1",
    status:"FROZEN_MANIFEST_AND_SAVED_ORIGINAL_BYTES_MATCH",
    requested:["ether-crc"],resolved:ordered,bindings,objects:objectRecords,
    manifest_components:10,original_rows_unchanged:9,planned_compiler_calls:6,
    object_bytes:objectBytes,text_bytes:textBytes,metadata_bytes:metadataBytes,exports,imports,relocations,
    candidate_Python_executed:false,candidate_fixture_executed:false,HIA_compiler_calls:0,
    GCC_calls:0,linker_calls:0,native_entries:0,guest_entries:0,
    scope:"Independent JavaScript checks of frozen JSON and saved original bytes only. The candidate Python builder and 53-case fixture remain unexecuted."};
}
