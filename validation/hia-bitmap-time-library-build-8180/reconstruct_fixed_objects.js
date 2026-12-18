function reconstructQualifiedLibraryObjects(manifest, savedObjects, qualifiedSpans, H) {
  const need=(ok,msg)=>{if(!ok)throw Error(msg);};
  const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
  const pin=(bytes,wanted,label)=>{const got=H.identityData(bytes);for(const k of ["bytes","sha256"])need(got[k]===wanted[k],label+":"+k);return got;};
  const align=n=>Math.ceil(n/8)*8;
  const results=[];
  for(const row of manifest.components){
    const saved=savedObjects.find(x=>x.id===row.id);
    need(saved,"saved object");
    const raw=H.decode64Data(saved.base64.slice(0,-1));
    need(H.encode64Data(raw)+"\n"===saved.base64,"canonical object transport");
    const whole=pin(raw,row.expected_object,"object:"+row.id);
    const text=raw.slice(64,64+row.expected_text.bytes);
    const textPin=pin(text,row.expected_text,"text:"+row.id);
    const imports=row.imports||[],records=[...row.exports,...imports],order=records.map(x=>x.name);
    need(new Set(order).size===order.length&&order.every(x=>/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(x)),"unique bounded ABI names");
    const names=H.utf8Data("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0");
    const strings=H.utf8Data("\0"+order.map(x=>x+"\0").join(""));
    const symbolAt=align(64+text.length),symbolBytes=(records.length+2)*24,stringAt=symbolAt+symbolBytes,namesAt=stringAt+strings.length;
    const relocAt=align(namesAt+names.length),relocs=row.expected_relocations||[],metaAt=relocAt+relocs.length*24,metaBytes=32+records.length*320,sectionAt=metaAt+metaBytes;
    const expected=new Uint8Array(sectionAt+512),d=new DataView(expected.buffer);
    const u16=(p,v)=>d.setUint16(p,v,true),u32=(p,v)=>d.setUint32(p,v,true),u64=(p,v)=>d.setBigUint64(p,BigInt(v),true);
    expected.set([127,69,76,70,2,1,1],0);u16(16,1);u16(18,62);u32(20,1);u64(40,sectionAt);u16(52,64);u16(58,64);u16(60,8);u16(62,4);
    expected.set(text,64);expected.set(strings,stringAt);expected.set(names,namesAt);
    expected[symbolAt+24+4]=3;u16(symbolAt+24+6,1);
    const spans=qualifiedSpans[row.id];need(spans&&spans.length===row.exports.length,"qualified export spans");
    let stringOffset=1;
    records.forEach((rec,i)=>{
      const at=symbolAt+(i+2)*24,exported=i<row.exports.length;
      u32(at,stringOffset);expected[at+4]=18;u16(at+6,exported?1:0);
      if(exported){
        const span=spans.find(x=>x.name===rec.name);need(span&&span.bytes>0&&span.offset>=0&&span.offset+span.bytes<=text.length,"export span");
        u64(at+8,span.offset);u64(at+16,span.bytes);
      }
      stringOffset+=rec.name.length+1;
    });
    const sorted=spans.slice().sort((a,b)=>a.offset-b.offset);
    need(sorted.every((x,i)=>i===0||sorted[i-1].offset+sorted[i-1].bytes<=x.offset),"nonoverlapping exports");
    const counts=Object.fromEntries(imports.map(x=>[x.name,0]));let previousEnd=0;
    relocs.forEach((rel,i)=>{
      const index=order.indexOf(rel.import),offset=rel.offset;
      need(index>=row.exports.length&&rel.type===4&&rel.addend===-4,"typed PLT32");
      need(Number.isInteger(offset)&&offset>0&&offset+4<=text.length&&offset>=previousEnd,"disjoint bounded patch");
      need(equal(text.slice(offset-1,offset+4),new Uint8Array([232,0,0,0,0])),"E8 zero-displacement call");
      const at=relocAt+i*24;u64(at,offset);u64(at+8,(BigInt(index+2)<<32n)|4n);d.setBigInt64(at+16,-4n,true);
      previousEnd=offset+4;counts[rel.import]++;
    });
    need(imports.every(x=>counts[x.name]===x.call_sites&&x.contract===1),"consumer call totals");
    expected.set(H.utf8Data("HIALVW01"),metaAt);u64(metaAt+8,1);u64(metaAt+16,records.length);u64(metaAt+24,320);
    records.forEach((rec,i)=>{
      const at=metaAt+32+i*320;u64(at,i<row.exports.length?2:1);u64(at+8,rec.name.length);u64(at+16,rec.parameters.length);u64(at+24,rec.result);u64(at+32,rec.effects);
      need(rec.parameters.length<=16,"bounded parameters");
      rec.parameters.forEach((v,j)=>u64(at+40+j*8,v));expected.set(H.utf8Data(rec.name),at+168);u64(at+296,i+2);u64(at+304,rec.call_sites);u64(at+312,1);
    });
    const sections=[
      [0,0,0,0,0,0,0,0,0,0],
      [1,1,6,0,64,text.length,0,0,16,0],
      [7,2,0,0,symbolAt,symbolBytes,3,2,8,24],
      [15,3,0,0,stringAt,strings.length,0,0,1,0],
      [23,3,0,0,namesAt,names.length,0,0,1,0],
      [33,1,0,0,namesAt+names.length,0,0,0,1,0],
      [49,4,0,0,relocAt,relocs.length*24,2,1,8,24],
      [60,1,0,0,metaAt,metaBytes,0,0,8,0]
    ];
    sections.forEach((r,i)=>{const at=sectionAt+i*64;u32(at,r[0]);u32(at+4,r[1]);for(let j=2;j<=5;j++)u64(at+8+(j-2)*8,r[j]);u32(at+40,r[6]);u32(at+44,r[7]);u64(at+48,r[8]);u64(at+56,r[9]);});
    const metadata=pin(expected.slice(metaAt,sectionAt),row.expected_metadata,"full independently constructed metadata:"+row.id);
    need(equal(raw,expected),"entire canonical ELF reconstruction:"+row.id);
    results.push({id:row.id,object:whole,text:textPin,metadata,whole_reconstruction_equal:true,exports:row.exports.length,imports:imports.length,relocations:relocs,qualified_export_spans:spans,consumer_call_counts:counts});
  }
  return {schema:"hia-bitmap-time-eight-object-data-reconstruction-v1",status:"PASS",objects:results,
    total_objects:results.length,total_object_bytes:results.reduce((a,x)=>a+x.object.bytes,0),total_text_bytes:results.reduce((a,x)=>a+x.text.bytes,0),total_metadata_bytes:results.reduce((a,x)=>a+x.metadata.bytes,0),candidate_calls:0,
    scope:"Complete fixed ELF reconstruction from qualified text, export spans and independently encoded manifest metadata/relocations. No candidate code or saved object is executed."};
}
