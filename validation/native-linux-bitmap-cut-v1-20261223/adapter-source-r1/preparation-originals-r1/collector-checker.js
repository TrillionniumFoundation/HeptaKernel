(function verifyFactoredOriginalCapture(cap,bindings,H){
 const pairs=Object.entries(bindings).sort((a,b)=>b[0].length-a[0].length);
 const restore=s=>{let t=s;for(const[k,v]of pairs)t=t.split(k).join(v);return t;};
 const eq=(x,y)=>H.canonical(x)===H.canonical(y),checks=[],files={};
 function ck(name,ok){checks.push({name,pass:!!ok});if(!ok)throw Error(name);}
 ck("supported capture schema",cap.schema==="heptakernel.bitmap-cut-adapter58-original-file-capture.factored.v1");
 for(const slot of cap.private_slots){const v=bindings[slot.slot];ck("exact private slot "+slot.slot,typeof v==="string"&&H.utf8(v).length===slot.bytes&&H.sha256(H.utf8(v))===slot.sha256);}
 let bodyBytes=0,pageCount=0,responseCount=0;
 for(const f of cap.files){
  ck("unique role "+f.role,files[f.role]===undefined);
  const body=restore(f.original_text_projection),bytes=H.utf8(body),identity=H.identity(bytes,f.mode);
  ck("full body identity "+f.role,eq(identity,f.original_identity));
  const beforeRaw=restore(f.before.projected_serialization),afterRaw=restore(f.after.projected_serialization);
  ck("original before serialized response "+f.role,eq(H.identity(beforeRaw),f.before.original_identity));
  ck("original after serialized response "+f.role,eq(H.identity(afterRaw),f.after.original_identity));
  const br=JSON.parse(beforeRaw),ar=JSON.parse(afterRaw),b=H.U(br),a=H.U(ar);
  ck("before/after actual full metadata "+f.role,!br.isError&&!ar.isError&&eq(b,a)&&b.path===restore(f.path)&&b.version===f.version&&b.mode===f.mode&&b.metadata.link_count===1&&b.size===identity.bytes&&b.sha256===identity.sha256);
  let offset=0;const originalPages=[];
  for(const p of f.pages){
   let raw=restore(p.projected_factored_original_serialization);
   if(p.base64_factor){const z=p.base64_factor,value=H.base64Encode(bytes.slice(z.offset,z.next_offset));
    ck("factor byte range "+f.role+" "+p.offset,z.source_role===f.role&&z.offset===p.offset&&z.next_offset===p.next_offset);
    ck("factor occurrence count "+f.role+" "+p.offset,raw.split(z.token).length-1===z.occurrences);
    raw=raw.split(z.token).join(value);
   }
   ck("whole original MCP page serialization "+f.role+" "+p.offset,eq(H.identity(raw),p.original_response_identity));
   const rr=JSON.parse(raw),u=H.U(rr),chunk=H.base64Decode(u.data_base64);
   ck("page offset/size/version/EOF "+f.role+" "+p.offset,!rr.isError&&u.offset===offset&&u.offset===p.offset&&u.next_offset===p.next_offset&&u.next_offset===Math.min(bytes.length,offset+65536)&&u.path===restore(f.path)&&u.size===bytes.length&&u.version===f.version&&u.eof===(u.next_offset===bytes.length));
   ck("exact original base64 and chunk SHA "+f.role+" "+p.offset,H.base64Encode(bytes.slice(offset,u.next_offset))===u.data_base64&&H.sha256(chunk)===u.chunk_sha256&&u.chunk_sha256===p.chunk_sha256&&chunk.length===p.chunk_bytes);
   offset=u.next_offset;pageCount++;responseCount++;originalPages.push(raw);
  }
  ck("complete EOF coverage "+f.role,offset===bytes.length&&f.pages.length>=1);
  files[f.role]={body,identity,before:beforeRaw,after:afterRaw,original_pages:originalPages};bodyBytes+=bytes.length;responseCount+=2;
 }
 ck("complete reported totals",Object.keys(files).length===cap.totals.files&&bodyBytes===cap.totals.body_bytes&&pageCount===cap.totals.pages&&responseCount===cap.totals.original_mcp_responses);
 return {checks,files,totals:{files:Object.keys(files).length,body_bytes:bodyBytes,pages:pageCount,original_mcp_responses:responseCount}};
})
