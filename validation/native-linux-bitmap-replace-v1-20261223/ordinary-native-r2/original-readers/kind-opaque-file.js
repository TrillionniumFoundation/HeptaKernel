function verifyOriginalKindCapturedOpaqueFile(a,expectedPath,I,VB,N){
 const same=(x,y)=>I.canonical(x)===I.canonical(y),U=I.U,checks=[];
 const ck=(check,pass)=>{if(!pass)throw Error(check);checks.push({check,pass:true});};
 ck("exact declared original path",a.path===expectedPath);
 const records=[a.before,...a.pages,a.after];
 for(const [n,r]of records.entries()){
  ck("whole original response identity "+n,same(I.identity(r.original_response_text),r.original_response_identity));
  ck("entire exact original request text "+n,same(JSON.parse(r.request_text),r.request));
  ck("actual original capture kind "+n,r.kind===(n===0||n===records.length-1?"info":"binary"));
  ck("original MCP response successful "+n,JSON.parse(r.original_response_text).isError===false);
 }
 ck("whole before after original metadata strings",a.before.original_response_text===a.after.original_response_text);
 ck("all metadata numeric words preserved",same(N(a.before.original_response_text,I),N(a.after.original_response_text,I)));
 const info={host:"desktop",path:expectedPath};
 ck("exact original before metadata request",same(a.before.request,info));
 ck("exact original after metadata request",same(a.after.request,info));
 const before=JSON.parse(a.before.original_response_text),after=JSON.parse(a.after.original_response_text),version=U(before).version;
 let offset=0;
 for(const[n,p]of a.pages.entries()){
  ck("exact original fixed-version binary request "+n,same(p.request,{host:"desktop",path:expectedPath,offset,limit:65536,expected_version:version}));
  offset=U(JSON.parse(p.original_response_text)).next_offset;
 }
 const v=VB(before,after,a.pages.map(p=>({original_response:JSON.parse(p.original_response_text)})),{path:expectedPath,...a.identity});
 ck("opaque original body has no UTF8 text coercion",typeof a.body_base64==="string"&&!Object.hasOwn(a,"body_text"));
 ck("all original bytes identity mode version and EOF",I.base64Encode(v.bytes)===a.body_base64&&v.version===a.version&&same(I.identity(v.bytes,U(before).mode),a.identity));
 return {data_base64:a.body_base64,identity:a.identity,version:a.version,pages:v.pages,original_responses:records.length,capture_kind:"actual_original_opaque_binary",checks};
}