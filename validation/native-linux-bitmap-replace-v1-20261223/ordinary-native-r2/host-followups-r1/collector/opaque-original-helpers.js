(function opaqueOriginalParts(){
"use strict";
const tag="OPAQUE-MCP-BASE64-TEMPLATE-V1\n";
const same=(a,b,I)=>I.canonical(a)===I.canonical(b);
function factorPage(record,partOffset,I){
 if(record.kind!=="binary"||I.identity(record.original_response_text).git_blob!==record.original_response_identity.git_blob)throw Error("whole original page record");
 const raw=JSON.parse(record.original_response_text),p=I.U(raw),payload=p.data_base64,b=I.base64Decode(payload);
 if(raw.isError||!payload||I.sha256(b)!==p.chunk_sha256||p.next_offset!==p.offset+b.length||p.offset<partOffset)throw Error("actual original opaque page");
 const marker="<OPAQUE_GZIP_PAGE_"+p.offset+"_BASE64>",n=record.original_response_text.split(payload).length-1;
 if(n<1||record.original_response_text.includes(marker))throw Error("exact payload occurrences");
 return {kind:record.kind,request:record.request,request_text:record.request_text,original_response_identity:record.original_response_identity,original_response_text_factored:tag+record.original_response_text.split(payload).join(marker),base64_slot:{marker,occurrences:n,offset_in_part:p.offset-partOffset,bytes:b.length,sha256:p.chunk_sha256}};
}
function restorePart(c,I){
 const checks=[],ck=(name,ok)=>{if(!ok)throw Error(name);checks.push({check:name,pass:true});},b=I.base64Decode(c.opaque_part_base64),before=I.U(JSON.parse(c.original_file_before.original_response_text));
 ck("opaque part full byte identity",same(I.identity(b,c.part_identity.mode),c.part_identity,I));
 ck("part original range",c.part_range.end-c.part_range.start===b.length&&c.part_range.start>=0&&c.part_range.end<=before.size);
 ck("before full response identity",same(I.identity(c.original_file_before.original_response_text),c.original_file_before.original_response_identity,I));
 ck("before exact info request",c.original_file_before.kind==="info"&&same(JSON.parse(c.original_file_before.request_text),{host:"desktop",path:before.path},I));
 let offset=c.part_range.start;const pages=[];
 for(const [index,r]of c.pages.entries()){
  const s=r.base64_slot,part=b.slice(s.offset_in_part,s.offset_in_part+s.bytes),payload=I.base64Encode(part);
  ck("page "+index+" opaque span and hash",s.offset_in_part===offset-c.part_range.start&&s.bytes>0&&part.length===s.bytes&&I.sha256(part)===s.sha256);
  ck("page "+index+" explicit template prefix",r.original_response_text_factored.startsWith(tag));
  const template=r.original_response_text_factored.slice(tag.length);
  ck("page "+index+" exact payload occurrences",template.split(s.marker).length-1===s.occurrences&&s.occurrences>=1);
  const text=template.split(s.marker).join(payload),raw=JSON.parse(text),p=I.U(raw);
  ck("page "+index+" full original response restored",same(I.identity(text),r.original_response_identity,I));
  ck("page "+index+" successful original MCP",raw.isError===false);
  ck("page "+index+" exact original fixed request",r.kind==="binary"&&same(JSON.parse(r.request_text),r.request,I)&&same(r.request,{host:"desktop",path:before.path,expected_version:before.version,offset,limit:65536},I));
  ck("page "+index+" byte interval version and EOF",p.path===before.path&&p.version===before.version&&p.size===before.size&&p.offset===offset&&p.next_offset===offset+s.bytes&&p.eof===(p.next_offset===before.size)&&p.chunk_sha256===s.sha256&&p.data_base64===payload);
  pages.push({kind:r.kind,request:r.request,request_text:r.request_text,original_response_text:text,original_response_identity:r.original_response_identity});offset=p.next_offset;
 }
 ck("whole part covered by actual page ranges",offset===c.part_range.end);
 return {identity:c.part_identity,part_range:c.part_range,pages,checks};
}
function factorCreate(request,raw,I){
 const request_text=JSON.stringify(request),payload=request.content,marker="<OPAQUE_GIT_CREATE_CONTENT_BASE64>";
 if(request.encoding!=="base64"||request.repository_full_name!=="TrillionniumFoundation/HeptaKernel"||request_text.split(payload).length!==2||request_text.includes(marker))throw Error("exact base64 create request");
 const response_text=JSON.stringify(raw),p=I.U(raw),identity=I.identity(I.base64Decode(payload));
 if(raw.isError||p.sha!==identity.git_blob)throw Error("actual opaque binary CREATE ACK");
 return {kind:"actual_binary_git_create",request_text_factored:tag+request_text.split(payload).join(marker),content_marker:marker,original_request_identity:I.identity(request_text),content_identity:identity,original_response_text:response_text,original_response_identity:I.identity(response_text),actual_git_blob:p.sha,binary_utf8_GET_performed:false};
}
function verifyCreate(a,c,I){
 const ck=[],ok=(n,x)=>{if(!x)throw Error(n);ck.push({check:n,pass:true});};
 ok("actual opaque create format",a.kind==="actual_binary_git_create"&&a.request_text_factored.startsWith(tag)&&a.binary_utf8_GET_performed===false);
 const t=a.request_text_factored.slice(tag.length);ok("unique complete content slot",t.split(a.content_marker).length===2);
 const request_text=t.split(a.content_marker).join(c.opaque_part_base64),r=JSON.parse(request_text);
 ok("full original base64 request identity",same(I.identity(request_text),a.original_request_identity,I));
 ok("exact base64 repository request",same(r,{repository_full_name:"TrillionniumFoundation/HeptaKernel",content:c.opaque_part_base64,encoding:"base64"},I));
 ok("exact part content identity",same(a.content_identity,c.part_identity,I));
 ok("whole original create response",same(I.identity(a.original_response_text),a.original_response_identity,I));
 const raw=JSON.parse(a.original_response_text);ok("actual CREATE ACK SHA",raw.isError===false&&I.U(raw).sha===c.part_identity.git_blob&&a.actual_git_blob===c.part_identity.git_blob);
 return {request_text,original_response_text:a.original_response_text,checks:ck};
}
return {factorPage,restorePart,factorCreate,verifyCreate};
})()
