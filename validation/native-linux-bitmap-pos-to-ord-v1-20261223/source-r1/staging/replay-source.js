function verifyPos61StagedOriginals(T,bindings,I){
 "use strict";
 const checks=[],same=(a,b)=>I.canonical(a)===I.canonical(b);
 function ck(n,v){if(!v)throw Error(n);checks.push({name:n,pass:true});}
 const spec=JSON.parse(T.spec),source=I.utf8(T.bundle),whole=I.identity(source);
 ck("whole frozen source bundle",same(whole,spec.external_bundle.logical_identity));
 function original(role){
  const e=JSON.parse(T[role]);let t=e.projection;
  for(const slot of e.private_slots){
   const v=bindings[slot.binding_alias];ck(role+" explicit binding "+slot.binding_alias,typeof v==="string"&&I.utf8(v).length===slot.utf8_bytes&&I.sha256(v)===slot.sha256);
   ck(role+" exact slot count "+slot.binding_alias,t.split(slot.token).length-1===slot.replacements);
   t=t.split(slot.token).join(v);
  }
  ck(role+" complete original capsule",same(I.identity(t),e.original_identity));return JSON.parse(t);
 }
 function restore(f,label){
  const r=f.base64_from_original_byte_range,b=source.slice(r.byte_offset,r.byte_offset+r.bytes);
  ck(label+" frozen byte range",same(r.source_bundle,whole)&&same(I.identity(b,384),r.raw_identity));
  ck(label+" exact factor count",f.original_string_template.split(f.placeholder).length-1===f.occurrences);
  const raw=f.original_string_template.split(f.placeholder).join(I.base64Encode(b));
  ck(label+" exact original MCP string",same(I.identity(raw),f.original_identity));return raw;
 }
 const pagesRoles=[["part0:pages0_3","part0:pages4_7","part0:pages8_11","part0:pages12_13"],["part1:pages0_3","part1:pages4_7","part1:pages8_9"]],all=[],parts=[];
 for(let index=0;index<2;index++){
  const frozen=spec.external_bundle.parts[index],w=original("part"+index+":write_capsule"),end=original("part"+index+":complete"),path=bindings.PRIVATE_WORKSPACE+"/"+frozen.name;
  ck("part"+index+" exact path/index",w.plan.path===path&&end.path===path&&w.plan.index===index&&end.index===index&&w.plan.offset===frozen.offset);
  ck("part"+index+" exact identity",same(w.plan.identity,frozen.identity)&&same(end.identity,frozen.identity));
  const pre=JSON.parse(w.preexisting_metadata_response_original),preRequest=JSON.parse(w.preexisting_metadata_request_original);
  ck("part"+index+" exact pre-read",same(preRequest,{host:"desktop",path}));
  ck("part"+index+" original not-found",pre.isError===true&&pre.content.some(x=>x.type==="text"&&x.text.includes("FileNotFoundError")&&x.text.includes(frozen.name)));
  const q=JSON.parse(restore(w.create_request_factored,"part"+index+" create request")),ack=JSON.parse(w.create_response_original),a=I.U(ack);
  ck("part"+index+" create-only exact request",same(Object.keys(q).sort(),["data_base64","expected_version","host","path"])&&q.host==="desktop"&&q.path===path&&q.expected_version==="absent"&&same(I.identity(I.base64Decode(q.data_base64),384),frozen.identity));
  ck("part"+index+" original ACK identity",same(I.identity(w.create_response_original),w.create_response_identity)&&ack.isError===false&&a.written===frozen.identity.bytes&&a.size===frozen.identity.bytes&&a.sha256===frozen.identity.sha256&&a.mode===384);
  const beforeRaw=JSON.parse(end.before_response_original),afterRaw=JSON.parse(end.after_response_original),before=I.U(beforeRaw),after=I.U(afterRaw);
  ck("part"+index+" original full metadata equality",beforeRaw.isError===false&&afterRaw.isError===false&&same(before,after));
  ck("part"+index+" file identity and ACK version",before.path===path&&before.size===frozen.identity.bytes&&before.sha256===frozen.identity.sha256&&before.mode===384&&before.metadata.link_count===1&&before.version===a.version&&before.version===end.version);
  const received=[];let next=0,count=0;
  for(const role of pagesRoles[index]){
   const batch=original(role);ck(role+" exact fixed before response",batch.plan.path===path&&batch.before_metadata_response_original===end.before_response_original);
   for(const row of batch.pages){
    const request=JSON.parse(row.request_original),raw=restore(row.response_original_factored,role+" page"+next),r=JSON.parse(raw),p=I.U(r),b=I.base64Decode(p.data_base64);
    ck(role+" page"+next+" fixed request",same(request,{host:"desktop",path,offset:next,limit:65536,expected_version:before.version}));
    ck(role+" page"+next+" original metadata",r.isError===false&&p.path===path&&p.offset===next&&p.version===before.version&&p.size===before.size&&b.length===Math.min(65536,before.size-next)&&p.next_offset===next+b.length&&p.eof===(p.next_offset===before.size));
    ck(role+" page"+next+" original byte hash",I.sha256(b)===p.chunk_sha256&&same(I.identity(b,384),row.verified.raw_identity));
    for(const v of b)received.push(v);
    next=p.next_offset;count++;
   }
  }
  ck("part"+index+" all original bytes",next===before.size&&same(I.identity(received,384),frozen.identity)&&count===end.complete_original_binary_pages);
  for(const v of received)all.push(v);
  parts.push({index,name:frozen.name,identity:frozen.identity,version:before.version,pages:count,actual_create_only_ACK:true,complete_original_readback:true});
 }
 ck("exact original ordered whole join",same(I.identity(all),whole));
 ck("exact24 original pages",parts.reduce((s,r)=>s+r.pages,0)===24);
 return {schema:"heptakernel.pos61-staging-independent-capsule-replay.v1",checks:checks.length,all_passed:true,results:checks,parts,whole_identity:whole,actual_staging_writes:2,actual_readonly_H_calls:30,maximum_simultaneous_H_calls:1,producer_starts:0,main_writes:0};
}
