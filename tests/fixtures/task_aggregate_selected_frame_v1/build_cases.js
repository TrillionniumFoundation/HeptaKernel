(function buildSelectedFrameCases(A,S,I,oldPlan) {
 "use strict";
 const decode=h=>Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16)),hex=A.hex;
 const parent=decode(oldPlan.templates.consumed.authority_hex);
 const child=decode(oldPlan.templates.live.authority_hex);
 for(const[o,v]of[[232,2n],[296,1n],[24,1n],[56,1n]])A.put(child,o,v);
 if(A.validate(parent).status!=="0"||A.validate(child).status!=="0")throw Error("original qualified fixture templates");
 const bases={parent:{authority:parent,request:S.request(parent)},child:{authority:child,request:S.request(child)}};
 const rows=[],ids=new Set();
 function changes(base,now,root){
  const edits=[];let i=0;
  while(i<now.length){if(i<base.length&&base[i]===now[i]){i++;continue;}let j=i+1;while(j<now.length&&(j>=base.length||base[j]!==now[j]))j++;
   edits.push({root,offset:i,before_hex:hex(base.subarray(i,Math.min(j,base.length))),after_hex:hex(now.subarray(i,j))});i=j;}
  return edits;
 }
 function add(id,base,mutate,expect){
  if(ids.has(id))throw Error("unique id");ids.add(id);
  const a=bases[base].authority.slice(),r=bases[base].request.slice();
  const pair=mutate?mutate(a,r):null,aa=pair?.authority||a,rr=pair?.request||r;
  const actual=S.check(aa,rr);
  if(actual.return_u64!==String(expect))throw Error(id+" expected "+expect+" got "+JSON.stringify(actual));
  const row={ordinal:rows.length,id,template:base,lengths:{authority:aa.length,request:rr.length},edits:[...changes(bases[base].authority,aa,"authority"),...changes(bases[base].request,rr,"request")],input_identity:{authority:I.identity(aa),request:I.identity(rr)},expected:actual};
  rows.push(row);
 }
 const put=(b,items)=>items.forEach(([o,v])=>A.put(b,o,v));
 function sync(a,r){r.set(S.request(a));}
 function fresh(a,slot){const binding=slot===0?976:1360,owner=slot===0?1040:1424;put(a,[[owner+8,0n],[owner+48,0n],[binding+40,0n]]);a.fill(0,owner+96,owner+304);}
 for(const base of["parent","child"]){
  const slot=base==="parent"?0:1,frame=slot===0?320:480,owner=slot===0?1040:1424,binding=slot===0?976:1360,ptr=A.word(bases[base].authority,1744)+BigInt(frame);
  add(base+"/baseline",base,null,ptr);
  for(let i=0;i<160;i++)add(base+"/frame-byte/"+String(i).padStart(3,"0"),base,(a,r)=>{r[144+i]^=1;},S.PENDING);
  for(const q of[16,24,32,40,48,56,64,72,80,88,96,104,112,120]){
   add(base+"/field/"+q+"/low",base,(a,r)=>A.put(r,q,A.word(r,q)^1n),S.PENDING);
   add(base+"/field/"+q+"/same-low32",base,(a,r)=>A.put(r,q,A.word(r,q)^(1n<<32n)),S.PENDING);
  }
  for(const q of[0,8,128,136])add(base+"/format/"+q,base,(a,r)=>A.put(r,q,A.word(r,q)^1n),S.SHAPE);
  add(base+"/selected-owner-fresh",base,(a,r)=>{fresh(a,slot);sync(a,r);},S.PENDING);
  add(base+"/unselected-owner-fresh",base,(a,r)=>{fresh(a,1-slot);sync(a,r);},ptr);
  for(const action of[6n,8n])add(base+"/unsettled-action/"+action,base,(a,r)=>{A.put(a,56,action);sync(a,r);},S.PENDING);
  const groups=[
   ["revision",[16]],["registry",[656]],
   ["incarnation",slot===0?[88,200,288,672,712,992,1064]:[104,264,696,1376,1448]],
   ["owner-epoch",[binding+32,owner+40]],
   ["tls-generation",[binding+40,owner+48]]
  ];
  for(const[name,offsets]of groups)add(base+"/max-u64/"+name,base,(a,r)=>{put(a,offsets.map(o=>[o,A.MAX]));sync(a,r);},ptr);
  for(const side of["lower","upper"]){
   add(base+"/rip/"+side,base,(a,r)=>{A.put(a,frame+120,side==="lower"?1073741824n:1073745919n);sync(a,r);},ptr);
   add(base+"/rsp/"+side,base,(a,r)=>{A.put(a,frame+144,side==="lower"?1073750016n:1073754112n);sync(a,r);},ptr);
   add(base+"/fs-gs/"+side,base,(a,r)=>{put(a,[[owner+64,side==="lower"?0n:140737488351231n],[owner+72,side==="lower"?0n:140737488351231n]]);sync(a,r);},ptr);
  }
  add(base+"/entry-not-rip",base,(a,r)=>{A.put(a,slot===0?144:152,1073741824n);A.put(a,frame+120,1073741825n);sync(a,r);},ptr);
  for(const side of["lower","upper"]){
   const address=side==="lower"?4096n:67106896n;
   add(base+"/authority-address/"+side,base,(a,r)=>{A.put(a,1744,address);sync(a,r);},address+BigInt(frame));
  }
  for(const side of["lower","upper","adjacent"]){
   const context=side==="lower"?4096n:side==="upper"?66985984n:slot===0?1974272n:1171456n;
   const authority=side==="lower"?655360n:65536n;
   add(base+"/context/"+side,base,(a,r)=>{put(a,[[1744,authority],[slot===0?1752:1760,context]]);sync(a,r);},authority+BigInt(frame));
  }
  add(base+"/context-unaligned",base,(a,r)=>{A.put(a,slot===0?1752:1760,1048577n);sync(a,r);},S.INVALID);
  for(const[address,id]of[[65537n,"unaligned"],[A.MAX-15n,"overflow"],[1048576n,"overlap"]])
   add(base+"/authority-invalid/"+id,base,(a,r)=>{A.put(a,1744,address);sync(a,r);},S.INVALID);
  const pidOffsets=slot===0?[80,192,208,280,664,680,704,984,1056]:[96,256,272,688,752,1368,1440];
  for(const pid of[1n,2147483647n])add(base+"/pid/"+pid,base,(a,r)=>{put(a,pidOffsets.map(o=>[o,pid]));sync(a,r);},ptr);
  for(const v of[0n,2147483648n])add(base+"/pid-invalid/"+v,base,(a,r)=>{put(a,pidOffsets.map(o=>[o,v]));sync(a,r);},S.INVALID);
  add(base+"/ordinary-status-vs-u64-high",base,(a,r)=>{A.put(a,16,0n);r[0]^=1;},S.INVALID);
  add(base+"/aggregate-short",base,(a,r)=>({authority:a.subarray(0,1959),request:r}),S.SHAPE);
  add(base+"/aggregate-long",base,(a,r)=>{const b=new Uint8Array(1961);b.set(a);return{authority:b,request:r};},S.SHAPE);
  add(base+"/request-short",base,(a,r)=>({authority:a,request:r.subarray(0,303)}),S.SHAPE);
  add(base+"/request-long",base,(a,r)=>{const b=new Uint8Array(305);b.set(r);return{authority:a,request:b};},S.SHAPE);
 }
 for(const pointer of[0n,1073758464n])add("child/waiting-parent/"+pointer,"child",(a,r)=>{put(a,[[232,3n],[32,2n],[40,1n],[48,pointer],[400,pointer]]);sync(a,r);},66016n);
 add("child/waiting-parent-stale-binding","child",(a,r)=>{put(a,[[232,3n],[32,2n],[40,1n],[48,1073758464n],[400,0n]]);sync(a,r);},S.INVALID);
 add("parent/halted","parent",(a,r)=>{put(a,[[232,6n],[24,2n],[56,2n],[32,0n]]);sync(a,r);},S.PENDING);
 const parentRequest=decode(oldPlan.templates.consumed.request_hex);
 const next=A.plan(parent,parentRequest,new Uint8Array(1960));
 if(next.status!=="0")throw Error("original rearm data model success");
 const nextA=decode(next.output_hex);
 add("parent/after-rearm-stale-selected-request","parent",(a,r)=>({authority:nextA,request:r}),S.PENDING);
 add("parent/after-rearm-fresh-selected-request","parent",(a,r)=>({authority:nextA,request:S.request(nextA)}),65856n);
 for(const offset of[0,640]){
  add("readonly-alias/request-within-authority/"+offset,"parent",(a,r)=>({authority:a,request:a.slice(offset,offset+304)}),S.SHAPE);
  rows[rows.length-1].shared_backing={request_authority_offset:offset};
 }
 const templates=Object.fromEntries(Object.entries(bases).map(([k,v])=>[k,{authority_hex:hex(v.authority),request_hex:hex(v.request)}]));
 const counts={cases:rows.length,planned_gate_calls:rows.length,frame_addresses:rows.filter(x=>x.expected.kind==="FRAME_ADDRESS").length,refusals:rows.filter(x=>x.expected.kind==="REFUSE").length,logical_stores:0};
 const refused={};for(const row of rows)if(row.expected.kind==="REFUSE")refused[row.expected.return_u64]=(refused[row.expected.return_u64]||0)+1;
 return{schema:"heptakernel.task-aggregate-selected-frame-cases.v1",status:"PLANNED_NOT_EXECUTED",templates,cases:rows,counts,refusals:refused,materialization:"Template bytes resized to exact lengths, then ordered literal edits; every before_hex must match original template bytes at that offset and all full input identities must match.",source_scope:"One new readonly gate only. Old 260-case and 34-case suites are unchanged and not rerun. Full pure reference data; no HIA/VM/parser execution.",parent_plan_identity:I.identity(I.canonical(oldPlan))};
})
