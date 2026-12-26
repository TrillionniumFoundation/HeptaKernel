(function buildOwnerIrqEligibilityCases(parentFixture,Ref,I){
"use strict";
const parent=JSON.parse(parentFixture),R=Ref(),MAX=(1n<<64n)-1n,images={},cases=[],counts={};
if(I.identity(parentFixture).git_blob!=="ce01b45adefa8fa152535238cdde83d8309fc822")throw Error("frozen338 whole parent fixture");
const oldReady=parent.cases.filter(x=>x.expected.kind==="OWNER_HANDOFF_PLAN");if(oldReady.length!==71)throw Error("all71 original successes");
const seed=oldReady.find(x=>BigInt(x.expected.return_u64)%16n===0n);
const baseline={B:R.raw(parent.images[seed.input.binding_image].hex),Q:R.raw(seed.expected.output_hex)};baseline.raw=baseline.Q.slice(144);
const fresh=()=>({B:baseline.B.slice(),Q:baseline.Q.slice(),raw:baseline.raw.slice(),layout:null});
function put(b,at,n){n=BigInt(n);if(n<0n||n>MAX)throw Error("exact u64");for(let i=0;i<8;i++)b[at+i]=Number((n>>BigInt(8*i))&255n);}
function image(b){const hex=R.hex(b),id=I.identity(hex);if(!images[id.git_blob])images[id.git_blob]={raw_bytes:b.length,hex,hex_text_identity:id};return id.git_blob;}
function bind(x){x.B.set(x.Q,160);}
function syncRaw(x){x.Q.set(x.raw,144);bind(x);}
function selectGeneration(x,n){put(x.B,16,n);put(x.B,24,n);put(x.B,136,(n+1n)&MAX);const active=Number(n&1n),target=1-active;put(x.B,120+8*active,0n);put(x.B,120+8*target,R.word(x.B,88+8*target));put(x.Q,32,R.word(x.B,72+8*target));bind(x);}
function addRaw(id,status,x,origin={}){
 if(cases.some(c=>c.id===id))throw Error("duplicate finite id");
 const expected=R.run(x.B,x.Q,x.raw);if(expected.status_u32!==status)throw Error(id+" expected "+status+" observed "+expected.status_u32);
 cases.push({id,input:{binding_image:image(x.B),request_image:image(x.Q),raw_image:image(x.raw),layout:x.layout},expected,origin});
 counts[status]=(counts[status]||0)+1;
}
function add(id,status,change=()=>{},origin={kind:"independent-boundary",same_prior_plan_gate_success_not_assumed:true}){const x=fresh();change(x);addRaw(id,status,x,origin);}
for(const p of oldReady){const x={B:R.raw(parent.images[p.input.binding_image].hex),Q:R.raw(p.expected.output_hex),layout:null};x.raw=x.Q.slice(144);addRaw("retained/"+p.id,BigInt(p.expected.return_u64)%16n===0n?0:4,x,{kind:"frozen-owner-plan-success",parent_id:p.id,physical_frame_u64:p.expected.return_u64,original_gate_logical_return:p.expected.logical_frame_u64,physical_return_ready_still_external:true});}
for(const [role,n]of[["B",464],["Q",304],["raw",160]])for(const length of[0,n-1,n+1,n+8])add("shape/"+role+"/"+length,1,x=>{const a=new Uint8Array(length);a.set(x[role].slice(0,length));x[role]=a;});
for(const at of[0,8,144,152])add("binding-header/"+at,2,x=>x.B[at]^=1);
add("ticket/stale-generation-high32",3,x=>put(x.B,24,R.word(x.B,16)^(1n<<32n)));
add("ticket/zero-epoch",3,x=>{put(x.B,32,0n);put(x.B,40,0n);});
add("ticket/stale-epoch-high32",3,x=>put(x.B,40,R.word(x.B,32)^(1n<<32n)));
for(const n of[0n,1n,2n,(1n<<32n)-1n,1n<<32n,(1n<<53n)+1n,MAX-2n])add("generation/consumable/"+n,0,x=>selectGeneration(x,n));
for(const n of[MAX-1n,MAX])add("generation/exhausted/"+n,3,x=>selectGeneration(x,n));
add("ticket/wrong-successor",3,x=>put(x.B,136,7n));
for(const n of[1n,(1n<<32n)+1n,(1n<<53n)+1n,MAX])add("epoch/full-u64/"+n,0,x=>{put(x.B,32,n);put(x.B,40,n);});
for(const at of[48,56,64])for(const n of[0n,1n,1n<<30n,MAX])add("cell/"+at+"/"+n,4,x=>put(x.B,at,n));
add("cell/last-complete",0,x=>put(x.B,48,(1n<<30n)-8n));
add("cell/duplicate",4,x=>put(x.B,56,R.word(x.B,48)));
add("cell/in-window",4,x=>put(x.B,48,R.word(x.B,104)-8n));
for(const at of[88,96])for(const n of[0n,1n,(1n<<30n),MAX])add("frame/"+at+"/"+n,4,x=>put(x.B,at,n));
for(const at of[104,112])for(const n of[0n,16376n,16377n,(1n<<30n)+8n,MAX])add("top/"+at+"/"+n,4,x=>put(x.B,at,n));
add("window/overlap",4,x=>{put(x.B,112,R.word(x.B,104));put(x.B,96,R.word(x.B,88));});
add("window/adjacent-disjoint",0,x=>{const top=R.word(x.B,104)+16376n;put(x.B,112,top);put(x.B,96,top-160n);});
for(const delta of[-8n,0n,8n,16n])add("selected-frame/end-delta/"+delta,delta>0n?4:delta===-8n?4:0,x=>{const f=R.word(x.B,104)-160n+delta;put(x.B,88,f);put(x.B,120,f);});
add("selected-frame/first-aligned-window",0,x=>{const f=(R.word(x.B,104)-16376n+15n)&~15n;put(x.B,88,f);put(x.B,120,f);});
add("selected-frame/first-eight-only-window",4,x=>{const f=R.word(x.B,104)-16376n;put(x.B,88,f);put(x.B,120,f);});
add("slot/invalid-map",4,x=>put(x.B,72,2n));
add("slot/duplicate-map",4,x=>put(x.B,80,R.word(x.B,72)));
add("slot/nonzero-active",4,x=>put(x.B,128,1n));
add("slot/target-cell-wrong-frame",4,x=>put(x.B,120,R.word(x.B,88)+16n));
add("slot/Q-selected-mismatch",4,x=>{put(x.Q,32,1n);bind(x);});
add("slot/explicit-bijection-swap",0,x=>{put(x.B,72,1n);put(x.B,80,0n);put(x.Q,32,1n);bind(x);});
for(const at of[0,8,128,136])add("request-header/"+at,5,x=>{x.Q[at]^=1;bind(x);});
for(let i=0;i<304;i++)add("full-binding304/byte-"+i,6,x=>x.B[160+i]^=1,{kind:"each-complete-request-byte-mismatch",byte:i});
for(let i=0;i<160;i++)add("full-raw160/byte-"+i,7,x=>x.raw[i]^=1,{kind:"each-complete-raw-byte-mismatch",byte:i});
for(const [at,status]of[[120,8],[144,9]])for(const n of[0n,1n,3n,4095n,4096n,(1n<<47n)-1n,1n<<47n,1n<<63n,MAX])add("saved-address/"+at+"/"+n,n===0n||n>=(1n<<47n)?status:0,x=>{put(x.raw,at,n);syncRaw(x);});
for(const [at,good]of[[128,67n],[152,59n]])for(const n of[good,good+(1n<<16n),good+(1n<<32n),good+(1n<<63n),0n,51n,24n,16n,MAX])add("selector-full64/"+at+"/"+n,n===good?0:10,x=>{put(x.raw,at,n);syncRaw(x);});
for(let bit=0;bit<64;bit++){
 const mask=1n<<BigInt(bit),flags=514n|mask,expected=(mask&~2428887n)!==0n?11:0;
 add("flags/set-bit-"+bit,expected,x=>{put(x.raw,136,flags);syncRaw(x);});
}
for(const bit of[1n,9n])add("flags/missing-required-"+bit,11,x=>{put(x.raw,136,514n&~(1n<<bit));syncRaw(x);});
add("flags/all-allowed",0,x=>{put(x.raw,136,2428887n);syncRaw(x);});
add("flags/zero",11,x=>{put(x.raw,136,0n);syncRaw(x);});
for(let word=0;word<15;word++)for(const n of[0n,MAX,1n<<63n])add("gpr-all64/"+word+"/"+n,0,x=>{put(x.raw,8*word,n);syncRaw(x);});
for(const offset of[0,1,7,8,15,16,31]){
 add("readonly-alias/all-three/"+offset,0,x=>{
  const backing=new Uint8Array(offset+464+17);backing.fill(0xa5);backing.set(x.B,offset);
  x.layout={kind:"one-backing-readonly-subviews",backing_image:image(backing),views:{binding:{offset,length:464},request:{offset:offset+160,length:304},raw:{offset:offset+304,length:160}},guards_preserved:true,physical_pointer_origin:false};
 });
}
add("refusal-priority/shape-before-any-load",1,x=>{x.B=new Uint8Array(0);x.Q[0]^=1;x.raw[0]^=1;});
add("refusal-priority/binding-before-ticket",2,x=>{x.B[0]^=1;put(x.B,24,MAX);});
add("refusal-priority/ticket-before-geometry",3,x=>{put(x.B,24,MAX);put(x.B,48,0n);});
add("refusal-priority/geometry-before-request",4,x=>{put(x.B,48,0n);x.Q[0]^=1;});
add("refusal-priority/request-header-before-comparison",5,x=>x.Q[0]^=1);
add("refusal-priority/304-before-160",6,x=>{x.B[160+200]^=1;x.raw[0]^=1;});
add("refusal-priority/raw-image-before-saved-fields",7,x=>{put(x.raw,120,0n);});
return{schema:"heptakernel.owner-irq-eligibility-cases.v1",status:"FINITE_REFERENCE_DATA_ONLY_SUBJECT_UNEXECUTED",parent_fixture:I.identity(parentFixture),retained_plan_successes:71,retained_irq_alignment_refusals:3,images,cases,counts:{cases:cases.length,by_status:counts,images:Object.keys(images).length,planned_stores:0},limits:{instruction_fuel:65536,block_fuel:8192,frames:4,physical_arguments:16,source_bytes:131072},caveat:"Arbitrary coherent boundary variants do not establish prior gate success or physical origin. All status0 results remain pure data; real callback return is not this u32 status."};
})