(function buildOwnerSelectedCases(parentFixture,A,S,C,R,I){
"use strict";
const images={},cases=[],checks=[];const ck=(n,v)=>{if(!v)throw Error(n);checks.push(n);};
const bytes=h=>R.raw(h),copy=x=>Uint8Array.from(x),hex=A.hex,put=A.put,word=A.word,MAX=A.MAX;
const addImage=b=>{const text=hex(b),id=I.identity(text);images[id.git_blob]={hex:text,hex_text_identity:id,raw_bytes:b.length};return id.git_blob;};
function add(id,a,b,o,layout=null,origin=null){
 const expected=R.run(a,b,o,layout);const row={id,input:{authority_image:addImage(a),binding_image:addImage(b),output_image:addImage(o),layout},expected,origin};
 ck("unique "+id,!cases.some(x=>x.id===id));cases.push(row);return row;
}
function binding(a,g,swap=false){
 const b=new Uint8Array(464),frames=[1048416n,2096992n],active=Number(g&1n);
 for(const[at,x]of[[0,R.MAGIC],[8,1n],[16,g],[24,g],[32,9007199254741009n],[40,9007199254741009n],[48,32768n],[56,32776n],[64,32784n],[72,swap?1n:0n],[80,swap?0n:1n],[88,frames[0]],[96,frames[1]],[104,1048576n],[112,2097152n],[120,active===0?0n:frames[0]],[128,active===1?0n:frames[1]],[136,(g+1n)&MAX]])put(b,at,x);
 b.set(S.request(a),160);return b;
}
const ready=parentFixture.cases.filter(x=>x.expected.kind==="REQUEST_READY");
ck("all58 original successful authorities",ready.length===58);
for(let i=0;i<ready.length;i++){
 const x=ready[i],a=bytes(x.input.authority_hex),o=bytes(x.input.output_hex),slot=word(a,24);
 const evenBase=[0n,1n<<32n,(1n<<53n)+2n,MAX-3n][i%4],g=evenBase+(slot===0n?1n:0n),b=binding(a,g);
 const row=add("retained/"+x.id,a,b,o,null,{parent_case:x.id,parent_expected:x.expected});
 ck("retained complete output "+i,row.expected.kind==="OWNER_HANDOFF_PLAN"&&row.expected.output_hex===x.expected.output_hex&&row.expected.logical_frame_u64===x.expected.return_u64&&row.expected.stores===304);
}
const selected=ready.find(x=>word(bytes(x.input.authority_hex),24)===0n),a0=bytes(selected.input.authority_hex),o0=bytes(selected.input.output_hex),b0=binding(a0,1n);
function bm(name,at,value){const b=copy(b0);put(b,at,value);return add(name,a0,b,o0);}
for(const[g,name]of [[0n,"zero"],[1n,"one"],[2n,"two"],[(1n<<53n)+1n,"above53"],[MAX-2n,"last-consumable"],[MAX-1n,"successor-unconsumable"],[MAX,"max-exhausted"]]){
 const swap=Number(g&1n)===0,bb=binding(a0,g,swap);const row=add("generation/"+name,a0,bb,o0);
 ck("generation boundary "+name,g<=MAX-2n?row.expected.kind==="OWNER_HANDOFF_PLAN":row.expected.return_u64===R.EXHAUSTED);
}
bm("stale/same-parity",24,3n);bm("stale/opposite-parity",24,2n);bm("stale/full-u64-observed",24,(1n<<53n)+1n);
bm("epoch/stale-full-u64",40,9007199254741011n);
{const b=copy(b0);put(b,32,MAX);put(b,40,MAX);add("epoch/full-u64-max-not-reused",a0,b,o0);}
{const b=copy(b0);put(b,32,0n);put(b,40,0n);add("epoch/zero",a0,b,o0);}
for(const[at,v]of [[0,0n],[8,2n],[144,1n],[152,MAX],[136,3n]])bm("binding/header-"+at,at,v);
for(const[at,v,label]of [[48,0n,"owner-zero"],[48,32769n,"owner-unaligned"],[48,1n<<30n,"owner-end"],[56,32768n,"owner-slot-alias"],[64,32776n,"slot-slot-alias"],[48,1040000n,"owner-inside-stack"],[56,1040000n,"slot-inside-stack"],[64,2097152n,"slot-exact-stack-end"],[48,1032192n,"owner-exact-before-stack"]])bm("geometry/"+label,at,v);
for(const[at,v,label]of [[88,1032192n,"frame-before-window"],[88,1032200n,"frame-exact-window-start"],[88,1048424n,"frame-too-late"],[88,1048417n,"frame-unaligned"],[96,0n,"destination-zero"],[104,16368n,"top-underflow"],[104,(1n<<30n)+8n,"top-outside"],[112,1048576n,"overlap-windows"]]){
 const b=copy(b0);put(b,at,v);if(at===88)put(b,120,v);add("geometry/"+label,a0,b,o0);
}
bm("slots/active-busy",128,2096992n);bm("slots/target-missing",120,0n);bm("slots/target-wrong",120,1048408n);
bm("mapping/same-logical",80,0n);bm("mapping/out-of-domain",72,2n);
{const b=binding(a0,0n,true);add("mapping/swapped-explicit",a0,b,o0);}
{const b=binding(a0,1n,true);add("mapping/wrong-selected",a0,b,o0);}
for(let j=0;j<18;j++){const b=copy(b0);b[160+8*j]^=1;add("request/full-word-"+j,a0,b,o0);}
for(let j=0;j<160;j++){const b=copy(b0);b[160+144+j]^=128;add("request/frame-byte-"+j,a0,b,o0);}
for(const[role,d]of [["authority",-1],["authority",1],["binding",-1],["binding",1],["output",-1],["output",1]]){
 const a=copy(a0),b=copy(b0),o=copy(o0),v={authority:a,binding:b,output:o}[role],n=new Uint8Array(v.length+d);n.set(v.subarray(0,n.length));add("shape/"+role+"/"+d,role==="authority"?n:a,role==="binding"?n:b,role==="output"?n:o);
}
for(const[at,v,label]of [[0,0n,"invalid-aggregate-magic"],[640,0n,"invalid-terminal-ledger"],[1048,1n,"selected-owner-unsettled"],[232,2n,"selected-task-not-running"]]){
 const a=copy(a0);put(a,at,v);const b=binding(a,1n);add("constructor/"+label,a,b,o0);
}
{const b=copy(b0);put(b,88,word(a0,1744)+320n);put(b,120,word(b,88));add("mapping/reject-logical-snapshot-as-physical-stack-frame",a0,b,o0);}
{const b=copy(b0);put(b,56,word(b,88));add("mapping/reject-frame-as-slot-cell",a0,b,o0);}
{const b=copy(b0);put(b,88,1048408n);put(b,120,1048408n);add("boundary/same-frame-bytes-different-physical-address-is-only-data",a0,b,o0,null,{limitation:"Accepted pure data is not physical origin evidence; real owner must authenticate this mapping and stable bytes."});}
const shared=new Uint8Array(2800);shared.fill(165);shared.set(a0,16);shared.set(b0,1992);
for(const[off,label]of [[16,"authority-start"],[1975,"authority-last-byte"],[1992,"binding-start"],[2455,"binding-last-byte"],[2456,"adjacent-after-binding"]]){
 const o=shared.slice(off,off+304),layout={authority:{backing:"shared",offset:16,length:1960},binding:{backing:"shared",offset:1992,length:464},output:{backing:"shared",offset:off,length:304},backing_image:addImage(shared)};
 const row=add("admission/"+label,a0,b0,o,layout);ck("physical capture "+label,o.length===304);
}
{const layout={output_readonly:true,authority:{backing:"A",offset:0,length:1960},binding:{backing:"B",offset:0,length:464},output:{backing:"O",offset:0,length:304}};add("admission/readonly-output",a0,b0,o0,layout);}
for(const x of parentFixture.cases.filter(x=>x.expected.kind==="REFUSE")){
 const a=bytes(x.input.authority_hex),o=bytes(x.input.output_hex),b=a.length===1960?binding(a,word(a,24)===0n?1n:0n):copy(b0);
 const row=add("retained-refusal/"+x.id,a,b,o,null,{parent_case:x.id,parent_expected:x.expected});
 ck("retained refusal zero stores "+x.id,row.expected.kind==="REFUSE"&&row.expected.stores===0&&row.expected.output_hex===x.input.output_hex);
}
for(const[top,label]of [[16376n,"top-exact-span-refuses"],[16384n,"first-positive-window"]]){
 const b=copy(b0);put(b,104,top);put(b,88,8n);put(b,120,8n);add("geometry/"+label,a0,b,o0);
}
const counts={cases:cases.length,ready:cases.filter(x=>x.expected.kind==="OWNER_HANDOFF_PLAN").length,ordinary_refusals:cases.filter(x=>x.expected.kind==="REFUSE").length,argument_refusals:cases.filter(x=>x.expected.kind==="ARGUMENT_REFUSAL").length,planned_returned_calls:cases.filter(x=>x.expected.kind!=="ARGUMENT_REFUSAL").length,planned_store_bytes:cases.reduce((n,x)=>n+x.expected.stores,0),raw_images:Object.keys(images).length};
return{schema:"heptakernel.task-owner-selected-plan-cases.v1",status:"PLANNED_SOURCE_NOT_EXECUTED",subject_executed:false,parent_fixture:I.identity(I.canonical(parentFixture)),images,cases,counts,checks,physical_origin_limitation:"No finite record or expected result supplies hardware origin, stability, IRQ ownership, park/take/CAS, quiescence, or reclamation. All are external real-owner requirements."};
})