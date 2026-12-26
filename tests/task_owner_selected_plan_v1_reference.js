(function ownerSelectedPlanReference(A,S,C){
"use strict";
const SHAPE="18446744073709551594",STALE="18446744073709551500",EXHAUSTED="18446744073709551541",MAGIC=3552848952062857032n,MAX=(1n<<64n)-1n,CEIL=1n<<30n;
const raw=h=>Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16)),hex=A.hex,w=A.word;
function disjoint(x,n,y,m){return x+n<=y||y+m<=x;}
function admission(a,b,o,layout){
 if(!layout)return null;
 if(layout.output_readonly===true)return"mutable-output-required";
 const refs=[["authority",a.length],["binding",b.length]];
 for(const[name,len]of refs){
  const r=layout[name],z=layout.output;
  if(!r||!z)throw Error("layout requires all3 views");
  for(const v of[r,z])if(!Number.isSafeInteger(v.offset)||!Number.isSafeInteger(v.length)||v.offset<0||v.length<0)throw Error("invalid finite layout");
  if(r.length!==len||z.length!==o.length)throw Error("layout exact lengths");
  if(r.backing===z.backing&&len&&o.length&&!disjoint(BigInt(r.offset),BigInt(len),BigInt(z.offset),BigInt(o.length)))return"output-overlaps-"+name;
 }
 return null;
}
function run(a,b,o,layout=null){
 const refusal=(kind,value,reason)=>({kind,return_u64:value,reason,output_hex:hex(o),authority_unchanged:true,binding_unchanged:true,stores:0,physical_transition_proved:false});
 const ad=admission(a,b,o,layout);if(ad)return refusal("ARGUMENT_REFUSAL",null,ad);
 if(a.length!==1960||b.length!==464||o.length!==304)return refusal("REFUSE",SHAPE,"exact-root-lengths");
 if(w(b,0)!==MAGIC||w(b,8)!==1n||w(b,144)!==0n||w(b,152)!==0n)return refusal("REFUSE",SHAPE,"binding-header");
 const expected=w(b,16),observed=w(b,24),epoch=w(b,32);
 if(expected!==observed||epoch===0n||epoch!==w(b,40))return refusal("REFUSE",STALE,"exact-generation-and-binding-epoch");
 if(expected>MAX-2n)return refusal("REFUSE",EXHAUSTED,"reserve-consumable-successor");
 if(w(b,136)!==expected+1n)return refusal("REFUSE",SHAPE,"exact-next-generation");
 const cells=[w(b,48),w(b,56),w(b,64)],frames=[w(b,88),w(b,96)],tops=[w(b,104),w(b,112)];
 if(cells.some(x=>x===0n||x%8n!==0n||x+8n>CEIL)||new Set(cells.map(String)).size!==3)return refusal("REFUSE",SHAPE,"owner-and-slot-cell-geometry");
 const ranges=tops.map(t=>[t-16376n,16376n]);
 if(tops.some((t,i)=>t%8n!==0n||t<=16376n||t>CEIL||frames[i]===0n||frames[i]%8n!==0n||frames[i]<t-16376n||frames[i]+160n>t))return refusal("REFUSE",SHAPE,"complete-physical-frame-window");
 if(!disjoint(ranges[0][0],ranges[0][1],ranges[1][0],ranges[1][1])||cells.some(x=>ranges.some(([l,n])=>!disjoint(x,8n,l,n))))return refusal("REFUSE",SHAPE,"disjoint-physical-cells-and-stacks");
 const mapping=[w(b,72),w(b,80)],active=Number(expected&1n),target=1-active,values=[w(b,120),w(b,128)];
 if(mapping.some(x=>x>1n)||mapping[0]===mapping[1]||values[active]!==0n||values[target]!==frames[target])return refusal("REFUSE",SHAPE,"exact-pre-handoff-slot-state");
 if(w(a,24)!==mapping[target])return refusal("REFUSE",STALE,"logical-to-physical-slot-mapping");
 const expectedRequest=S.request(a);
 if(!A.equal(expectedRequest,b,0,160,304))return refusal("REFUSE",STALE,"complete-selected-identity-and-frame-image");
 const made=C.run(a,o);
 if(made.kind!=="REQUEST_READY")return refusal("REFUSE",made.return_u64,"constructor/"+made.reason);
 if(made.output_hex!==hex(b.slice(160)))throw Error("independent full304 postcondition");
 return{kind:"OWNER_HANDOFF_PLAN",return_u64:String(frames[target]),logical_frame_u64:made.return_u64,slot_cell_u64:String(cells[target+1]),active_physical_slot:active,target_physical_slot:target,selected_logical_slot:String(mapping[target]),prior_generation:String(expected),next_generation:String(expected+1n),binding_epoch:String(epoch),output_hex:made.output_hex,authority_unchanged:true,binding_unchanged:true,stores:304,physical_transition_proved:false,reason:"Data-only complete request plus numeric physical mapping; real owner provenance, frame stability, IRQ state, park/take and CAS are external obligations."};
}
return{schema:"heptakernel.task-owner-selected-plan-reference.v1",run,raw,hex,admission,MAGIC,SHAPE,STALE,EXHAUSTED};
})