(function ownerIrqEligibilityReference(){
"use strict";
const MAX=(1n<<64n)-1n,CEIL=1n<<30n,CANONICAL=1n<<47n,ALLOWED=2428887n,REQUIRED=514n;
function word(b,at){let n=0n;for(let i=7;i>=0;i--)n=(n<<8n)|BigInt(b[at+i]);return n;}
function raw(h){if(typeof h!=="string"||h.length%2||!/^[0-9a-f]*$/.test(h))throw Error("complete lowercase hex");return Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16));}
function hex(a){return Array.from(a,x=>x.toString(16).padStart(2,"0")).join("");}
function equal(a,pa,b,pb,n){for(let i=0;i<n;i++)if(a[pa+i]!==b[pb+i])return false;return true;}
function saved(rip,rsp,flags,cs,ss){
 if(rip===0n||rip>=CANONICAL)return 1;
 if(rsp===0n||rsp>=CANONICAL)return 2;
 if(cs!==67n||ss!==59n)return 3;
 if((flags&REQUIRED)!==REQUIRED||(flags&~ALLOWED)!==0n)return 4;
 return 0;
}
function run(B,Q,R){
 const refuse=(status,reason)=>({status_u32:status,reason,stores:0,all_roots_unchanged:true,physical_origin_proved:false,real_irq_return_ready:false});
 if(!(B instanceof Uint8Array)||!(Q instanceof Uint8Array)||!(R instanceof Uint8Array))throw Error("three byte arrays");
 if(B.length!==464||Q.length!==304||R.length!==160)return refuse(1,"exact-three-root-lengths");
 if(word(B,0)!==3552848952062857032n||word(B,8)!==1n||word(B,144)!==0n||word(B,152)!==0n)return refuse(2,"owner-binding-header");
 const old=word(B,16),epoch=word(B,32);
 if(old!==word(B,24)||epoch===0n||epoch!==word(B,40)||old>MAX-2n||word(B,136)!==old+1n)return refuse(3,"exact-stable-nonwrapping-ticket");
 const cells=[48,56,64].map(x=>word(B,x)),frames=[88,96].map(x=>word(B,x)),tops=[104,112].map(x=>word(B,x));
 if(cells.some(x=>x===0n||x%8n!==0n||x+8n>CEIL)||new Set(cells.map(String)).size!==3)return refuse(4,"complete-owner-slot-geometry");
 const windows=tops.map(t=>[t-16376n,t]);
 if(tops.some((t,i)=>t<=16376n||t>CEIL||t%8n||frames[i]===0n||frames[i]%8n||frames[i]<t-16376n||frames[i]+160n>t))return refuse(4,"complete-owner-slot-geometry");
 const disjoint=(a,b)=>a[1]<=b[0]||b[1]<=a[0];
 if(!disjoint(windows[0],windows[1])||cells.some(c=>windows.some(w=>!disjoint([c,c+8n],w))))return refuse(4,"complete-owner-slot-geometry");
 const map=[word(B,72),word(B,80)],active=Number(old%2n),target=1-active,observed=[word(B,120),word(B,128)];
 if(map.some(x=>x>1n)||map[0]===map[1]||observed[active]!==0n||observed[target]!==frames[target])return refuse(4,"complete-owner-slot-geometry");
 if(word(Q,32)!==map[target]||frames[target]%16n!==0n)return refuse(4,"selected-slot-and-IRQ16-alignment");
 if(word(Q,0)!==3544425563450458440n||word(Q,8)!==1n||word(Q,128)!==0n||word(Q,136)!==0n)return refuse(5,"request-header");
 if(!equal(B,160,Q,0,304))return refuse(6,"complete304-byte-binding");
 if(!equal(R,0,Q,144,160))return refuse(7,"complete160-byte-raw-image");
 const result=saved(word(R,120),word(R,144),word(R,136),word(R,128),word(R,152));
 if(result)return refuse(7+result,["","","","","","","","","saved-RIP","saved-RSP","saved-CS-SS","saved-RFLAGS"][7+result]);
 return{...refuse(0,"data-eligible-external-owner-and-IRQ-obligations-remain"),derived:{old_generation:String(old),next_generation:String(old+1n),binding_epoch:String(epoch),target_physical_slot:target,target_logical_slot:String(map[target]),slot_cell_u64:String(cells[target+1]),physical_frame_u64:String(frames[target]),physical_stack_top_u64:String(tops[target])}};
}
return{schema:"heptakernel.owner-irq-eligibility-reference.v1",run,saved,word,raw,hex,equal,MAX,CEIL,CANONICAL,ALLOWED,REQUIRED};
})