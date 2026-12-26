(function ownerLeasedMutationStableSpecification(input){
"use strict";
if((input.perturbations||[]).length)throw Error("stable specification requires no external actors");
const U=(1n<<64n)-1n,L=1n<<30n;
const u=x=>{if(typeof x!=="string"||!/^(0|[1-9][0-9]*)$/.test(x))throw Error("canonical full u64");let v=BigInt(x);if(v>U)throw Error("u64");return v;};
const [r,p,h,cur,sel]=input.arguments.map(u),R=input.registration_words.map(u),T=input.triad_words.map(u),E=u(input.epoch_value);
if(input.arguments.length!==5||R.length!==10||T.length!==3)throw Error("fixed words");
const H=Object.fromEntries(Object.entries(input.hardware).map(([a,b])=>[a,u(b)]));
const even=(p&1n)===0n,src=even?0:1,dst=1-src,st=R[8+src],dt=R[8+dst];
const inAddress=(a,n)=>a!==0n&&a%8n===0n&&a+n<=L;
const ranges=[[r,80n],[R[2],8n],[R[4],24n],[R[8]-16384n,16392n],[R[9]-16384n,16392n]];
const pairwise=ranges.every(([a,n],i)=>ranges.slice(i+1).every(([b,m])=>a+n<=b||b+m<=a));
const reg=R[0]===3544411269800087368n&&R[1]===1n&&R[3]===R[4]+16n&&R[5]===R[4]+8n&&R[6]===0n&&R[7]===1n&&inAddress(r,80n)&&inAddress(R[2],8n)&&inAddress(R[4],24n)&&[R[8],R[9]].every(t=>t>16384n&&t<=L-8n&&t%16n===0n)&&pairwise;
const platform=(H.msr&18446744073709550592n)===4276094976n&&(H.apic_id&4278190080n)===0n;
const quiet=platform&&(H.rflags&512n)===0n;
const irq=(H.isr&131072n)===131072n&&(H.lvt&196863n)===131153n;
const frame=(x,t)=>x>0n&&x%16n===0n&&x>=t-16376n&&x+160n<=t;
let status;
if(p>U-2n||h<3n||h>U-2n||h%2n!==1n||!reg||!quiet)status=6n;
else if(E!==h)status=9n;
else if(!frame(cur,st)||!frame(sel,dt))status=6n;
else if(!irq||T[2]!==p||T[src]!==0n||T[dst]!==sel)status=9n;
else status=0n;
const after=T.slice();if(status===0n){after[src]=cur;after[dst]=0n;after[2]=p+1n;}
return{status_u64:String(status),publication_by_call:status===0n,registration_words:R.map(String),epoch_value:String(E),triad_words:after.map(String),source_slot:src,target_slot:dst,held_unchanged:true,reference_scope:"Independent stable-state predicate and simultaneous tuple specification, not HIA execution and not a physical snapshot guarantee."};
})
