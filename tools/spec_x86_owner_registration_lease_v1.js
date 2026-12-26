(function ownerRegistrationLeaseStableSpecification(c){
"use strict";
const U=18446744073709551615n,L=1073741824n,M=3544411269800087368n,b=x=>BigInt(x),a=c.arguments.map(b),r=c.registration_words.map(b),e=b(c.epoch_value),s=c.triad_words.map(b);
if((c.perturbations||[]).length)throw Error("stable specification excludes external changes");
function fits(p,n){return p>=8n&&p%8n===0n&&p+n<=L;}
function geometric(p,ep,tri,t0,t1){if(!fits(p,80n)||!fits(ep,8n)||!fits(tri,24n)||[t0,t1].some(t=>t<=16384n||t+8n>L||t%16n))return false;const intervals=[[p,p+80n],[ep,ep+8n],[tri,tri+24n],[t0-16384n,t0+8n],[t1-16384n,t1+8n]].sort((x,y)=>x[0]<y[0]?-1:x[0]>y[0]?1:0);return intervals.every((v,i)=>i===0||intervals[i-1][1]<=v[0]);}
const h=c.hardware,live=(b(h.rflags)&512n)===0n&&(b(h.msr)&18446744073709550592n)===4276094976n&&(b(h.apic_id)&4278190080n)===0n;
function known(p){return r[0]===M&&r[1]===1n&&r[3]===r[4]+16n&&r[5]===r[4]+8n&&r[6]===0n&&r[7]===1n&&geometric(p,r[2],r[4],r[8],r[9]);}
let result=0n,R=r,E=e,delegates=false;
if(c.action==="initialize"){const[p,ep,tri,t0,t1]=a;if(geometric(...a)&&live&&r.every(x=>x===0n)&&e===0n&&s[0]===0n&&s[1]===t1-160n&&s[2]===0n){result=2n;E=2n;R=[M,1n,ep,tri+16n,tri,tri+8n,0n,1n,t0,t1];}}
else if(c.action==="step"){const[p,expected,op]=a;const valid=expected>=2n&&expected<=U-2n&&(op===0n||op===1n)&&expected%2n===op;if(valid&&known(p)&&live&&e===expected){result=expected+1n;E=result;}}
else if(c.action==="capture"){const[p,,epoch]=a;delegates=epoch>=3n&&epoch<=U-2n&&epoch%2n===1n&&known(p)&&live&&e===epoch;const q=a[4],out=a[5];delegates=delegates&&fits(q,304n)&&fits(out,624n)&&[[q,q+304n],[out,out+624n]].every(z=>[r[8],r[9]].every(t=>z[1]<=t-16384n||t+8n<=z[0]));}
else throw Error("action");
return{return_u64:String(result),registration_words:R.map(String),epoch_value:String(E),triad_words:s.map(String),delegates};
})