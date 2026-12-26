(function ownerRegistrationLeaseReference(input,captureReference,I){
"use strict";
const U=(1n<<64n)-1n,L=1n<<30n,M=3544411269800087368n;
const u=x=>{if(typeof x!=="string"||!/^(0|[1-9][0-9]*)$/.test(x))throw Error("canonical u64 string");const n=BigInt(x);if(n>U)throw Error("u64 overflow");return n;};
const args=input.arguments.map(u),R=input.registration_words.map(u),cells=input.triad_words.map(u);
if(R.length!==10||cells.length!==3)throw Error("fixed word counts");
let E=u(input.epoch_value),stage="preflight",returned=0n,delegated=null;
const beforeR=R.slice(),beforeC=cells.slice(),beforeE=E,events=[];
const event=(kind,fields)=>events.push({kind,...Object.fromEntries(Object.entries(fields).map(([a,b])=>[a,typeof b==="bigint"?String(b):b]))});
function cas(region,i,want,next,tag){let old=region==="epoch"?E:region==="registration"?R[i]:cells[i];if(old===want){if(region==="epoch")E=next;else if(region==="registration")R[i]=next;else cells[i]=next;}event("CAS",{region,index:i,expected:want,replacement:next,observed:old,matched:old===want,changed:old===want&&old!==next,tag});return old;}
const read=(region,i,tag)=>cas(region,i,0n,0n,tag);
const put=(i,v)=>cas("registration",i,0n,v,"registration["+i+"]")===0n;
const span=(a,n)=>a>0n&&a%8n===0n&&n<=L&&a<=L-n;
const apart=(a,n,b,m)=>a+n<=b||b+m<=a;
function geometry(r,e,c,t0,t1){if(!span(r,80n)||!span(e,8n)||!span(c,24n))return false;if(![t0,t1].every(t=>t>16384n&&t<=L-8n&&t%16n===0n))return false;const areas=[[r,80n],[e,8n],[c,24n],[t0-16384n,16392n],[t1-16384n,16392n]];return areas.every((a,i)=>areas.slice(i+1).every(b=>apart(...a,...b)));}
function live(){const h=input.hardware,flags=u(h.rflags),msr=u(h.msr),apic=u(h.apic_id);event("live_read",{register:"RFLAGS",value:flags});if(flags&512n)return false;event("live_read",{register:"APIC_MSR",value:msr});if((msr&18446744073709550592n)!==4276094976n)return false;event("live_read",{register:"APIC_ID",value:apic});return(apic&4278190080n)===0n;}
function registration(r){if(!span(r,80n))return false;R.forEach((_,i)=>read("registration",i,"coalesced-registration["+i+"]"));return R[0]===M&&R[1]===1n&&R[3]===R[4]+16n&&R[5]===R[4]+8n&&R[6]===0n&&R[7]===1n&&geometry(r,R[2],R[4],R[8],R[9]);}
function hook(phase){for(const h of input.perturbations||[])if(h.phase===phase){const v=u(h.value),i=h.index||0;let old;if(h.region==="epoch"){old=E;E=v;}else if(h.region==="registration"){old=R[i];R[i]=v;}else if(h.region==="triad"){old=cells[i];cells[i]=v;}else throw Error("hook region");event("EXTERNAL_CHANGE",{phase,region:h.region,index:i,before:old,after:v});}}
function initialize(){
if(args.length!==5)throw Error("init arity");const[r,e,c,t0,t1]=args;
if(!geometry(r,e,c,t0,t1))return stage="geometry-refusal";
if(!live())return stage="live-refusal";
for(let group=0;group<2;group++){let empty=true;for(let i=5*group;i<5*group+5;i++)if(read("registration",i,"empty["+i+"]")!==0n)empty=false;if(!empty)return stage="nonempty-registration";}
const observedE=read("epoch",0,"initial-epoch"),s0=read("triad",0,"initial-slot0"),s1=read("triad",1,"initial-slot1"),owner=read("triad",2,"initial-owner");
if(observedE!==0n||s0!==0n||s1!==t1-160n||owner!==0n)return stage="bootstrap-state-refusal";
hook("before_reserve");
if(cas("epoch",0,0n,1n,"reserve-initializer")!==0n)return stage="reserve-CAS-refusal";
hook("after_reserve");
const rs0=read("triad",0,"held-slot0"),rs1=read("triad",1,"held-slot1"),rg=read("triad",2,"held-owner");
if(rs0!==0n||rs1!==t1-160n||rg!==0n)return stage="held-bootstrap-state-refusal";
const vals=[M,1n,e,c+16n,c,c+8n,0n,1n,t0,t1];
for(let i=1;i<10;i++){hook("before_put_"+i);if(!put(i,vals[i]))return stage="payload-CAS-refusal-"+i;}
hook("before_marker_guard");event("fence",{phase:"before-magic"});
if(cas("epoch",0,1n,1n,"still-initializing")!==1n)return stage="initializer-lost-before-magic";
hook("before_magic");
if(!put(0,M))return stage="magic-CAS-refusal";
hook("before_initial_release");event("fence",{phase:"before-initial-release"});
if(cas("epoch",0,1n,2n,"initial-release")!==1n)return stage="initial-release-CAS-refusal";
event("fence",{phase:"after-initial-release"});returned=2n;stage="initialized";
}
function step(){if(args.length!==3)throw Error("step arity");const[r,expected,op]=args;
if(expected<2n||expected>=U-1n||op>1n||(expected&1n)!==op)return stage="token-domain-refusal";
if(!registration(r))return stage="registration-refusal";
if(!live())return stage="live-refusal";
hook("before_exchange");event("fence",{phase:"before-token-exchange"});
if(cas("epoch",0,expected,expected+1n,"token-exchange")!==expected)return stage="token-CAS-refusal";
event("fence",{phase:"after-token-exchange"});returned=expected+1n;stage=op===0n?"acquired":"released";
}
function capture(){if(args.length!==6)throw Error("capture arity");const[r,p,e,cur,q,out]=args;
if(e<3n||e>U-2n||(e&1n)!==1n)return stage="held-domain-refusal";
if(!registration(r))return stage="registration-refusal";
if(!live())return stage="live-refusal";
if(!span(q,304n)||!span(out,624n)||![[q,304n],[out,624n]].every(z=>[R[8],R[9]].every(t=>apart(...z,t-16384n,16392n))))return stage="capture-extents-refusal";
hook("before_capture_guard");
if(cas("epoch",0,e,e,"exact-held-token")!==e)return stage="held-CAS-refusal";
hook("after_capture_guard");
if(!input.capture_input){stage="delegate-f17-input-required";throw Error("no fabricated f17 return");}
const c=JSON.parse(JSON.stringify(input.capture_input));
c.arguments=args.map(String);c.registration=R.map(String);c.epoch_value=String(E);c.owner_value=String(cells[2]);c.slot_values=cells.slice(0,2).map(String);
c.hardware={...c.hardware,msr:input.hardware.msr,apic_id:input.hardware.apic_id};
delegated=captureReference(c,I);returned=BigInt(delegated.summary.return_u64);stage=returned?"captured":"capture-refusal";
}
if(input.action==="initialize")initialize();else if(input.action==="step")step();else if(input.action==="capture")capture();else throw Error("action");
const changedR=R.flatMap((v,i)=>v===beforeR[i]?[]:[{index:i,before:String(beforeR[i]),after:String(v)}]);
return{schema:"heptakernel.owner-registration-lease-reference-result.v1",return_u64:String(returned),stage,registration_words:R.map(String),epoch_value:String(E),triad_words:cells.map(String),registration_changes:changedR,epoch_before:String(beforeE),triad_unchanged:cells.every((x,i)=>x===beforeC[i]),events,delegated_capture:delegated,physical_ownership_proved:false,cooperative_exclusion_only:true,scope:"Pure event/data specification. Coalesced immutable registration validation is not an instruction trace. CAS unchanged-value operations retain write/RMW effect. External actor hooks are counterexamples, not hardware observations."};
})