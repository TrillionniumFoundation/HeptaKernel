(function ownerLeasedMutationReference(input){
"use strict";
const U=(1n<<64n)-1n,L=1n<<30n,M=3544411269800087368n;
const u=x=>{if(typeof x!=="string"||!/^(0|[1-9][0-9]*)$/.test(x))throw Error("canonical full u64");const v=BigInt(x);if(v>U)throw Error("u64 overflow");return v;};
const a=input.arguments.map(u),R=input.registration_words.map(u),T=input.triad_words.map(u);
if(a.length!==5||R.length!==10||T.length!==3)throw Error("fixed inputs");
const [r,prior,held,current,selected]=a,beforeT=T.slice(),beforeR=R.slice();
let E=u(input.epoch_value),beforeE=E;
const H=Object.fromEntries(Object.entries(input.hardware).map(([n,v])=>[n,u(v)]));
for(const n of ["apic_id","isr","lvt"])if(H[n]>(1n<<32n)-1n)throw Error("real u32 hardware input");
const events=[],used=[];
let status=6n,stage="argument-domain",published=false,parked=false,taken=false,undone=false;
const emit=(kind,o)=>events.push({kind,...Object.fromEntries(Object.entries(o).map(([n,v])=>[n,typeof v==="bigint"?String(v):v]))});
function hook(phase){for(let j=0;j<(input.perturbations||[]).length;j++){const x=input.perturbations[j];if(x.phase!==phase)continue;if(used.includes(j))throw Error("hook repeated");used.push(j);const v=u(x.value);let old;if(x.region==="epoch"){old=E;E=v;}else if(x.region==="triad"){if(!Number.isInteger(x.index)||x.index<0||x.index>2)throw Error("triad hook");old=T[x.index];T[x.index]=v;}else if(x.region==="hardware"){if(!Object.hasOwn(H,x.field))throw Error("hardware hook");if(["apic_id","isr","lvt"].includes(x.field)&&v>(1n<<32n)-1n)throw Error("u32 hook");old=H[x.field];H[x.field]=v;}else throw Error("unsupported external region");emit("external_change",{phase,region:x.region,index:x.index??null,field:x.field??null,before:old,after:v});}}
function cas(region,i,want,next,tag){hook("before_"+tag);const old=region==="epoch"?E:T[i];const matched=old===want,changed=matched&&old!==next,heldAt=E===held;
if(matched){if(region==="epoch")E=next;else T[i]=next;}
emit("CAS",{tag,region,index:i,expected:want,replacement:next,observed:old,matched,changed,epoch_at_access:E,exact_held_at_access:heldAt});
return old;}
const span=(p,n)=>p>0n&&p%8n===0n&&p<=L-n;
const apart=(p,n,q,m)=>p+n<=q||q+m<=p;
function geometry(){if(!span(r,80n)||R[0]!==M||R[1]!==1n||R[3]!==R[4]+16n||R[5]!==R[4]+8n||R[6]!==0n||R[7]!==1n||!span(R[2],8n)||!span(R[4],24n))return false;if(![R[8],R[9]].every(t=>t>16384n&&t<=L-8n&&t%16n===0n))return false;const areas=[[r,80n],[R[2],8n],[R[4],24n],[R[8]-16384n,16392n],[R[9]-16384n,16392n]];return areas.every((x,i)=>areas.slice(i+1).every(y=>apart(...x,...y)));}
function platform(){return(H.msr&18446744073709550592n)===4276094976n&&(H.apic_id&4278190080n)===0n;}
function live(tag,requireIF=false){hook("before_"+tag+"_hardware");emit("hardware_sample",{tag,rflags:H.rflags,msr:H.msr,apic_id:H.apic_id,isr:H.isr,lvt:H.lvt});if(requireIF&&(H.rflags&512n)!==0n)return 6n;if(!platform())return 6n;if(!requireIF&&((H.isr&131072n)!==131072n||(H.lvt&196863n)!==131153n))return 11n;return 0n;}
function token(tag){emit("fence",{tag});return cas("epoch",0,held,held,tag)===held;}
function fit(frame,top){return frame>0n&&frame%16n===0n&&top%8n===0n&&top>16376n&&top<=L&&frame>=top-16376n&&frame+160n<=top;}
const src=(prior&1n)===0n?0:1,dst=1-src,srcCell=R[4+src],dstCell=R[4+dst],st=R[8+src],dt=R[8+dst];
function slotPrimitive(tag,i,frame,top,park){
 const cell=R[4+i],lo=top-16376n;
 if(((cell|frame|lo|top)&7n)!==0n||cell===0n||lo===0n||cell>=L||top>L||frame<lo||frame+160n>top||!(cell<lo||cell>=top))return 6n;
 const h=live(tag);if(h!==0n)return h;
 const wanted=park?0n:frame,next=park?frame:0n,old=cas("triad",i,wanted,next,tag+"_cas");
 if(old!==wanted)return 9n;emit("fence",{tag:tag+"_success"});return 0n;
}
function oldSelect(){if([R[3],R[4],R[5]].some(x=>x===0n||x>=L||x%8n)||new Set([R[3],R[4],R[5]].map(String)).size!==3||prior>=U)return 0n;if(live("select")!==0n)return 0n;if(cas("triad",2,prior,prior,"select_owner")!==prior)return 0n;return dstCell;}
function oldPublish(){
 const owner=R[3],park=srcCell,take=dstCell,f=current;
 if([owner,park,take,f].some(x=>x===0n||x%8n)||owner>=L||park>=L||take>=L||f>L-160n||prior>=U||new Set([owner,park,take].map(String)).size!==3||[owner,park,take].some(x=>x>=f&&x<f+160n))return 6n;
 const h=live("publish");if(h!==0n)return h;emit("fence",{tag:"publish_prior"});
 if(cas("triad",src,f,f,"publish_park")!==f)return 9n;
 if(cas("triad",dst,0n,0n,"publish_take")!==0n)return 9n;
 if(cas("triad",2,prior,prior+1n,"publish_owner")!==prior)return 9n;
 published=true;emit("fence",{tag:"publish_success"});return 0n;
}
function run(){
 if(prior>U-2n||held<3n||held>U-2n||(held&1n)!==1n)return;
 if(!geometry()){stage="registration-refusal";return;}
 emit("immutable_registration_validation",{r,words:R.map(String),coalesced_not_HIA_trace:true});
 if(live("quiet",true)!==0n){stage="live-refusal";return;}
 if(!token("initial_token")){status=9n;stage="initial-token-refusal";return;}
 const chosen=oldSelect();
 if(!fit(current,st)||!fit(selected,dt)){stage="frame-geometry-refusal";return;}
 if(chosen!==dstCell){status=9n;stage="selected-cell-refusal";return;}
 const active=cas("triad",src,0n,0n,"snapshot_active"),target=cas("triad",dst,0n,0n,"snapshot_target");
 if(active!==0n||target!==selected){status=9n;stage="initial-slot-refusal";return;}
 if(!token("park_token")){status=9n;stage="park-token-refusal";return;}
 let cause=slotPrimitive("park",src,current,st,true);
 if(cause!==0n){status=cause;stage="park-refusal";return;}
 parked=true;
 if(!token("take_token")){status=13n;stage="held-lost-after-park";return;}
 cause=slotPrimitive("take",dst,selected,dt,false);
 if(cause!==0n){
  if(!token("rollback_token")){status=13n;stage="rollback-token-lost";return;}
  const undo=slotPrimitive("rollback",src,current,st,false);
  if(undo!==0n){status=13n;stage="rollback-failed";return;}
  undone=true;
  if(!token("rollback_final")){status=13n;stage="held-lost-after-rollback";return;}
  status=cause;stage="park-undone-refusal";return;
 }
 taken=true;
 if(!token("publish_token")){status=13n;stage="held-lost-after-take";return;}
 const publication=oldPublish();
 if(publication!==0n){status=13n;stage="owner-unpublished-after-transfer";return;}
 if(!token("committed_token")){status=14n;stage="committed-held-lost";return;}
 const next=prior+1n,ownerSeen=cas("triad",2,next,next,"committed_owner"),sourceSeen=cas("triad",src,current,current,"committed_source"),targetSeen=cas("triad",dst,0n,0n,"committed_target");
 if(ownerSeen!==next||sourceSeen!==current||targetSeen!==0n){status=14n;stage="committed-tuple-inconsistent";return;}
 if(!token("committed_final")){status=14n;stage="committed-final-token-lost";return;}
 hook("after_committed_final");
 status=0n;stage="committed-at-sequential-checks";
}
run();
const changes=events.filter(x=>x.kind==="CAS"&&x.changed),outsideLease=changes.filter(x=>x.region==="triad"&&!x.exact_held_at_access);
return{schema:"heptakernel.owner-leased-mutation-reference-result.v1",status_u64:String(status),stage,publication_by_call:published,parked_by_call:parked,taken_by_call:taken,park_undone_by_call:undone,registration_words:R.map(String),epoch_value:String(E),triad_words:T.map(String),source_slot:src,target_slot:dst,source_cell:String(srcCell),target_cell:String(dstCell),before:{registration_words:beforeR.map(String),epoch_value:String(beforeE),triad_words:beforeT.map(String)},events,changed_value_CAS:changes.length,own_writes_outside_observed_held:outsideLease.length,perturbations_used:used,perturbations_not_reached:(input.perturbations||[]).map((_,i)=>i).filter(i=>!used.includes(i)),physical_ownership_proved:false,cooperative_exclusion_only:true,scope:"Pure finite CAS/event data specification. Immutable registration validation and hardware sampling are coalesced, not an HIA instruction/privileged trace. It never executes the subject or compiler. External hooks are mathematical counterexamples, not hardware observations."};
})
