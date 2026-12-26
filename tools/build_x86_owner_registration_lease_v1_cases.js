(function buildOwnerRegistrationLeaseCases(parent,I){
"use strict";
if(I.identity(parent).git_blob!=="dd1c7bb31b4a70516335cc5d2bdd1c65c40c5fa6")throw Error("fixed parent cases");
const old=JSON.parse(parent),U=(1n<<64n)-1n,L=1n<<30n,M="3544411269800087368",clone=x=>JSON.parse(JSON.stringify(x)),cs=[];
const r=939524096n,e=939536384n,c=32768n,t0=1048576n,t1=2097152n;
const reg=[M,"1",String(e),String(c+16n),String(c),String(c+8n),"0","1",String(t0),String(t1)];
const hw={rflags:"2",msr:"4276094976",apic_id:"0"};
const init={action:"initialize",arguments:[r,e,c,t0,t1].map(String),registration_words:Array(10).fill("0"),epoch_value:"0",triad_words:["0",String(t1-160n),"0"],hardware:hw,perturbations:[]};
const step={action:"step",arguments:[String(r),"2","0"],registration_words:reg,epoch_value:"2",triad_words:["0",String(t1-160n),"0"],hardware:hw,perturbations:[]};
const kept=old.cases.find(x=>x.origin?.logical_plan_return&&BigInt(x.origin.logical_plan_return)!==0n&&(BigInt(x.arguments[1])&1n)===0n&&x.raw_words.length===20);
if(!kept)throw Error("parent complete even capture");
const capture={action:"capture",arguments:[String(r),"0","3",String(t0-160n),String(r+4096n),String(r+8192n)],registration_words:reg,epoch_value:"3",triad_words:["0",String(t1-160n),"0"],hardware:hw,perturbations:[],capture_input:clone(kept)};
capture.capture_input.arguments=capture.arguments;
capture.capture_input.request_words[4]="1";
capture.capture_input.output_words=Array(78).fill("0");
capture.capture_input.perturbations=[];
function add(id,base,fn,kind="stable"){const x=clone(base);x.id=id;x.kind=kind;if(fn)fn(x);cs.push(x);}
add("init/baseline",init);
for(const [field,i]of [["r",0],["epoch",1],["triad",2]])for(const v of [0n,1n,8n,L-80n,L-8n,L,U])add("init/"+field+"/"+v,init,x=>x.arguments[i]=String(v));
for(const i of [3,4])for(const v of [0n,16384n,16400n,16408n,L-16n,L-8n,L,U])add("init/top"+(i-3)+"/"+v,init,x=>{x.arguments[i]=String(v);if(i===4&&v>=160n)x.triad_words[1]=String(v-160n);});
const aliases=[["epoch/r",1,r],["epoch/r-end-minus8",1,r+72n],["epoch/slot1",1,c+8n],["triad/r",2,r],["epoch/lowguard0",1,t0-16384n],["epoch/highguard0",1,t0],["epoch/lowguard1",1,t1-16384n],["epoch/highguard1",1,t1],["r/lowstack0",0,t0-16384n],["r/highguard0",0,t0],["triad/highguard1",2,t1]];
for(const[id,i,v]of aliases)add("init/alias/"+id,init,x=>x.arguments[i]=String(v));
for(const v of [t0,t0+16384n,t0+16400n])add("init/window-spacing/"+v,init,x=>{x.arguments[4]=String(v);x.triad_words[1]=String(v-160n);});
for(let i=0;i<10;i++)add("init/dirty-word-"+i,init,x=>x.registration_words[i]=String(0x100n+BigInt(i)));
for(const v of [1n,2n,1n<<53n,U])add("init/old-epoch/"+v,init,x=>x.epoch_value=String(v));
for(const i of [0,1,2])add("init/wrong-triad-"+i,init,x=>x.triad_words[i]=String(BigInt(x.triad_words[i])+8n));
for(const [key,value]of [["rflags","514"],["msr","0"],["apic_id","16777216"]]){add("init/hardware/"+key,init,x=>x.hardware[key]=value);add("step/hardware/"+key,step,x=>x.hardware[key]=value);}
for(const v of [0n,1n,2n,3n,4n,65535n,(1n<<32n)-1n,1n<<32n,(1n<<53n)-1n,1n<<53n,1n<<63n,U-3n,U-2n,U-1n,U]){
for(const op of [0n,1n,2n])add("step/token/"+v+"/"+op,step,x=>{x.arguments[1]=String(v);x.arguments[2]=String(op);x.epoch_value=String(v);});
}
for(const delta of [-1n,1n,2n])add("step/stale/"+delta,step,x=>x.epoch_value=String(2n+delta));
for(let i=0;i<10;i++)add("step/registration-field-"+i,step,x=>x.registration_words[i]=String(BigInt(x.registration_words[i])^1n));
add("step/epoch-at-high-guard",step,x=>x.registration_words[2]=String(t0));
add("step/triad-high-guard",step,x=>{x.registration_words[3]=String(t0+16n);x.registration_words[4]=String(t0);x.registration_words[5]=String(t0+8n);});
add("step/registration-at-high-guard",step,x=>x.arguments[0]=String(t0));
for(const v of [0n,1n,2n,3n,4n,U-3n,U-2n,U-1n,U])add("capture/token/"+v,capture,x=>{x.arguments[2]=String(v);x.epoch_value=String(v);});
add("capture/stale-exact-token",capture,x=>x.epoch_value="5");
add("capture/high-bit-prior",capture,x=>{x.arguments[1]=String(1n<<63n);x.triad_words[2]=String(1n<<63n);});
add("capture/opposite-slot",capture,x=>{x.arguments[1]="1";x.arguments[3]=String(t1-160n);x.triad_words=[String(t0-160n),"0","1"];x.capture_input.request_words[4]="0";});
add("capture/dirty-output",capture,x=>x.capture_input.output_words[30]="73");
add("capture/output-alias-epoch",capture,x=>{x.arguments[5]=String(e);x.capture_input.output_words[0]="3";});
for(const [label,index]of [["q",4],["out",5]])for(const v of [t0-16384n,t0,t1-16384n,t1,1n,L])add("capture/full-stack-and-shape/"+label+"/"+v,capture,x=>x.arguments[index]=String(v));
add("capture/raw-mismatch",capture,x=>x.capture_input.raw_words[19]=String(BigInt(x.capture_input.raw_words[19])^1n));
for(const phase of ["before_reserve","after_reserve","before_marker_guard","before_initial_release"])add("init/interference/epoch/"+phase,init,x=>x.perturbations=[{phase,region:"epoch",value:"8"}],"interference");
add("init/interference/owner",init,x=>x.perturbations=[{phase:"after_reserve",region:"triad",index:2,value:"1"}],"interference");
for(let i=1;i<10;i++)add("init/interference/payload-"+i,init,x=>x.perturbations=[{phase:"before_put_"+i,region:"registration",index:i,value:"77"}],"interference");
add("init/interference/magic",init,x=>x.perturbations=[{phase:"before_magic",region:"registration",index:0,value:"77"}],"interference");
add("step/interference/advance",step,x=>x.perturbations=[{phase:"before_exchange",region:"epoch",value:"4"}],"interference");
add("capture/interference/stale-before",capture,x=>x.perturbations=[{phase:"before_capture_guard",region:"epoch",value:"5"}],"interference");
add("capture/interference/stale-after",capture,x=>x.perturbations=[{phase:"after_capture_guard",region:"epoch",value:"5"}],"interference");
add("capture/noncooperative-old-owner",capture,x=>x.capture_input.perturbations=[{phase:"after_revalidate",address:String(c+16n),value:"1"}],"external_assumption_counterexample");
return{schema:"heptakernel.owner-registration-lease-finite-cases.v1",status:"PURE_REFERENCE_DATA_NOT_EXECUTED",parent_identity:I.identity(parent),retained_capture_origin:{id:kept.id,identity:I.identity(I.canonical(kept))},cases:cs,counts:{total:cs.length,initialize:cs.filter(c=>c.action==="initialize").length,step:cs.filter(c=>c.action==="step").length,capture:cs.filter(c=>c.action==="capture").length,stable:cs.filter(c=>c.kind==="stable").length,interference:cs.filter(c=>c.kind==="interference").length,external_assumption_counterexamples:cs.filter(c=>c.kind==="external_assumption_counterexample").length},scope:"All addresses, hardware-register values and external actor mutations are reference data, never physical provenance or observed execution."};
})