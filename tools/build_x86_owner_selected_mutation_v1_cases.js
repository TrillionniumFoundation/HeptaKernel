(function buildOwnerSelectedMutationCases(parentCasesText,stable,I){
"use strict";
if(I.identity(parentCasesText).git_blob!=="65250147f364da82d1db58160c3ffe6100c9622d")throw Error("actual complete f25 cases");
const parent=JSON.parse(parentCasesText),cases=[],clone=x=>JSON.parse(JSON.stringify(x)),MAX=(1n<<64n)-1n;
function clean(x){const y=clone(x);delete y.expected;delete y.id;delete y.classification;return y;}
for(let ordinal=0;ordinal<parent.cases.length;ordinal++){
 const old=parent.cases[ordinal],x=clean(old);x.arguments=x.arguments.slice(0,4);
 const origin={parent_ordinal:ordinal,parent_id:old.id,removed_selected_argument:old.arguments[4],complete_parent_input:I.identity(I.canonical(clean(old)))};
 let expected;
 if(old.classification==="stable")expected=stable(x);
 else{expected=clone(old.expected);delete expected.status_u64;expected.returned_frame_u64=old.expected.status_u64==="0"?old.arguments[4]:"0";expected.internal_cause_u64=old.expected.status_u64;}
 cases.push({id:"parent:"+old.id,classification:old.classification,origin,...x,expected});
}
function base(prior=0n,held=3n){
 const source=Number(prior&1n),target=1-source,tops=[1048576n,2097152n],T=["0","0",String(prior)];T[target]=String(tops[target]-160n);
 return{arguments:["65536",String(prior),String(held),String(tops[source]-160n)],registration_words:["3544411269800087368","1","65664","65808","65792","65800","0","1",...tops.map(String)],epoch_value:String(held),triad_words:T,hardware:{rflags:"2",msr:"4276094976",apic_id:"0",isr:"131072",lvt:"131153"},perturbations:[]};
}
function addStable(id,x){cases.push({id,classification:"stable-new",...x,expected:stable(x)});}
for(const p of [0n,1n]){
 const x=base(p),target=1-Number(p&1n),top=BigInt(x.registration_words[8+target]),last=top-160n;
 const values=[0n,1n,8n,16n,top-16384n,top-16376n,top-16368n,last,top-152n,top-144n,top,(1n<<32n)+last,(1n<<63n)+last,MAX];
 values.forEach((v,j)=>{const y=clone(x);y.triad_words[target]=String(v);addStable("selected-word:p"+p+":v"+j,y);});
}
for(const [j,p]of [0n,1n,2n,4294967295n,4294967296n,9223372036854775807n,9223372036854775808n,MAX-3n,MAX-2n,MAX-1n,MAX].entries())
 addStable("full-generation:"+j,base(p,j%2?MAX-2n:3n));
for(const [j,h]of [0n,1n,2n,3n,4n,5n,MAX-3n,MAX-2n,MAX-1n,MAX].entries())addStable("exact-held:"+j,base(0n,h));
const S="2096992",ALT="2096976",CUR="1048416",HIGH=String((1n<<32n)+BigInt(S)),ZERO="0";
const ep=(phase,value)=>({phase,region:"epoch",value}),tri=(phase,index,value)=>({phase,region:"triad",index,value}),hw=(phase,field,value)=>({phase,region:"hardware",field,value});
function add(id,hooks,{ret="0",epoch="3",tuple=["0",S,"0"],selected=S,changed=0,published=false,outside=0,classification="selection-interference"}={}){
 const x=base();x.perturbations=hooks;cases.push({id,classification,...x,expected:{returned_frame_u64:ret,selected_frame_observed:selected,registration_words:x.registration_words,epoch_value:epoch,triad_words:tuple,publication_by_call:published,changed_value_CAS:changed,own_writes_outside_observed_held:outside}});
}
add("new:read-token-lost",[ep("before_read_token","5")],{epoch:"5",selected:null});
add("new:actual-target-zero",[tri("before_read_selected",1,"0")],{tuple:["0","0","0"],selected:"0"});
add("new:actual-target-high-word",[tri("before_read_selected",1,HIGH)],{tuple:["0",HIGH,"0"],selected:HIGH});
add("new:actual-target-valid-alternative",[tri("before_read_selected",1,ALT)],{ret:ALT,tuple:[CUR,"0","1"],selected:ALT,changed:3,published:true});
add("new:target-differs-at-snapshot",[tri("before_snapshot_target",1,ALT)],{tuple:["0",ALT,"0"]});
add("new:token-read-gap",[ep("before_read_selected","5")],{epoch:"5",classification:"external-counterexample-new"});
add("new:token-read-gap-zero",[ep("before_read_selected","5"),tri("before_read_selected",1,"0")],{epoch:"5",tuple:["0","0","0"],selected:"0",classification:"external-counterexample-new"});
add("new:selected-must-not-be-rereplaced",[tri("before_read_selected",1,ALT),tri("before_snapshot_target",1,S)],{selected:ALT});
add("new:active-busy-before-selected-read",[tri("before_read_selected",0,CUR)],{tuple:[CUR,S,"0"]});
add("new:old-select-refuses-no-frame-read",[hw("before_select_hardware","isr","0")],{selected:null});
add("new:owner-races-after-cell-selection",[tri("before_read_token",2,"2")],{tuple:[CUR,"0","2"],changed:2});
add("new:owner-after-own-sample",[tri("before_committed_source",2,"2")],{ret:S,tuple:[CUR,"0","2"],changed:3,published:true,classification:"external-counterexample-new"});
add("new:source-after-own-sample",[tri("before_committed_target",0,"0")],{ret:S,tuple:["0","0","1"],changed:3,published:true,classification:"external-counterexample-new"});
add("new:return-original-not-current-slot",[tri("after_committed_final",1,ALT)],{ret:S,tuple:[CUR,ALT,"1"],changed:3,published:true,classification:"external-counterexample-new"});
add("new:forbidden-epoch-reset-before-park",[ep("before_read_selected","5"),ep("before_park_token","3")],{ret:S,tuple:[CUR,"0","1"],changed:3,published:true,classification:"external-counterexample-new"});
add("new:target-cleared-before-snapshot",[tri("before_snapshot_active",1,"0")],{tuple:["0","0","0"]});
add("new:full-owner-not-low32",[tri("before_select_owner",2,"4294967296")],{tuple:["0",S,"4294967296"],selected:null});
if(cases.length!==380||new Set(cases.map(x=>x.id)).size!==380)throw Error("finite case accounting");
const counts={total:cases.length,retained_parent_inputs:314,stable_parent:281,new_stable:49,new_selection_events:17};
for(const c of cases){const f=c.expected.returned_frame_u64==="0"?"zero_returns":"frame_returns";counts[f]=(counts[f]||0)+1;counts[c.classification]=(counts[c.classification]||0)+1;}
return{schema:"heptakernel.owner-selected-mutation-finite-cases.v1",status:"PURE_SPECIFICATION_DATA_NOT_SUBJECT_EXECUTION",entry:"f26",physical_argument_words:4,parent:I.identity(parentCasesText),counts,cases,scope:"All 314 complete parent inputs are retained with only the removed selected argument recorded in origin. Stable expected outputs are independently recomputed from the actual selected slot; the 33 parent interference expectations are preserved and public returns projected from parent success. Seventeen new selection-stage outcomes are explicit whole-tuple expectations. Every u64 carrier is a canonical decimal string."};
})
