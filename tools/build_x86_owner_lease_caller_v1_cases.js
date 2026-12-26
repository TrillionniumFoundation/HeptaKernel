(function buildOwnerLeaseCallerCases(abi){
"use strict";
const U=(1n<<64n)-1n,S=abi.source_layout.bss_relative.symbols;
const copy=x=>JSON.parse(JSON.stringify(x)),cases=[];
function base(b=2097152n){const p=n=>String(b+BigInt(S[n])),t0=BigInt(p("task0_stack_top")),t1=BigInt(p("task1_stack_top"));return{
 id:"",classification:"cooperative fresh first handoff",bss_base:String(b),registration_address:p("owner_registration"),
 registration_words:["3544411269800087368","1",p("owner_epoch"),p("active_task"),p("task0_frame"),p("task1_frame"),"0","1",String(t0),String(t1)],
 triad_words:["0",String(t1-160n),"0"],current_frame:String(t0-160n),
 phase:"1",expected_free:"2",epoch:"2",last_status:"2",registration_valid:true,
 hardware:{rflags:"2",msr:"4276094976",apic_id:"0",isr:"131072",lvt:"131153"},
 kernel_frame_checks_pass:true,guard_words:[0x31415926n,0x27182818n,0x16180339n,0x14142135n].map(String),
 eoi_status:"0",eoi_cleared:true,external_changes:[],mutation_perturbations:[],terminal_outcome:"NOT_OBSERVED",next_callback:false
};}
function add(id,change,expected){const x=base();x.id=id;change(x);cases.push({input:x,expected});}
const ok={phase:"3",f25_status:"0",returned:true,own_publication:true,epoch:"3"};
add("fresh-one-handoff",()=>{},ok);
for(const b of [1048576n,1052672n,1572864n,3145728n,3670016n,4096000n]){
 const x=base(b);x.id="translation-"+String(b);cases.push({input:x,expected:ok});
}
for(const value of ["MATHEMATICAL_IRET","MATHEMATICAL_TERMINAL_TRAP"]){add("pending-does-not-prove-"+value,x=>x.terminal_outcome=value,ok);}
add("next-callback-quarantines",x=>x.next_callback=true,{...ok,phase:"4"});
for(const v of [0n,2n,3n,4n,U])add("phase-"+v,x=>{x.phase=String(v);x.classification="state refusal";},{phase:"4",f25_status:null,returned:false,own_publication:false,epoch:"2",no_acquire:true});
for(const v of [0n,1n,3n,4n,U-2n,U-1n,U])add("free-latch-"+v,x=>{x.expected_free=String(v);x.classification="state refusal";},{phase:"4",f25_status:null,returned:false,own_publication:false,epoch:"2",no_acquire:true});
for(const v of [0n,1n,3n,4n,U-2n,U-1n,U])add("actual-epoch-"+v,x=>{x.epoch=String(v);x.classification="exact CAS refusal; no reset";},{phase:"4",f25_status:null,returned:false,own_publication:false,epoch:String(v)});
add("registration-refuses",x=>{x.registration_valid=false;x.classification="f21 registration precondition failure";},{phase:"4",f25_status:null,returned:false,own_publication:false,epoch:"2"});
for(const [name,field,value] of [["IF","rflags","514"],["APICmode","msr","0"],["CPU","apic_id","16777216"],["ISR","isr","0"],["masked","lvt","196689"]])
 add("hardware-"+name,x=>{x.hardware[field]=value;x.classification="hardware predicate refusal";},{phase:"4",f25_status:null,returned:false,own_publication:false,epoch:"2"});
add("kernel-frame-predicate-fails",x=>x.kernel_frame_checks_pass=false,{phase:"4",f25_status:null,returned:false,own_publication:false,epoch:"3"});
for(let j=0;j<4;j++)add("private-guard-"+j,x=>x.guard_words[j]="0",{phase:"4",f25_status:"0",returned:false,own_publication:true,epoch:"3"});
for(const v of ["1","6","18446744073709551615"])add("EOI-status-"+v,x=>x.eoi_status=v,{phase:"4",f25_status:"0",returned:false,own_publication:true,epoch:"3",last_status:"0",eoi_status:v,eoi_status_written:true});
add("EOI-ISR-remains",x=>x.eoi_cleared=false,{phase:"4",f25_status:"0",returned:false,own_publication:true,epoch:"3"});
for(const [id,change] of [["current+8",x=>x.current_frame=String(BigInt(x.current_frame)+8n)],["current0",x=>x.current_frame="0"],["selected+8",x=>x.triad_words[1]=String(BigInt(x.triad_words[1])+8n)],["selected0",x=>x.triad_words[1]="0"]])
 add(id,x=>{change(x);x.classification="counterfactual corrupted pointer snapshot";},{phase:"4",f25_status:"6",returned:false,own_publication:false,epoch:"3"});
for(const [id,stage,region,index,value,expect] of [
 ["owner-before-select","before_select","triad",2,"1",null],
 ["owner-before-mutate","before_mutate","triad",2,"1","9"],
 ["epoch-before-mutate","before_mutate","epoch",null,"4","9"],
 ["epoch-after-mutate","after_mutate","epoch",null,"4","0"],
 ["epoch-after-EOI","after_eoi","epoch",null,"4","0"]
])add(id,x=>{x.classification="uncooperating external change";x.external_changes=[{stage,region,index,value}];},{phase:"4",f25_status:expect,returned:false,own_publication:expect==="0",epoch:region==="epoch"?"4":"3"});
for(const [id,phase,region,index,value,status,pub,ret] of [
 ["take-fails-undo","before_take_cas","triad",1,"0","9",false,false],
 ["owner-externally-published","before_publish_owner","triad",2,"1","13",false,false],
 ["owner-postcheck-disagrees","before_committed_owner","triad",2,"2","14",true,false],
 ["lost-after-park","before_take_token","epoch",null,"4","13",false,false],
 ["lost-after-publish","before_committed_token","epoch",null,"4","14",true,false],
 ["uncooperating-owner-after-sample","before_committed_source","triad",2,"2","0",true,true],
 ["uncooperating-source-after-sample","before_committed_target","triad",0,"0","0",true,true]
])add(id,x=>{x.classification=ret?"explicit external counterexample, not a protocol guarantee":"partial/external disturbance";x.mutation_perturbations=[{phase,region,index,value}];},{phase:ret?"3":"4",f25_status:status,returned:ret,own_publication:pub,epoch:region==="epoch"?"4":"3"});
for(const prior of [U-2n,U-1n,U]){
 add("full-generation-"+prior,x=>{
  x.classification="external full-u64 boundary snapshot; not a proven fresh-boot history";
  const src=Number(prior&1n),dst=1-src;
  x.triad_words=["0","0",String(prior)];
  x.current_frame=String(BigInt(x.registration_words[8+src])-160n);
  x.triad_words[dst]=String(BigInt(x.registration_words[8+dst])-160n);
 },prior===U?{phase:"4",f25_status:null,returned:false,own_publication:false,epoch:"3"}:prior===U-1n?{phase:"4",f25_status:"6",returned:false,own_publication:false,epoch:"3"}:ok);
}
return{schema:"heptakernel.owner-lease-caller-cases.v1",status:"PURE_DATA_NOT_NATIVE_EXECUTION",subject:abi.source,case_count:cases.length,cases,scope:"Finite caller event-order fixtures. Concrete BSS translations are arithmetic samples, not observed runtime addresses. Some explicit invalid/external snapshots are deliberately not reachable under the cooperative fresh-boot preconditions."};
})
