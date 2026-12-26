(function buildOwnerSelectedCallerCases(f26CasesText,I){
"use strict";
if(I.identity(f26CasesText).git_blob!=="141527c173856fcb1c10224031c843b0553ff970")throw Error("frozen HIA case parent");
const source=JSON.parse(f26CasesText),MAX=(1n<<64n)-1n,base=2097152n;
const reg=base+66104n,epoch=base+66200n,cells=[base+65880n,base+65888n],tops=[base+49296n,base+65696n],R=[3544411269800087368n,1n,epoch,cells[0]+16n,...cells,0n,1n,...tops].map(String);
const current=tops[0]-160n,selected=tops[1]-160n,guards=["826366246","655894552","370672441","336863541"],clone=x=>JSON.parse(JSON.stringify(x));
const translation=new Map([["1048416",String(current)],["1048400",String(current-16n)],["2096992",String(selected)],["2096976",String(selected-16n)],["4297064288",String(selected+(1n<<32n))]]);
function tr(x){return translation.get(x)||x;}
function baseInput(id,prior=0n){
 const src=Number(prior&1n),dst=1-src,T=["0","0",String(prior)];T[dst]=String(tops[dst]-160n);
 return{id,phase:"2",last_result:"3",previous_eoi_status:"0",actual_slot_cells:cells.map(String),guard_words:guards.slice(),eoi_status:"0",isr_after_eoi:"0",external_changes:[],selection_input:{arguments:[String(reg),String(prior),"3",String(tops[src]-160n)],registration_words:R.slice(),epoch_value:"3",triad_words:T,hardware:{rflags:"2",msr:"4276094976",apic_id:"0",isr:"131072",lvt:"131153"},perturbations:[]}};
}
function expectedFor(x,m){
 const ret=m.returned_frame_u64;let phase="4",returned=null,eoiWritten=false,eoi=x.previous_eoi_status,failure="2",E=m.epoch_value;
 let guardGood=x.guard_words.join(",")===guards.join(",");
 if(ret!=="0"){
  for(const h of x.external_changes.filter(h=>h.stage==="after_f26")){if(h.region==="epoch")E=h.value;else if(h.region==="guard"&&h.value!==guards[h.index])guardGood=false;}
  if(guardGood&&E===x.selection_input.arguments[2]){
   phase="3";eoiWritten=true;eoi=x.eoi_status;failure=null;
   if(eoi!=="0"||(BigInt(x.isr_after_eoi)&131072n)!==0n){phase="4";failure="3";}
   else{for(const h of x.external_changes.filter(h=>h.stage==="after_eoi"))if(h.region==="epoch")E=h.value;if(E!==x.selection_input.arguments[2]){phase="4";failure="3";}else returned=ret;}
  }
 }
 return{phase,failure_phase:failure,epoch:E,held:x.selection_input.arguments[2],prior:x.selection_input.arguments[1],selected_cell:x.actual_slot_cells[1-Number(BigInt(x.selection_input.arguments[1])&1n)],selected_frame:ret,last_result:ret,eoi_status:eoi,eoi_status_written:eoiWritten,callback_returned_frame:returned,triad:m.triad_words,lease_release_events:0,retry_events:0};
}
const cases=[];
function add(input,m,origin){cases.push({input,expected:expectedFor(input,m),expected_f26:{returned_frame_u64:m.returned_frame_u64,epoch_value:m.epoch_value,triad_words:m.triad_words,publication_by_call:m.publication_by_call},origin});}
for(const old of source.cases.filter(c=>!c.classification.startsWith("stable"))){
 const x=baseInput("translated:"+old.id);x.selection_input.perturbations=old.perturbations.map(h=>({...h,value:tr(h.value)}));
 const m=clone(old.expected);m.returned_frame_u64=tr(m.returned_frame_u64);m.triad_words=m.triad_words.map(tr);add(x,m,{f26_case_id:old.id,translation:"Only concrete source/destination frame values are translated to the unchanged conditional .bss layout. These remain finite event cases, not observed physical events."});
}
for(const p of [0n,1n,4294967296n,MAX-2n,MAX-1n]){
 const x=baseInput("stable-generation:"+p,p),src=Number(p&1n),dst=1-src,ok=p<=MAX-2n,after=x.selection_input.triad_words.slice();if(ok){after[src]=x.selection_input.arguments[3];after[dst]="0";after[2]=String(p+1n);}
 add(x,{returned_frame_u64:ok?String(tops[dst]-160n):"0",epoch_value:"3",triad_words:after,publication_by_call:ok},{independent:"Stable three-cell tuple with exact f26 no-wrap boundary."});
}
const success={returned_frame_u64:String(selected),epoch_value:"3",triad_words:[String(current),"0","1"],publication_by_call:true};
for(const v of ["1","6",String(MAX)]){const x=baseInput("EOI:"+v);x.eoi_status=v;add(x,success,{independent:"EOI return is stored separately; last_result remains the physical f26 result."});}
for(let j=0;j<4;j++){const x=baseInput("guard-after-f26:"+j);x.external_changes=[{stage:"after_f26",region:"guard",index:j,value:"0"}];add(x,success,{independent:"Successful HIA publication precedes caller guard refusal."});}
for(const stage of ["after_f26","after_eoi"]){const x=baseInput("epoch:"+stage);x.external_changes=[{stage,region:"epoch",value:"5"}];add(x,success,{independent:"No retry/release after loss of exact held token."});}
{const x=baseInput("EOI:ISR-still-set");x.isr_after_eoi="131072";add(x,success,{independent:"A zero EOI return does not bypass the independent ISR check."});}
if(cases.length!==65||new Set(cases.map(c=>c.input.id)).size!==65)throw Error("finite count");
return{schema:"heptakernel.owner-selected-caller-suffix-cases.v1",status:"PURE_DATA_UNEXECUTED",conditional_bss_base:String(base),layout:{registration:String(reg),epoch:String(epoch),slot_cells:cells.map(String),stack_tops:tops.map(String),bss_bytes:66280},case_count:65,cases,scope:"Conditional capture_checked suffix tests. Unchanged prefix acceptance and genuine IRQ origin are not claimed for every adversarial input. Stable linked addresses are a finite arithmetic premise, not fabricated observed runtime addresses. No HIA/native/VM execution."};
})
