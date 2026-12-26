(function buildOwnerCaptureCases(parent,I){
  "use strict";
  const P=typeof parent==="string"?JSON.parse(parent):parent,rows=[],U=(1n<<64n)-1n;
  const words=hex=>{const a=[];for(let at=0;at<hex.length;at+=16){let n=0n;for(let j=0;j<8;j++)n|=BigInt("0x"+hex.slice(at+2*j,at+2*j+2))<<BigInt(8*j);a.push(String(n));}return a;};
  const clone=x=>JSON.parse(JSON.stringify(x)),hardware={msr:"4276094976",apic_id:"0",isr:"131072",lvt:"131153"};
  for(const c of P.cases.filter(x=>x.expected.kind==="OWNER_HANDOFF_PLAN")){
    const B=words(P.images[c.input.binding_image].hex),Q=words(c.expected.output_hex),active=Number(BigInt(B[2])&1n);
    rows.push({id:"retained/"+c.id,origin:{kind:"frozen-logical-plan-reference",case:c.id,binding_image:c.input.binding_image,logical_plan_return:c.expected.return_u64,old_binding_hex:P.images[c.input.binding_image].hex},arguments:["939524096",B[2],B[4],B[11+active],"939528192","939532288"],registration:["3544411269800087368","1","939536384",B[6],B[7],B[8],B[9],B[10],B[13],B[14]],owner_value:B[2],epoch_value:B[4],slot_values:[B[15],B[16]],request_words:Q,raw_words:Q.slice(18),output_words:Array(78).fill("0"),hardware:clone(hardware),perturbations:[],classification:"stable-reference-data"});
  }
  const base=clone(rows[0]);base.origin={kind:"derived-capture-boundary",parent_case:rows[0].id};
  function add(id,change,classification="stable-reference-data"){const c=clone(base);c.id=id;c.classification=classification;change(c);rows.push(c);}
  const B0=words(P.images[P.cases.find(c=>c.expected.kind==="OWNER_HANDOFF_PLAN").input.binding_image].hex),frame0=B0[11],frame1=B0[12];
  function generation(c,v){const p=BigInt(v),a=Number(p&1n),t=1-a;c.arguments[1]=String(p);c.owner_value=String(p);c.arguments[3]=a?frame1:frame0;c.slot_values=a?[frame0,"0"]:["0",frame1];c.request_words[4]=c.registration[6+t];}
  for(const p of [0n,1n,2n,(1n<<53n)+1n,U-2n,U-1n,U])add("generation/"+p,c=>generation(c,p));
  for(const e of [0n,1n,(1n<<53n)+17n,U])add("epoch/"+e,c=>{c.arguments[2]=String(e);c.epoch_value=String(e);});
  for(const [name,v]of [["msr","0"],["apic_id","16777216"],["isr","0"],["lvt","0"]])add("hardware/"+name,c=>{c.hardware[name]=v;});
  for(const i of [0,3,4,5])for(const [label,v]of [["zero","0"],["unaligned",String(BigInt(base.arguments[i])+1n)],["ceiling","1073741824"],["u64-max",String(U)]])add("pointer/"+i+"/"+label,c=>{c.arguments[i]=v;});
  for(const [j,v,label]of [[0,"0","magic"],[1,"2","version"],[2,"0","epoch-cell-null"],[3,"1073741824","owner-high"],[4,"1","slot0-unaligned"],[5,"1073741824","slot1-high"],[6,base.registration[7],"logical-duplicate"],[7,"18446744073709551615","logical-wide"],[8,"16376","top0-too-small"],[8,"1048577","top0-unaligned"],[9,"1073741832","top1-high"],[9,base.registration[8],"windows-overlap"]])add("registration/"+label,c=>{c.registration[j]=v;});
  add("ownership/stale-owner",c=>{c.owner_value=String(BigInt(c.owner_value)+1n);});
  add("ownership/stale-epoch",c=>{c.epoch_value=String(BigInt(c.epoch_value)+1n);});
  add("ownership/active-busy",c=>{c.slot_values[Number(BigInt(c.arguments[1])&1n)]="16";});
  add("ownership/target-empty",c=>{c.slot_values[1-Number(BigInt(c.arguments[1])&1n)]="0";});
  add("ownership/target-eight-not-sixteen",c=>{const t=1-Number(BigInt(c.arguments[1])&1n);c.slot_values[t]=String(BigInt(c.slot_values[t])-8n);});
  add("ownership/target-outside-window",c=>{c.slot_values[1-Number(BigInt(c.arguments[1])&1n)]="16";});
  for(const [j,v,label]of [[0,"0","magic"],[1,"2","version"],[4,"2","logical-target"],[4,"4294967296","logical-high"],[16,"1","reserved0"],[17,"1","reserved1"]])add("request/"+label,c=>{c.request_words[j]=v;});
  for(let i=0;i<20;i++)add("raw/first-mismatch-"+i,c=>{c.raw_words[i]=String(BigInt(c.raw_words[i])^1n);c.first_mismatch_word=i;});
  for(const i of [0,1,57,77])add("output/not-empty-"+i,c=>{c.output_words[i]="1";});
  add("separation/output-is-request",c=>{c.arguments[5]=c.arguments[4];});
  add("separation/owner-is-slot0",c=>{c.registration[3]=c.registration[4];c.owner_value=c.slot_values[0];});
  add("separation/epoch-is-slot0",c=>{c.registration[2]=c.registration[4];c.epoch_value=c.slot_values[0];});
  add("separation/request-in-stack",c=>{c.arguments[4]=String(BigInt(c.registration[8])-4096n);});
  for(const [label,phase,which]of [["owner-late","before_revalidate","owner"],["epoch-late","before_revalidate","epoch"],["target-late","before_revalidate","target"],["owner-after-publication-check","after_revalidate","owner"],["frame-after-publication-check","after_revalidate","frame"]]){
    add("interleaving/"+label,c=>{const t=1-Number(BigInt(c.arguments[1])&1n),at=which==="owner"?c.registration[3]:which==="epoch"?c.registration[2]:which==="target"?c.registration[4+t]:c.slot_values[t];const v=which==="owner"?BigInt(c.owner_value)+1n:which==="epoch"?BigInt(c.epoch_value)+1n:which==="target"?0n:BigInt(c.raw_words[0])^1n;c.perturbations=[{phase,address:at,value:String(v)}];c.interleaving_expectation=phase==="after_revalidate"?"PUBLISH_POSSIBLE_EXTERNAL_EXCLUSION_REQUIRED":"NO_VALID_PUBLICATION";},phase==="after_revalidate"?"external-assumption-counterexample":"late-state-change-negative");
  }
  add("interleaving/output-race",c=>{c.perturbations=[{phase:"after_fields",address:String(BigInt(c.arguments[5])+160n),value:"1"}];c.interleaving_expectation="NO_VALID_PUBLICATION";},"private-output-race-negative");
  add("interleaving/publication-race",c=>{c.perturbations=[{phase:"before_publish",address:c.arguments[5],value:"1"}];c.interleaving_expectation="NO_VALID_PUBLICATION";},"private-output-race-negative");
  return {schema:"heptakernel.owner-binding-capture-finite-cases.v1",status:"PURE_REFERENCE_DATA_NOT_EXECUTED",original_plan_cases_identity:I.identity(typeof parent==="string"?parent:I.canonical(parent)),cases:rows,counts:{cases:rows.length,retained_plan_successes:71,stable:rows.filter(c=>!c.perturbations.length).length,late_or_output_races:rows.filter(c=>c.perturbations.length&&c.classification!=="external-assumption-counterexample").length,external_assumption_counterexamples:2},scope:"Memory values and hardware-register values here are mathematical inputs, never evidence that real memory, IRQ ownership, quiescence or resource provenance exists."};
})
