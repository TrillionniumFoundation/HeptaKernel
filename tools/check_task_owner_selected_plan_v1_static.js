(function reviewOwnerSelectedPlan(T,I){
const PINS={
  "abi": {
    "bytes": 16191,
    "git_blob": "777e2ebde728dbf5ac8c202004c4c65090555d00",
    "mode": 420,
    "sha256": "0d09ad3a93dbc91e50a920508ed1326a9ac65512319e2d026037a2eeceb28cc6"
  },
  "aggregate_reference": {
    "bytes": 8665,
    "git_blob": "72a7eb80f7aac59ca153696d33bd0ea8d43f5908",
    "mode": 420,
    "sha256": "b501809875f217f7e96c2a6584488e79d27bea5b3907f6da806730ea8c6f8a95"
  },
  "case_builder": {
    "bytes": 7484,
    "git_blob": "fa9783e2a3f758cc2cc985f515f7bb41ebce0678",
    "mode": 420,
    "sha256": "bf9e4e6a4edb84ad9f5f92c20f331ad82ed3658888b325d7b3f8a60502621b0a"
  },
  "cases": {
    "bytes": 1375202,
    "git_blob": "ce01b45adefa8fa152535238cdde83d8309fc822",
    "mode": 420,
    "sha256": "28e27ff6c2d278d8b0efb0d3b319dacba5f7d34443b9b1ebf23100580a042e47"
  },
  "constructor_reference": {
    "bytes": 1924,
    "git_blob": "2d49ce997018d1e461e60db9487f9c82967cbce5",
    "mode": 420,
    "sha256": "806268d96a03212ef7da0bd8d9eff705ef984db1d57df4c49977291b6cfe3f34"
  },
  "dispatch": {
    "bytes": 16548,
    "git_blob": "12d96b77abf8df12e00cde4ab5b653dda228024f",
    "mode": 420,
    "sha256": "79eec0bc89d6a3b2371d81ba6f9f4400f9df658ebb3863c24024771172183194"
  },
  "dispatch_fixture": {
    "bytes": 38083,
    "git_blob": "e0186c31a62bdd4698a7b7db7b11160d94a7f8d4",
    "mode": 420,
    "sha256": "38a26b6ca414752178a4d03ed2dc9ac6c7a832b87577b4ddfbd13fd2788fcd26"
  },
  "dispatch_test": {
    "bytes": 17705,
    "git_blob": "601f81ccb19e5516617312efaae2ba6eaca1a3a5",
    "mode": 420,
    "sha256": "ae6f37abbf75717f6336b61c43b0696a55709702e0446c77fc017d0a52cc1f65"
  },
  "documentation": {
    "bytes": 8422,
    "git_blob": "d7ef123c5152c837ee4ff8f5d8dd5ba2d554a0b6",
    "mode": 420,
    "sha256": "108d13844f73ef7caab3ea45b799447b83981cf12311ca88be2edb6f7b1cd9ac"
  },
  "gate_reference": {
    "bytes": 2138,
    "git_blob": "156d241e0758708570532c0d52c8dd8be43fa130",
    "mode": 420,
    "sha256": "12c17cec8d46be5939286285a061fc9281a5aeaeb7ae509b69c6c5677bcaa58c"
  },
  "generator": {
    "bytes": 8317,
    "git_blob": "d51e1449cbf26d901a2d5c3efaf595b47c5f3f21",
    "mode": 420,
    "sha256": "79cfa41fc37612037ccb25992b42a098f41f9ad1b8d20bb9fdcf24442006bb9a"
  },
  "hia": {
    "bytes": 129820,
    "git_blob": "6f56daa113db592d98b91c9c7f231cd2f74d6fdb",
    "mode": 420,
    "sha256": "79e76a22eed19a51afc67d8ee67410c0f78aad9a910a8296151df681d2c3bf7d"
  },
  "inverse": {
    "bytes": 21104,
    "git_blob": "088d744086ada939550fdae6a9587419e097bd7f",
    "mode": 420,
    "sha256": "4ed588e7ff53475294ea29f6635eb745d1a9eabc8bf5049a68b539ddffff7c05"
  },
  "irq_abi": {
    "bytes": 7002,
    "git_blob": "633054e9fafea0ea6bc1c56e60c117e7200d4236",
    "mode": 420,
    "sha256": "aab6c22aad3d029c6438af1bac54eecb2d87d8c1ea7452b886ddf9c5510fcb99"
  },
  "parent_abi": {
    "bytes": 15673,
    "git_blob": "1bac4a7c0e20aabefb6f2e66455aad3df3e09287",
    "mode": 420,
    "sha256": "e5db40ce2e1d0d92e5a24a6a7680dc1e01d4258f9275ac1d8203e2f9f81f50da"
  },
  "parent_fixture": {
    "bytes": 654558,
    "git_blob": "a9fc6b8e7ccf3e49fb8667f44c4e15ac1a8e9b47",
    "mode": 420,
    "sha256": "514242ef35fdffb98e4c620479b01a0f12cd145e11948dc08b5aad5fc0c64481"
  },
  "parent_hia": {
    "bytes": 111094,
    "git_blob": "280cc334348f6279c33cddbe338ddf4642fb3f21",
    "mode": 420,
    "sha256": "ebadc77d12f48c51f4156cdb53ec05a17d2e0047042a3338432af51dd3c0b50b"
  },
  "reference": {
    "bytes": 4070,
    "git_blob": "a9773a15fd7a90aef248cde6524cbde16568daa6",
    "mode": 420,
    "sha256": "7511726f5f1c57df02dcf5a33f80b50108a0e7789f7bad7946a27d84a28921f4"
  },
  "shape_checker": {
    "bytes": 7430,
    "git_blob": "845e89f24324e2e9e5dd8af522ea85824ac9dd11",
    "mode": 420,
    "sha256": "5e4627429a4e3455add146b9c85b614210768d79f0c89ff8ea595ba3b8e4a092"
  },
  "shape_expected": {
    "bytes": 119048,
    "git_blob": "64549e46ec212c1efe428880b1414a5e03dacccf",
    "mode": 420,
    "sha256": "0e7ad249c32f846a4cd7b62200ffe57720240e49337fa3dc1181d36aed26ace7"
  },
  "strict_top_diagnostic": {
    "bytes": 8784,
    "git_blob": "11dacae84c5c46e0a993e9475227968c883d243f",
    "mode": 420,
    "sha256": "5228cc7b4d1cf902b9f5863189e68ec2b76572e4413e07171b64b877d2439924"
  },
  "strict_top_inverse": {
    "bytes": 2716,
    "git_blob": "750e84891c3c4b1934a5d4eba411abdff799f057",
    "mode": 420,
    "sha256": "56e3d26ef36c2df88d82c0fb4312cdbb5d43a83de37b7a0d2608d7d5a9bac658"
  },
  "tls_resource_abi": {
    "bytes": 51137,
    "git_blob": "ef880ecfc24d5f181bbecab24ca5519a31e3ee6b",
    "mode": 420,
    "sha256": "872091a6d0f49a6adff5a172bba22ac0d5e67f128ea518ca04f5074ada605a3c"
  }
}
;

"use strict";
const checks=[];const ck=(name,ok)=>{if(!ok)throw Error(name);checks.push({name,ok:true});},same=(a,b)=>I.canonical(a)===I.canonical(b);
ck("exact input role set",same(Object.keys(T).sort(),Object.keys(PINS).sort()));
for(const role of Object.keys(PINS).sort())ck("complete input identity "+role,same(I.identity(T[role]),PINS[role]));
const gen=eval(T.generator)(T.parent_hia,I);ck("whole generated HIA",gen.source===T.hia);
const inv=JSON.parse(T.inverse);ck("parent inverse identity",same(inv.parent,I.identity(T.parent_hia)));ck("child inverse identity",same(inv.child,I.identity(T.hia)));ck("two complete edits",inv.edits.length===2);
let forward=T.parent_hia;for(const e of [...inv.edits].sort((a,b)=>b.position-a.position)){ck("forward original span "+e.label,forward.slice(e.position,e.position+e.old.length)===e.old);forward=forward.slice(0,e.position)+e.new+forward.slice(e.position+e.old.length);}
ck("complete forward reconstruction",forward===T.hia);
let reverse=T.hia;for(const e of [...inv.edits].sort((a,b)=>b.child_position-a.child_position)){ck("inverse candidate span "+e.label,reverse.slice(e.child_position,e.child_position+e.new.length)===e.new);reverse=reverse.slice(0,e.child_position)+e.old+reverse.slice(e.child_position+e.new.length);}
ck("complete parent reconstruction",reverse===T.parent_hia);
function units(text){const starts=[...text.matchAll(/^fn (\w+)\(/gm)];return Object.fromEntries(starts.map((x,i)=>[x[1],text.slice(x.index,i+1<starts.length?starts[i+1].index:text.length).trimEnd()]));}
const p=units(T.parent_hia),q=units(T.hia);ck("22 parent functions",Object.keys(p).length===22);ck("26 child functions",Object.keys(q).length===26);for(const n of Object.keys(p))ck("complete retained function "+n,p[n]===q[n]);
ck("new exact four names",same(Object.keys(q).filter(x=>!(x in p)).sort(),["osp_window","osp_geometry","osp_request_match","native_task_owner_selected_plan_v1"].sort()));
const sr=eval(T.shape_checker)(T.hia,I);ck("whole2285 structure result",I.canonical(sr)===T.shape_expected);
for(const name of Object.keys(q).filter(x=>!(x in p))){
 const unit=q[name],bs=[...unit.matchAll(/^block (\w+)\(/gm)],edges={};
 for(let i=0;i<bs.length;i++){
  const n=bs[i][1],text=unit.slice(bs[i].index,i+1<bs.length?bs[i+1].index:unit.length);
  const br=/^\s+branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)$/m.exec(text);edges[n]=br?[br[1],br[2]]:[];
 }
 function dfs(n,active=[]){ck(name+" block target "+n,n in edges);ck(name+" acyclic path "+[...active,n].join("/"),!active.includes(n));for(const d of edges[n])dfs(d,[...active,n]);}
 dfs("start");
 for(const m of unit.matchAll(/^\s+\w+:(u64|usize|u8|u32) = const\(\) \{"value":(\d+)\}$/gm)){const width={u64:64,usize:64,u8:8,u32:32}[m[1]];ck(name+" literal width "+m[2],BigInt(m[2])<(1n<<BigInt(width)));}
 ck(name+" no privileged op",!/\b(?:mmio|x86|atomic|ioport|thread|process|syscall)\./.test(unit));
}
ck("loan exact proper close before construction",q.native_task_owner_selected_plan_v1.indexOf("loan.end(")<q.native_task_owner_selected_plan_v1.indexOf('"function":"native_task_aggregate_selected_request_v1"'));
ck("new functions have no direct store",Object.keys(q).filter(x=>!(x in p)).every(n=>!/\bbuffer\.(?:store|fill_range|copy_range)\(/.test(q[n])));
ck("constructor's writes are sole writes",sr.cost.stores===304);
const abi=JSON.parse(T.abi);ck("ABI pins HIA",same(abi.source_identity,I.identity(T.hia)));ck("ABI upper bound",same(abi.bounds.static_upper,sr.cost));ck("ABI three roots",same(abi.export.parameter_type_ids,[6,6,7])&&abi.export.physical_words===6);
ck("new planner and preserved gate standalone four frames",sr.shape.depths.native_task_owner_selected_plan_v1===4&&sr.shape.depths.native_task_aggregate_selected_frame_v1===4&&sr.shape.depths.native_task_aggregate_selected_request_v1===3);
ck("frozen original budgets unchanged",abi.bounds.instruction_fuel===65536&&abi.bounds.block_fuel===8192&&abi.bounds.active_frames===4&&abi.bounds.source_bytes_cap===131072&&abi.bounds.compiler_physical_parameter_cap===16);

const A=eval(T.aggregate_reference)(),S=eval(T.gate_reference)(A),C=eval(T.constructor_reference)(A,S),R=eval(T.reference)(A,S,C);
const fixture=JSON.parse(T.cases),built=eval(T.case_builder)(JSON.parse(T.parent_fixture),A,S,C,R,I);
ck("entire finite338-case input and expected result",I.canonical(built)===T.cases);
ck("exact finite counts",same(fixture.counts,{cases:338,ready:71,ordinary_refusals:262,argument_refusals:5,planned_returned_calls:333,planned_store_bytes:21584,raw_images:465}));
for(const[id,x]of Object.entries(fixture.images)){ck("image exact identity "+id,I.identity(x.hex).git_blob===id&&same(I.identity(x.hex),x.hex_text_identity));ck("image complete raw extent "+id,/^(?:[0-9a-f]{2})*$/.test(x.hex)&&x.hex.length===2*x.raw_bytes);}
const word=(b,o)=>{let n=0n;for(let i=0;i<8;i++)n|=BigInt(b[o+i])<<BigInt(8*i);return n;};
const complete=(b,o,n)=>Array.from(b.slice(o,o+n));
const tupleMap=[[16,16,16],[24,656,656],[32,24,24],[40,192,256],[48,200,264],[56,1080,1464],[64,1088,1472],[72,1744,1744],[88,1752,1760],[96,240,304],[104,1096,1480],[112,1104,1488],[120,1112,1496]];
const returned=[];let prefixMutants=0,frameMutants=0;
for(const row of fixture.cases){
 const a=R.raw(fixture.images[row.input.authority_image].hex),b=R.raw(fixture.images[row.input.binding_image].hex),o=R.raw(fixture.images[row.input.output_image].hex),v=R.run(a,b,o,row.input.layout);
 ck("whole finite model result "+row.id,same(v,row.expected));
 ck("physical fact never manufactured "+row.id,v.physical_transition_proved===false&&v.authority_unchanged&&v.binding_unchanged);
 if(row.id.startsWith("request/full-word-"))prefixMutants++;
 if(row.id.startsWith("request/frame-byte-"))frameMutants++;
 if(v.kind==="OWNER_HANDOFF_PLAN"){
  const result=R.raw(v.output_hex),selected=word(a,24),parent=selected===0n,fo=parent?320:480;
  const gen=word(b,16),target=1-Number(gen&1n),cell=word(b,56+8*target),frame=word(b,88+8*target);
  ck("successful exact sizes "+row.id,a.length===1960&&b.length===464&&result.length===304);
  ck("strict no-wrap old/new "+row.id,gen<=((1n<<64n)-3n)&&word(b,136)===gen+1n&&word(b,24)===gen);
  ck("binding namespace independent equality "+row.id,word(b,32)>0n&&word(b,32)===word(b,40));
  ck("independent f4 old parity cell mapping "+row.id,v.target_physical_slot===target&&v.slot_cell_u64===String(cell)&&v.return_u64===String(frame)&&word(a,24)===word(b,72+8*target));
  const frames=[word(b,88),word(b,96)],tops=[word(b,104),word(b,112)],cells=[word(b,48),word(b,56),word(b,64)],lo=tops.map(t=>t-16376n);
  ck("independent exact f2 window admission "+row.id,tops.every((t,i)=>t>16376n&&t<=(1n<<30n)&&t%8n===0n&&frames[i]%8n===0n&&frames[i]>=lo[i]&&frames[i]+160n<=t)&&(tops[0]<=lo[1]||tops[1]<=lo[0]));
  ck("independent exact f3/f4 cell admission "+row.id,cells.every(x=>x>0n&&x<(1n<<30n)&&x%8n===0n)&&new Set(cells.map(String)).size===3&&cells.every(x=>tops.every((t,i)=>x+8n<=lo[i]||x>=t)));
  ck("pretransfer active empty/target parked "+row.id,word(b,120+8*(1-target))===0n&&word(b,120+8*target)===frame);
  ck("request fixed words "+row.id,word(result,0)===3544425563450458440n&&word(result,8)===1n&&word(result,128)===0n&&word(result,136)===0n);
  for(const [q,p,c]of tupleMap)ck("independent identity word "+row.id+"/"+q,word(result,q)===word(a,parent?p:c));
  ck("logical frame separate from physical role "+row.id,word(result,80)===word(a,1744)+BigInt(fo)&&v.logical_frame_u64===String(word(result,80)));
  ck("full160 frame image exact "+row.id,same(complete(result,144,160),complete(a,fo,160)));
  ck("full304 equals binding request "+row.id,same(complete(result,0,304),complete(b,160,304))&&v.stores===304);
  returned.push({id:row.id,logical_frame:v.logical_frame_u64,physical_frame:v.return_u64,cell:v.slot_cell_u64,generation:v.prior_generation,next:v.next_generation,output_identity:I.identity(result)});
 }else ck("all refused full output unchanged "+row.id,v.stores===0&&v.output_hex===fixture.images[row.input.output_image].hex);
 if(row.input.layout?.backing_image){
  const backing=R.raw(fixture.images[row.input.layout.backing_image].hex);
  for(const[role,actual]of [["authority",a],["binding",b],["output",o]]){const span=row.input.layout[role];ck("actual shared backing bytes "+row.id+"/"+role,same(complete(backing,span.offset,span.length),Array.from(actual)));}
 }
}
ck("all18 word and160 frame mutations",prefixMutants===18&&frameMutants===160);
const row=id=>fixture.cases.find(x=>x.id===id);
ck("same-parity stale rejected",row("stale/same-parity").expected.return_u64===R.STALE);
ck("MAX-1 andMAX both exhausted",row("generation/successor-unconsumable").expected.return_u64===R.EXHAUSTED&&row("generation/max-exhausted").expected.return_u64===R.EXHAUSTED);
ck("strict real lower boundary",row("geometry/top-exact-span-refuses").expected.return_u64===R.SHAPE&&row("geometry/first-positive-window").expected.return_u64==="8");
ck("provenance negative boundary explicit",row("boundary/same-frame-bytes-different-physical-address-is-only-data").expected.kind==="OWNER_HANDOFF_PLAN"&&row("boundary/same-frame-bytes-different-physical-address-is-only-data").expected.physical_transition_proved===false);
const legacy=units(T.dispatch);
ck("real legacy f2 strict tops",legacy.f2.includes("s0:bool = compare.gt(srctop,span)")&&legacy.f2.includes("d0:bool = compare.gt(dsttop,span)"));
ck("real legacy f4 exact generation before parity",legacy.f4.includes("x86.atomic.cmpxchg64(po,pp,pp)")&&legacy.f4.indexOf("x86.atomic.cmpxchg64(po,pp,pp)")<legacy.f4.indexOf("branch even chosen_b(sb) chosen_a(sa)"));
for(const[a,b]of [["f0","hia_publish_frame"],["f1","hia_consume_frame"],["f2","hia_switch_frames"],["f3","hia_publish_owner"],["f4","hia_select_parked_slot"]])ck("actual separate object alias "+a,T.dispatch_test.includes('"'+a+"="+b+'"'));
const asm=T.dispatch_fixture,tx=asm.indexOf("txn_args:"),select=asm.indexOf("call hia_select_parked_slot",tx),load=asm.indexOf("movq (%rax),%r13",select),switch0=asm.indexOf("call hia_switch_frames",load),pub=asm.indexOf("call hia_publish_owner",switch0),ret=asm.indexOf("movq %r13,%rax",pub);
ck("actual owner order selector load switch publication cached-frame-return",tx>=0&&tx<select&&select<load&&load<switch0&&switch0<pub&&pub<ret);
ck("literal f4 EOI preserved separately",asm.slice(asm.indexOf("switch_eoi:")).includes("call f4"));
const tls=JSON.parse(T.tls_resource_abi),words=tls.original.full_abi.config.words;
ck("real syscall stack named168",words.some(x=>x[0]==="syscall_stack_top"&&x[1]===168));
ck("real IRQ stack named184",words.some(x=>x[0]==="irq_stack_top"&&x[1]===184));
ck("new physical tops not silently equated",abi.geometry.legacy_resources.includes("NOT parent/child")&&T.documentation.includes("syscall stack top"));
ck("default and physical owner remain absent",abi.consumer_boundary.default_runtime_integrated===false&&abi.consumer_boundary.physical_owner_producer_implemented===false&&abi.qualification.H_calls===0&&abi.qualification.main_writes===0);
ck("no fabricated physical qualification",abi.qualification.physical_transition_proved===false&&abi.real_owner_obligations.length===7);
const delta=JSON.parse(T.strict_top_inverse),diag=JSON.parse(T.strict_top_diagnostic);ck("old mismatch preserved",diag.witness.old_data_model.kind==="OWNER_HANDOFF_PLAN"&&diag.subject_execution===false);
let old=T.hia;for(const e of [...delta.edits].sort((a,b)=>b.child_position-a.child_position)){ck("correction span full new helper",old.slice(e.child_position,e.child_position+e.new.length)===e.new);old=old.slice(0,e.child_position)+e.old+old.slice(e.child_position+e.new.length);}
ck("complete unexecuted old draft inverse",same(I.identity(old),delta.parent));
return{schema:"heptakernel.task-owner-selected-plan-static-review.v1",status:"STATIC_REFERENCE_DATA_PASS_SUBJECT_UNEXECUTED",input_identities:PINS,generated_hia:I.identity(gen.source),whole_parent_inverse:true,all22_parent_functions_equal:true,shape:sr.shape,cost:sr.cost,shape_check_count:sr.checks.length,shape_result_identity:I.identity(I.canonical(sr)),finite_cases:fixture.counts,full_case_reconstruction_identity:I.identity(I.canonical(built)),successful_reference_rows:returned,checks,execution:{H:0,Python:0,VM:0,HIA:0,native:0,producer:0,main:0},limits:"These are complete source/text and mathematical data checks only. No physical mapping provenance, synchronization, park/take/CAS, frame-context installation or quiescence/reclamation is established."};

})