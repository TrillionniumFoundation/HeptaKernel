(function buildAggregateRangeConformance(parent,I){
 const data=JSON.parse(parent),R=data.runtime_cases.map(x=>JSON.parse(JSON.stringify(x))),P=data.parse_refusals.map(x=>JSON.parse(JSON.stringify(x))),adapt=[];
 for(const x of P){if(x.id==="source-over-byte-bound"){adapt.push({id:x.id,old_source:x.source,new_source:x.source+" ".repeat(65536)});x.source+=" ".repeat(65536);}if(x.id==="source-over-line-bound"){adapt.push({id:x.id,old_source:x.source,new_source:x.source+"\n".repeat(3072)});x.source+="\n".repeat(3072);}}
 const H="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(probe)\n";
 const c=(n,v,t="usize")=>`${n}:${t} = const() {"value":${typeof v==="bigint"?String(v):JSON.stringify(v)}}`;
 const fn=(params,result,effects,lines)=>H+`fn probe(${params}) -> (${result}) effects(${effects}) entry(start)\nblock start(${params})\n`+lines.map(x=>"  "+x+"\n").join("")+"end\n";
 const contract=(params,result,effects)=>({exports:["probe"],functions:[{name:"probe",parameters:params?params.split(",").map(x=>x.split(":")[1]):[],result,effects:effects?effects.split(","):[]}]});
 const backing=(arr,mutable)=>({hex:arr.map(x=>x.toString(16).padStart(2,"0")).join(""),mutable});
 const baseA=[0xa1,0xa2,0x10,0x20,0x30,0x40,0x50,0xd1];
 const region=(backing,offset,length,readonly)=>({backing,offset,length,readonly});
 const args=n=>Array.from({length:n},(_,i)=>({region:i}));
 const zeroDelta=()=>({blocks:0,calls:0,instructions:0,internal_calls:0,loads:0,loans_ended:0,loans_started:0,returns:0,stores:0});
 function good(id,params,result,effects,lines,backings,regions,events,value,{loans=0,after,parents,intervals}={}){
  const row={id,source:fn(params,result,effects,lines),contract:contract(params,result,effects),backings,regions,arguments:args(regions.length),
   expected:{return:{type:result,value:typeof value==="boolean"?value:String(value)},instructions:lines.length,blocks:1,frames:1,loans,memory_events:events,stores:events.filter(x=>x[0]==="store").map(x=>x.slice(1))}};
  if(after)row.expected_backings=after;
  if(parents)row.expected.loan_parent_ids=parents;
  if(intervals)row.expected.loan_intervals=intervals;
  R.push(row);return row;
 }
 function bad(id,params,result,effects,lines,backings,regions,error,delta,{after,fuel,block_fuel}={}){
  const row={id,source:fn(params,result,effects,lines),contract:contract(params,result,effects),backings,regions,arguments:args(regions.length),expected:{error,delta:{...zeroDelta(),...delta}}};
  if(after)row.expected_backings=after;if(fuel!==undefined)row.fuel=fuel;if(block_fuel!==undefined)row.block_fuel=block_fuel;R.push(row);return row;
 }
 const A=[backing(baseA,true)],AR=[region(0,2,5,true)],AM=[region(0,2,5,false)];
 let lines=[c("o",1),c("n",3),"v:readbuf = borrow.read_range(a,o,n)",c("at",2),"b:u8 = buffer.load(v,at)","_ = loan.end(v)",'z:u64 = int.cast(b) {"mode":"wrap"}',"ret(z)"];
 good("range/root-relative-offset","a:readbuf","u64","read,trap",lines,A,AR,[["load",0,3,64]],64,{loans:1,parents:[null],intervals:[[0,1,3]]});
 lines=[c("o",1),c("n",4),"v:readbuf = borrow.read_range(a,o,n)",c("p",1),c("m",2),"q:readbuf = borrow.read_range(v,p,m)",c("at",0),"b:u8 = buffer.load(q,at)","_ = loan.end(q)","_ = loan.end(v)",'z:u64 = int.cast(b) {"mode":"wrap"}',"ret(z)"];
 good("range/nested-offsets-preserve-root","a:readbuf","u64","read,trap",lines,A,AR,[["load",0,2,48]],48,{loans:2,parents:[null,1],intervals:[[0,1,4],[0,2,2]]});
 lines=[c("o",1),c("n",3),"v:readbuf = borrow.read_range(a,o,n)",c("p",2),c("m",2),"q:readbuf = borrow.read_range(a,p,m)",c("at",0),"b:u8 = buffer.load(v,at)","d:u8 = buffer.load(q,at)","len:usize = buffer.len(a)","_ = loan.end(q)","_ = loan.end(v)","_ = buffer.store(a,at,b)","ret(len)"];
 const afterA=baseA.slice();afterA[2]=32;
 good("range/readonly-siblings-parent-metadata-and-resume","a:mutbuf","usize","read,write,trap",lines,A,AM,[["load",0,1,32],["load",0,2,48],["store",0,0,32]],5,{loans:2,parents:[null,null],intervals:[[0,1,3],[0,2,2]],after:[backing(afterA,true).hex]});
 const emptyLines=(o,n)=>[c("o",o),c("n",n),"v:readbuf = borrow.read_range(a,o,n)","len:usize = buffer.len(v)","_ = loan.end(v)","ret(len)"];
 good("range/exact-end-zero","a:readbuf","usize","trap",emptyLines(5,0),A,AR,[],0,{loans:1,parents:[null],intervals:[[0,5,0]]});
 good("range/empty-parent-zero","a:readbuf","usize","trap",emptyLines(0,0),A,[region(0,2,0,true)],[],0,{loans:1,parents:[null],intervals:[[0,0,0]]});
 for(const [id,o,n] of [["beyond-end-zero",6,0],["offset-u64-max",18446744073709551615n,0],["count-u64-max",0,18446744073709551615n],["nonempty-past-end",4,2]]){
  bad("range/"+id,"a:readbuf","usize","trap",emptyLines(o,n),A,AR,"complete checked range bounds",{calls:1,blocks:1,instructions:3});
 }
 lines=[c("o",5),c("n",0),"v:readbuf = borrow.read_range(a,o,n)",c("at",0),"b:u8 = buffer.load(v,at)","_ = loan.end(v)",'z:u64 = int.cast(b) {"mode":"wrap"}',"ret(z)"];
 bad("range/empty-child-load-no-access","a:readbuf","u64","read,trap",lines,A,AR,"checked byte load",{calls:1,blocks:1,instructions:5,loans_started:1});
 lines=[c("o",1),c("n",2),"v:readbuf = borrow.read_range(a,o,n)",c("p",2),c("m",1),"q:readbuf = borrow.read_range(v,p,m)","len:usize = buffer.len(q)","_ = loan.end(q)","_ = loan.end(v)","ret(len)"];
 bad("range/nested-bounds-use-child-extent","a:readbuf","usize","trap",lines,A,AR,"complete checked range bounds",{calls:1,blocks:1,instructions:6,loans_started:1});
 const copyLines=(d,s,n)=>[c("d",d),c("s",s),c("n",n),"_ = buffer.copy_range(dst,src,d,s,n)",c("z",0,"u64"),"ret(z)"];
 const CB=[backing([0xc0,0x70,0x71,0x72,0x73,0xcf],true),backing([0xb0,0x11,0x22,0x33,0x44,0xbf],true)];
 const CR=[region(0,1,4,false),region(1,1,4,true)];
 const ce=n=>Array.from({length:n},(_,i)=>[["load",1,i,0x11*(i+1)],["store",0,i,0x11*(i+1)]]).flat();
 good("copy/full-exact-end","dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(0,0,4),CB,CR,ce(4),0,{after:["c011223344cf",CB[1].hex]});
 good("copy/zero-exact-end","dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(4,4,0),CB,CR,[],0);
 good("copy/two-empty-roots","dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(0,0,0),CB,[region(0,1,0,false),region(1,1,0,true)],[],0);
 for(const [id,d,s,n]of[["bad-destination-zero",5,4,0],["bad-source-zero",4,5,0],["destination-short",1,0,4],["source-short",0,1,4],["size-u64-max",0,0,18446744073709551615n]]){
  bad("copy/"+id,"dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(d,s,n),CB,CR,"complete checked range bounds",{calls:1,blocks:1,instructions:4});
 }
 const shared=[backing([0xa0,0x10,0x20,0x30,0x40,0x50,0x60,0xa1],true)];
 bad("copy/overlap-refused-before-call","dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(0,0,4),shared,[region(0,1,4,false),region(0,2,4,true)],"runtime exclusive roots overlap",{});
 bad("copy/readonly-destination-before-call","dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(0,0,4),CB,[region(0,1,4,true),region(1,1,4,true)],"mutable public backing permission",{});
 good("copy/disjoint-regions-shared-backing","dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(0,0,3),shared,[region(0,1,3,false),region(0,4,3,true)],[["load",1,0,64],["store",0,0,64],["load",1,1,80],["store",0,1,80],["load",1,2,96],["store",0,2,96]],0,{after:["a0405060405060a1"]});
 lines=[c("o",1),c("n",3),"v:readbuf = borrow.read_range(src,o,n)",c("at",0),"_ = buffer.copy_range(dst,v,at,at,n)","_ = loan.end(v)",c("z",0,"u64"),"ret(z)"];
 good("copy/from-readonly-subview","dst:mutbuf,src:readbuf","u64","read,write,trap",lines,CB,[region(0,1,3,false),region(1,1,4,true)],[["load",1,1,34],["store",0,0,34],["load",1,2,51],["store",0,1,51],["load",1,3,68],["store",0,2,68]],0,{loans:1,parents:[null],intervals:[[1,1,3]],after:["c022334473cf",CB[1].hex]});
 bad("copy/fuel-after-complete-copy","dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(0,0,4),CB,CR,"transitive instruction fuel",{calls:1,blocks:1,instructions:5,loads:4,stores:4},{fuel:4,after:["c011223344cf",CB[1].hex]});
 lines=[c("at",0),c("byte",77,"u8"),"_ = buffer.store(dst,at,byte)",c("bad",5),c("n",1),"_ = buffer.copy_range(dst,src,bad,at,n)",c("z",0,"u64"),"ret(z)"];
 bad("copy/failed-range-preserves-prior-store","dst:mutbuf,src:readbuf","u64","read,write,trap",lines,CB,CR,"complete checked range bounds",{calls:1,blocks:1,instructions:6,stores:1},{after:["c04d717273cf",CB[1].hex]});
 const fillLines=(at,n)=>[c("at",at),c("n",n),c("byte",165,"u8"),"_ = buffer.fill_range(dst,at,n,byte)",c("z",0,"u64"),"ret(z)"];
 good("fill/full-exact-end","dst:mutbuf","u64","write,trap",fillLines(0,4),[CB[0]],[CR[0]],[0,1,2,3].map(i=>["store",0,i,165]),0,{after:["c0a5a5a5a5cf"]});
 good("fill/zero-exact-end","dst:mutbuf","u64","write,trap",fillLines(4,0),[CB[0]],[CR[0]],[],0);
 for(const[id,at,n]of[["beyond-end-zero",5,0],["end-nonzero",4,1],["count-u64-max",0,18446744073709551615n]]){
  bad("fill/"+id,"dst:mutbuf","u64","write,trap",fillLines(at,n),[CB[0]],[CR[0]],"complete checked range bounds",{calls:1,blocks:1,instructions:4});
 }
 bad("fill/readonly-root-refused-before-call","dst:mutbuf","u64","write,trap",fillLines(0,4),[CB[0]],[region(0,1,4,true)],"mutable public backing permission",{});
 bad("fill/fuel-after-full-byte-effects","dst:mutbuf","u64","write,trap",fillLines(0,4),[CB[0]],[CR[0]],"transitive instruction fuel",{calls:1,blocks:1,instructions:5,stores:4},{fuel:4,after:["c0a5a5a5a5cf"]});
 lines=[c("zero",0,"u64"),c("one",1,"u64"),"last:u64 = int.sub.wrap(zero,one)","yes:bool = compare.ge(last,one)","v:u64 = select(yes,last,zero)","ret(v)"];
 good("scalar/u64-sub-ge-select-no-rounding","","u64","",lines,[],[],[],18446744073709551615n);
 lines=[c("zero",0,"u32"),c("one",1,"u32"),"last:u32 = int.sub.wrap(zero,one)","ret(last)"];
 good("scalar/u32-sub-wrap","","u32","",lines,[],[],[],4294967295n);
 function reject(id,params,result,effects,lines,error){P.push({id,source:fn(params,result,effects,lines),contract:contract(params,result,effects),expected_error:error});}
 const baseBorrow=[c("o",0),c("n",1),"v:readbuf = borrow.read_range(a,o,n)","len:usize = buffer.len(v)","_ = loan.end(v)","ret(len)"];
 reject("range/missing-trap-effect","a:readbuf","usize","",baseBorrow,"range reborrow requires trap effect");
 reject("range/wrong-offset-width","a:readbuf","usize","trap",baseBorrow.map(x=>x===c("o",0)?c("o",0,"u64"):x),"typed readonly range reborrow");
 reject("range/wrong-size-width","a:readbuf","usize","trap",baseBorrow.map(x=>x===c("n",1)?c("n",1,"u64"):x),"typed readonly range reborrow");
 reject("range/annotated-borrow-refused","a:readbuf","usize","trap",baseBorrow.map(x=>x.startsWith("v:")?x+' {"value":0}':x),"typed readonly range reborrow");
 reject("range/mutable-result-not-supported","a:mutbuf","usize","trap",baseBorrow.map(x=>x.replace("v:readbuf","v:mutbuf")),"typed readonly range reborrow");
 reject("range/read-root-child-cannot-store","a:readbuf","u64","read,write,trap",[...baseBorrow.slice(0,3),c("byte",1,"u8"),"_ = buffer.store(v,o,byte)","_ = loan.end(v)",c("z",0,"u64"),"ret(z)"],"typed byte store");
 reject("range/parent-load-suspended","a:readbuf","u64","read,trap",[...baseBorrow.slice(0,3),"b:u8 = buffer.load(a,o)","_ = loan.end(v)",'z:u64 = int.cast(b) {"mode":"wrap"}',"ret(z)"],"parent suspended");
 reject("range/parent-fill-suspended","a:mutbuf","u64","read,write,trap",[...baseBorrow.slice(0,3),c("byte",1,"u8"),"_ = buffer.fill_range(a,o,n,byte)","_ = loan.end(v)",c("z",0,"u64"),"ret(z)"],"parent suspended");
 reject("range/parent-copy-suspended","a:mutbuf,b:readbuf","u64","read,write,trap",[...baseBorrow.slice(0,3),"_ = buffer.copy_range(a,b,o,o,n)","_ = loan.end(v)",c("z",0,"u64"),"ret(z)"],"parent suspended");
 reject("range/double-end","a:readbuf","usize","trap",[...baseBorrow.slice(0,5),"_ = loan.end(v)","ret(len)"],"live view operand");
 reject("range/live-child-return","a:readbuf","usize","trap",baseBorrow.filter(x=>x!=="_ = loan.end(v)"),"all derived loans end");
 reject("copy/source-mutbuf-needs-read-borrow","dst:mutbuf,src:mutbuf","u64","read,write,trap",copyLines(0,0,1),"typed distinct-root range copy");
 reject("copy/read-destination-refused","dst:readbuf,src:readbuf","u64","read,write,trap",copyLines(0,0,1),"typed distinct-root range copy");
 reject("copy/missing-read-effect","dst:mutbuf,src:readbuf","u64","write,trap",copyLines(0,0,1),"typed distinct-root range copy");
 reject("copy/non-usize-size","dst:mutbuf,src:readbuf","u64","read,write,trap",copyLines(0,0,1).map(x=>x===c("n",1)?c("n",1,"u64"):x),"typed distinct-root range copy");
 reject("fill/readonly-target","dst:readbuf","u64","write,trap",fillLines(0,1),"typed range fill");
 reject("fill/non-u8-byte","dst:mutbuf","u64","write,trap",fillLines(0,1).map(x=>x===c("byte",165,"u8")?c("byte",165,"u64"):x),"typed range fill");
 reject("fill/missing-trap","dst:mutbuf","u64","write",fillLines(0,1),"range write effects");
 reject("select/condition-must-be-bool","","u64","",[c("x",1,"u64"),"v:u64 = select(x,x,x)","ret(v)"],"typed scalar selection");
 reject("select/branches-same-width","","u64","",[c("yes",true,"bool"),c("x",1,"u64"),c("y",1,"u32"),"v:u64 = select(yes,x,y)","ret(v)"],"typed scalar selection");
 reject("compare/ge-boolean-order-refused","","bool","",[c("x",true,"bool"),"v:bool = compare.ge(x,x)","ret(v)"],"same-width comparison");
 return{schema:"heptakernel.task-aggregate-source-conformance.v1",status:"PLANNED_NOT_EXECUTED",subject_or_vm_executed:false,
 budgets:{instruction_fuel:65536,block_fuel:8192,frames:4,block_lines:64,physical_parameters:16,component_bytes:131072,component_lines:4096},
 provenance:{parent_identity:I.identity(parent),parent_runtime_rows_retained:37,parent_parser_rows:42,inventory_only_source_adaptations:adapt.map(x=>({id:x.id,parent:I.identity(x.old_source),candidate:I.identity(x.new_source)})),old_parent_unchanged:true,new_cases:"Independent operation-level data, not execution of the subject or new VM."},
 counts:{runtime_cases:R.length,parse_refusals:P.length,total:R.length+P.length},runtime_cases:R,parse_refusals:P};
})
