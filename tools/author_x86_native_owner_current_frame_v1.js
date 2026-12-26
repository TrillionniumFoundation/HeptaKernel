(function buildOwnerCurrentFrame(parent,I){
 "use strict";
 if(I.identity(parent).git_blob!=="f7b0e623f1bcf5caca6ec70c18674f7872d6ff70")throw Error("fixed repaired 27-function parent");
 const makeFunction=function makeFunction(){
 const L=[];
 const emit=(...s)=>L.push(...s), args="current:u64,top:u64,code_begin:u64,code_end:u64,task:u64";
 emit(`fn f27(${args}) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)`,`block start(${args})`,
 '  zero:u64 = const() {"value":0}','  one:u64 = const() {"value":1}','  limit:u64 = const() {"value":1073741824}',
 '  task_ok:bool = compare.le(task,one)','  begin_ok:bool = compare.gt(code_begin,zero)','  ordered:bool = compare.lt(code_begin,code_end)','  end_ok:bool = compare.le(code_end,limit)',
 '  a:bool = bool.and(task_ok,begin_ok)','  b:bool = bool.and(ordered,end_ok)','  valid:bool = bool.and(a,b)',
 '  branch valid geometry(current,top,code_begin,code_end,task) no()',
 `block geometry(${args})`,
 '  one:u64 = const() {"value":1}','  framed:u64 = call(current,top) {"function":"f9"}','  ok:bool = compare.eq(framed,one)',
 '  branch ok exact_address(current,top,code_begin,code_end,task) no()',
 `block exact_address(${args})`,
 '  extent:u64 = const() {"value":160}','  expected:u64 = int.sub.wrap(top,extent)','  exact:bool = compare.eq(current,expected)',
 '  branch exact rip(current,top,code_begin,code_end,task) no()',
 `block rip(${args})`,
 '  offset:u64 = const() {"value":120}','  value:u64 = call(current,offset) {"function":"f7"}',
 '  lower:bool = compare.ge(value,code_begin)','  upper:bool = compare.lt(value,code_end)','  ok:bool = bool.and(lower,upper)',
 '  branch ok saved_rsp(current,top,task) no()',
 'block saved_rsp(current:u64,top:u64,task:u64)',
 '  offset:u64 = const() {"value":144}','  value:u64 = call(current,offset) {"function":"f7"}','  ok:bool = compare.eq(value,top)',
 '  branch ok saved_cs(current,task) no()');
 for(const [bn,offset,want,next] of [["saved_cs",128,24,"saved_ss"],["saved_ss",152,16,"saved_if"]]){
  emit(`block ${bn}(current:u64,task:u64)`,`  offset:u64 = const() {"value":${offset}}`,`  expected:u64 = const() {"value":${want}}`,'  value:u64 = call(current,offset) {"function":"f7"}','  ok:bool = compare.eq(value,expected)',`  branch ok ${next}(current,task) no()`);
 }
 emit('block saved_if(current:u64,task:u64)','  offset:u64 = const() {"value":136}','  mask:u64 = const() {"value":512}',
 '  value:u64 = call(current,offset) {"function":"f7"}','  saved:u64 = bit.and(value,mask)','  ok:bool = compare.eq(saved,mask)',
 '  branch ok task_base(current,task) no()',
 'block task_base(current:u64,task:u64)','  zero:u64 = const() {"value":0}','  base0:u64 = const() {"value":1048577}','  base1:u64 = const() {"value":2097153}',
 '  first:bool = compare.eq(task,zero)','  branch first gpr0(current,base0) gpr0(current,base1)');
 for(let j=0;j<15;j++){
  emit(`block gpr${j}(current:u64,expected:u64)`,`  offset:u64 = const() {"value":${112-8*j}}`,
   '  value:u64 = call(current,offset) {"function":"f7"}','  ok:bool = compare.eq(value,expected)');
  if(j<14)emit('  step:u64 = const() {"value":273}','  next:u64 = int.add.wrap(expected,step)',`  branch ok gpr${j+1}(current,next) no()`);
  else emit('  branch ok yes() no()');
 }
 emit('block yes()','  one:u64 = const() {"value":1}','  ret(one)','block no()','  zero:u64 = const() {"value":0}','  ret(zero)','end');
 return L.join("\n")+"\n";
};
 const oldExports="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22,f25,f26)",newExports=oldExports.slice(0,-1)+",f27)";
 if(parent.split("\n")[1]!==oldExports||!parent.endsWith("\n"))throw Error("parent shape");
 const edits=[{offset:parent.indexOf(oldExports),before:oldExports,after:newExports},{offset:parent.length,before:"",after:"\n"+makeFunction()}];
 let source=parent;
 for(const e of [...edits].reverse()){if(source.slice(e.offset,e.offset+e.before.length)!==e.before)throw Error("forward span");source=source.slice(0,e.offset)+e.after+source.slice(e.offset+e.before.length);}
 let restored=source,shift=0,positions=[];
 for(const e of edits){positions.push({...e,child_offset:e.offset+shift});shift+=e.after.length-e.before.length;}
 for(const e of [...positions].reverse()){if(restored.slice(e.child_offset,e.child_offset+e.after.length)!==e.after)throw Error("inverse span");restored=restored.slice(0,e.child_offset)+e.before+restored.slice(e.child_offset+e.after.length);}
 if(restored!==parent)throw Error("complete inverse");
 const parentFns=[...parent.matchAll(/^fn (f\d+)\([\s\S]*?^end\n/gm)];
 for(const m of parentFns)if(!source.includes(m[0]))throw Error("retained "+m[1]);
 if(parentFns.length!==27)throw Error("parent function count");
 return {source,inverse:{schema:"heptakernel.owner-current-frame-full-inverse.v1",parent:I.identity(parent),child:I.identity(source),edits,retained_parent_functions:parentFns.map(m=>({name:m[1],identity:I.identity(m[0])})),parent_block_split_already_applied:true,scope:"Complete immutable source transformation; no compiler, HIA, VM or native execution."}};
})
