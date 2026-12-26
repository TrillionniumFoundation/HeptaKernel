(function buildOwnerLeasedMutation(parent,I){
"use strict";
if(I.identity(parent).git_blob!=="cbf9493201e48f6e390097bbd1f1c2ea8514b888")throw Error("frozen registration parent");
const oldExports="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22)",newExports="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22,f25)";
if(parent.split("\n")[1]!==oldExports||!parent.endsWith("end\n"))throw Error("parent boundaries");
const block=(n,a,l,t)=>"block "+n+"("+a+")\n"+l.map(v=>"  "+v).join("\n")+"\n  "+t+"\n";
const A="r:u64,prior:u64,held:u64,current:u64,selected:u64",av="r,prior,held,current,selected";
const S="e:u64,o:u64,prior:u64,held:u64,s0:u64,s1:u64,current:u64,selected:u64,t0:u64,t1:u64",sv="e,o,prior,held,s0,s1,current,selected,t0,t1";
const T="e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,st:u64,dst:u64,selected:u64,dt:u64",tv="e,o,prior,held,src,current,st,dst,selected,dt";
const P="e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,dst:u64",pv="e,o,prior,held,src,current,dst";
const R="e:u64,held:u64,src:u64,current:u64,st:u64,cause:u64",rv="e,held,src,current,st,cause";
const token=(a,b)=>['_ = x86.fence.mfence()','observed:u64 = x86.atomic.cmpxchg64(e,held,held)','exact:bool = compare.eq(observed,held)'];
let body=block("start",A,[
'three:u64 = const() {"value":3}','one:u64 = const() {"value":1}','last:u64 = const() {"value":18446744073709551613}',
'prior_ok:bool = compare.le(prior,last)','held_lo:bool = compare.ge(held,three)','held_hi:bool = compare.le(held,last)',
'parity:u64 = bit.and(held,one)','odd:bool = compare.eq(parity,one)','a:bool = bool.and(prior_ok,held_lo)','b:bool = bool.and(held_hi,odd)','valid:bool = bool.and(a,b)'
],"branch valid registration("+av+") reject()");
body+=block("registration",A,['one:u64 = const() {"value":1}','registered:u64 = call(r) {"function":"f20"}','ok:bool = compare.eq(registered,one)'],"branch ok quiet("+av+") reject()");
body+=block("quiet",A,['one:u64 = const() {"value":1}','live:u64 = call() {"function":"f23"}','ok:bool = compare.eq(live,one)'],"branch ok fields("+av+") reject()");
body+=block("fields",A,[
'off_e:u64 = const() {"value":16}','off_o:u64 = const() {"value":24}','off_s0:u64 = const() {"value":32}','off_s1:u64 = const() {"value":40}','off_t0:u64 = const() {"value":64}','off_t1:u64 = const() {"value":72}',
'e:u64 = call(r,off_e) {"function":"f7"}','o:u64 = call(r,off_o) {"function":"f7"}','s0:u64 = call(r,off_s0) {"function":"f7"}','s1:u64 = call(r,off_s1) {"function":"f7"}','t0:u64 = call(r,off_t0) {"function":"f7"}','t1:u64 = call(r,off_t1) {"function":"f7"}'
],"jump initial_token("+sv+")");
body+=block("initial_token",S,token(),"branch exact select_cell("+sv+") stale()");
body+=block("select_cell",S,[
'chosen:u64 = call(o,prior,s0,s1) {"function":"f4"}','one:u64 = const() {"value":1}','zero:u64 = const() {"value":0}',
'parity:u64 = bit.and(prior,one)','even:bool = compare.eq(parity,zero)'
],"branch even geometry(e,o,prior,held,s0,current,t0,s1,selected,t1,chosen) geometry(e,o,prior,held,s1,current,t1,s0,selected,t0,chosen)");
body+=block("geometry",T+",chosen:u64",[
'one:u64 = const() {"value":1}','source_ok:u64 = call(current,st) {"function":"f9"}','target_ok:u64 = call(selected,dt) {"function":"f9"}',
'a:bool = compare.eq(source_ok,one)','b:bool = compare.eq(target_ok,one)','valid:bool = bool.and(a,b)'
],"branch valid selected_cell("+tv+",chosen) reject()");
body+=block("selected_cell",T+",chosen:u64",['matches:bool = compare.eq(chosen,dst)'],"branch matches snapshot("+tv+") stale()");
body+=block("snapshot",T,[
'zero:u64 = const() {"value":0}','active:u64 = x86.atomic.cmpxchg64(src,zero,zero)','parked:u64 = x86.atomic.cmpxchg64(dst,zero,zero)',
'empty:bool = compare.eq(active,zero)','same:bool = compare.eq(parked,selected)','ok:bool = bool.and(empty,same)'
],"branch ok park_token("+tv+") stale()");
body+=block("park_token",T,token(),"branch exact park("+tv+") stale()");
body+=block("park",T,[
'span:u64 = const() {"value":16376}','lo:u64 = int.sub.wrap(st,span)','cause:u64 = call(src,current,lo,st) {"function":"f0"}',
'zero:u64 = const() {"value":0}','ok:bool = compare.eq(cause,zero)'
],"branch ok take_token("+tv+") refusal(cause)");
body+=block("take_token",T,token(),"branch exact take("+tv+") partial()");
body+=block("take",T,[
'span:u64 = const() {"value":16376}','lo:u64 = int.sub.wrap(dt,span)','cause:u64 = call(dst,selected,lo,dt) {"function":"f1"}',
'zero:u64 = const() {"value":0}','ok:bool = compare.eq(cause,zero)'
],"branch ok publish_token("+pv+") rollback_token("+rv+")");
body+=block("rollback_token",R,token(),"branch exact rollback("+rv+") partial()");
body+=block("rollback",R,[
'span:u64 = const() {"value":16376}','lo:u64 = int.sub.wrap(st,span)','undo:u64 = call(src,current,lo,st) {"function":"f1"}',
'zero:u64 = const() {"value":0}','ok:bool = compare.eq(undo,zero)'
],"branch ok rollback_final(e,held,cause) partial()");
body+=block("rollback_final","e:u64,held:u64,cause:u64",token(),"branch exact refusal(cause) partial()");
body+=block("publish_token",P,token(),"branch exact publish("+pv+") partial()");
body+=block("publish",P,[
'cause:u64 = call(o,prior,src,current,dst) {"function":"f3"}','zero:u64 = const() {"value":0}','ok:bool = compare.eq(cause,zero)'
],"branch ok committed_token("+pv+") partial()");
body+=block("committed_token",P,token(),"branch exact committed_state("+pv+") committed_failure()");
body+=block("committed_state",P,[
'one:u64 = const() {"value":1}','zero:u64 = const() {"value":0}','next:u64 = int.add.wrap(prior,one)',
'owner_seen:u64 = x86.atomic.cmpxchg64(o,next,next)','source_seen:u64 = x86.atomic.cmpxchg64(src,current,current)','target_seen:u64 = x86.atomic.cmpxchg64(dst,zero,zero)',
'a:bool = compare.eq(owner_seen,next)','b:bool = compare.eq(source_seen,current)','c:bool = compare.eq(target_seen,zero)','ab:bool = bool.and(a,b)','ok:bool = bool.and(ab,c)'
],"branch ok committed_final(e,held) committed_failure()");
body+=block("committed_final","e:u64,held:u64",token(),"branch exact done() committed_failure()");
body+=block("refusal","cause:u64",[],"ret(cause)");
for(const [name,value]of [["done",0],["reject",6],["stale",9],["partial",13],["committed_failure",14]])body+=block(name,"",['status:u64 = const() {"value":'+value+'}'],"ret(status)");
const appended="fn f25("+A+") -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\n"+body+"end\n";
const edits=[{offset:parent.indexOf(oldExports),before:oldExports,after:newExports},{offset:parent.length,before:"",after:appended}];
let source=parent;for(const e of [...edits].reverse()){if(source.slice(e.offset,e.offset+e.before.length)!==e.before)throw Error("forward span");source=source.slice(0,e.offset)+e.after+source.slice(e.offset+e.before.length);}
let back=source,delta=0;const rev=edits.map(e=>{const x={...e,candidate_offset:e.offset+delta};delta+=e.after.length-e.before.length;return x;});
for(const e of [...rev].reverse()){if(back.slice(e.candidate_offset,e.candidate_offset+e.after.length)!==e.after)throw Error("reverse span");back=back.slice(0,e.candidate_offset)+e.before+back.slice(e.candidate_offset+e.after.length);}
if(back!==parent)throw Error("whole parent inverse");
return{source,inverse:{schema:"heptakernel.owner-leased-mutation-whole-parent-inverse.v1",parent:I.identity(parent),candidate:I.identity(source),edits},new_function:I.identity(appended),status:"UNEXECUTED_SOURCE_CANDIDATE",preserved_parent_functions:25,default_changed:false};
})
