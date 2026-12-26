(function buildOwnerRegistrationLease(parent,I){
"use strict";
if(I.identity(parent).git_blob!=="7e45859998da3e1a2ae8106f4c6dc5a3f9cb71d0")throw Error("fixed capture parent");
const effect="privilege,atomic,read,write,trap",chunks=[];
function fn(name,args,blocks,pure=false){return "fn "+name+"("+args+") -> (u64) effects("+(pure?"trap":effect)+") entry(start)\n"+blocks+"end\n";}
function block(name,args,lines,term){return "block "+name+"("+args+")\n"+lines.map(x=>"  "+x).join("\n")+"\n  "+term+"\n";}
const a5="r:u64,e:u64,c:u64,t0:u64,t1:u64",av="r,e,c,t0,t1",no=block("no",[],['zero:u64 = const() {"value":0}'],"ret(zero)"),yes=block("yes",[],['one:u64 = const() {"value":1}'],"ret(one)");
let b=block("start",a5,[
'rn:u64 = const() {"value":80}','en:u64 = const() {"value":8}','cn:u64 = const() {"value":24}','one:u64 = const() {"value":1}',
'rs:u64 = call(r,rn) {"function":"f5"}','es:u64 = call(e,en) {"function":"f5"}','cs:u64 = call(c,cn) {"function":"f5"}',
'ra:bool = compare.eq(rs,one)','ea:bool = compare.eq(es,one)','ca:bool = compare.eq(cs,one)','re:bool = bool.and(ra,ea)','ok:bool = bool.and(re,ca)'
],"branch ok tops("+av+") no()");
b+=block("tops",a5,[
'zero:u64 = const() {"value":0}','mask:u64 = const() {"value":15}','span:u64 = const() {"value":16384}','limit:u64 = const() {"value":1073741816}',
'merged:u64 = bit.or(t0,t1)','bits:u64 = bit.and(merged,mask)','aligned:bool = compare.eq(bits,zero)',
'a0:bool = compare.gt(t0,span)','a1:bool = compare.le(t0,limit)','b0:bool = compare.gt(t1,span)','b1:bool = compare.le(t1,limit)',
'aa:bool = bool.and(a0,a1)','bb:bool = bool.and(b0,b1)','cc:bool = bool.and(aa,bb)','ok:bool = bool.and(cc,aligned)'
],"branch ok separate("+av+") no()");
const pairs=[["r","80","e","8"],["r","80","c","24"],["e","8","c","24"],["lo0","16392","lo1","16392"],["r","80","lo0","16392"],["r","80","lo1","16392"],["e","8","lo0","16392"],["e","8","lo1","16392"],["c","24","lo0","16392"],["c","24","lo1","16392"]];
let lines=['span:u64 = const() {"value":16384}','lo0:u64 = int.sub.wrap(t0,span)','lo1:u64 = int.sub.wrap(t1,span)','one:u64 = const() {"value":1}'];
for(let i=0;i<5;i++){const [a,n,d,m]=pairs[i];lines.push('an'+i+':u64 = const() {"value":'+n+'}','bn'+i+':u64 = const() {"value":'+m+'}','v'+i+':u64 = call('+a+',an'+i+','+d+',bn'+i+') {"function":"f6"}','ok'+i+':bool = compare.eq(v'+i+',one)');if(i)lines.push('all'+i+':bool = bool.and('+(i===1?"ok0":"all"+(i-1))+',ok'+i+')');}
b+=block("separate",a5,lines,"branch all4 remaining("+av+",lo0,lo1) no()");
lines=['one:u64 = const() {"value":1}'];
for(let i=5;i<10;i++){const [a,n,d,m]=pairs[i];lines.push('an'+i+':u64 = const() {"value":'+n+'}','bn'+i+':u64 = const() {"value":'+m+'}','v'+i+':u64 = call('+a+',an'+i+','+d+',bn'+i+') {"function":"f6"}','ok'+i+':bool = compare.eq(v'+i+',one)');if(i>5)lines.push('all'+i+':bool = bool.and('+(i===6?"ok5":"all"+(i-1))+',ok'+i+')');}
b+=block("remaining",a5+",lo0:u64,lo1:u64",lines,"branch all9 yes() no()")+yes+no;
chunks.push(fn("f18",a5,b,true));
b=block("start",a5,[
'geometry:u64 = call('+av+') {"function":"f18"}','one:u64 = const() {"value":1}','ok:bool = compare.eq(geometry,one)'
],"branch ok quiet("+av+") no()");
b+=block("quiet",a5,['live:u64 = call() {"function":"f23"}','one:u64 = const() {"value":1}','ok:bool = compare.eq(live,one)'],"branch ok empty0("+av+") no()");
for(let group=0;group<2;group++){lines=['zero:u64 = const() {"value":0}'];for(let i=group*5;i<group*5+5;i++){lines.push('off'+i+':u64 = const() {"value":'+i*8+'}','v'+i+':u64 = call(r,off'+i+') {"function":"f7"}','ok'+i+':bool = compare.eq(v'+i+',zero)');if(i>group*5)lines.push('all'+i+':bool = bool.and('+(i===group*5+1?"ok"+(i-1):"all"+(i-1))+',ok'+i+')');}b+=block("empty"+group,a5,lines,"branch all"+(group*5+4)+" "+(group===0?"empty1":"original")+"("+av+") no()");}
b+=block("original",a5,[
'zero:u64 = const() {"value":0}','eight:u64 = const() {"value":8}','sixteen:u64 = const() {"value":16}','size:u64 = const() {"value":160}',
'epoch:u64 = call(e,zero) {"function":"f7"}','s0:u64 = call(c,zero) {"function":"f7"}','s1:u64 = call(c,eight) {"function":"f7"}','owner:u64 = call(c,sixteen) {"function":"f7"}',
'want:u64 = int.sub.wrap(t1,size)','a:bool = compare.eq(epoch,zero)','bb:bool = compare.eq(s0,zero)','cc:bool = compare.eq(s1,want)','dd:bool = compare.eq(owner,zero)',
'ab:bool = bool.and(a,bb)','cd:bool = bool.and(cc,dd)','ok:bool = bool.and(ab,cd)'
],"branch ok reserve("+av+") no()");
b+=block("reserve",a5,[
'zero:u64 = const() {"value":0}','one:u64 = const() {"value":1}','seen:u64 = x86.atomic.cmpxchg64(e,zero,one)','ok:bool = compare.eq(seen,zero)'
],"branch ok recheck("+av+") no()");
b+=block("recheck",a5,[
'zero:u64 = const() {"value":0}','eight:u64 = const() {"value":8}','sixteen:u64 = const() {"value":16}','size:u64 = const() {"value":160}',
's0:u64 = call(c,zero) {"function":"f7"}','s1:u64 = call(c,eight) {"function":"f7"}','owner:u64 = call(c,sixteen) {"function":"f7"}',
'want:u64 = int.sub.wrap(t1,size)','a:bool = compare.eq(s0,zero)','bb:bool = compare.eq(s1,want)','cc:bool = compare.eq(owner,zero)','ab:bool = bool.and(a,bb)','ok:bool = bool.and(ab,cc)'
],"branch ok put0("+av+") no()");
const writes=[[8,"1"],[16,"e"],[24,"c+16"],[32,"c"],[40,"c+8"],[48,"0"],[56,"1"],[64,"t0"],[72,"t1"]];
for(let i=0;i<writes.length;i++){const [off,value]=writes[i];lines=['off:u64 = const() {"value":'+off+'}','one:u64 = const() {"value":1}'];let v=value;if(value==="c+16"||value==="c+8"){lines.push('delta:u64 = const() {"value":'+value.slice(2)+'}','value:u64 = int.add.wrap(c,delta)');v="value";}else if(/^\d+$/.test(value)){lines.push('value:u64 = const() {"value":'+value+'}');v="value";}lines.push('written:u64 = call(r,off,'+v+') {"function":"f8"}','ok:bool = compare.eq(written,one)');b+=block("put"+i,a5,lines,"branch ok "+(i===writes.length-1?"publish":"put"+(i+1))+"("+av+") no()");}
b+=block("publish",a5,[
'_ = x86.fence.mfence()','zero:u64 = const() {"value":0}','one:u64 = const() {"value":1}','magic:u64 = const() {"value":3544411269800087368}',
'seen:u64 = x86.atomic.cmpxchg64(e,one,one)','held:bool = compare.eq(seen,one)'
],"branch held marker(r,e) no()");
b+=block("marker","r:u64,e:u64",[
'zero:u64 = const() {"value":0}','one:u64 = const() {"value":1}','magic:u64 = const() {"value":3544411269800087368}',
'written:u64 = call(r,zero,magic) {"function":"f8"}','ok:bool = compare.eq(written,one)'
],"branch ok release(e) no()");
b+=block("release","e:u64",[
'_ = x86.fence.mfence()','one:u64 = const() {"value":1}','two:u64 = const() {"value":2}','seen:u64 = x86.atomic.cmpxchg64(e,one,two)','ok:bool = compare.eq(seen,one)'
],"branch ok done() no()");
b+=block("done","",['_ = x86.fence.mfence()','two:u64 = const() {"value":2}'],"ret(two)")+no;
chunks.push(fn("f19",a5,b));
b=block("start","r:u64",['n:u64 = const() {"value":80}','one:u64 = const() {"value":1}','span:u64 = call(r,n) {"function":"f5"}','ok:bool = compare.eq(span,one)'],"branch ok header(r) no()");
b+=block("header","r:u64",['one:u64 = const() {"value":1}','valid:u64 = call(r) {"function":"f10"}','ok:bool = compare.eq(valid,one)'],"branch ok fields(r) no()");
b+=block("fields","r:u64",[
'off_e:u64 = const() {"value":16}','off_owner:u64 = const() {"value":24}','off_c:u64 = const() {"value":32}','off_s1:u64 = const() {"value":40}',
'e:u64 = call(r,off_e) {"function":"f7"}','owner:u64 = call(r,off_owner) {"function":"f7"}','c:u64 = call(r,off_c) {"function":"f7"}','s1:u64 = call(r,off_s1) {"function":"f7"}',
'eight:u64 = const() {"value":8}','sixteen:u64 = const() {"value":16}','want_owner:u64 = int.add.wrap(c,sixteen)','want_s1:u64 = int.add.wrap(c,eight)',
'a:bool = compare.eq(owner,want_owner)','bb:bool = compare.eq(s1,want_s1)','ok:bool = bool.and(a,bb)'
],"branch ok mapping(r,e,c) no()");
b+=block("mapping","r:u64,e:u64,c:u64",[
'offset0:u64 = const() {"value":48}','offset1:u64 = const() {"value":56}','logical0:u64 = call(r,offset0) {"function":"f7"}','logical1:u64 = call(r,offset1) {"function":"f7"}',
'zero:u64 = const() {"value":0}','one:u64 = const() {"value":1}','a:bool = compare.eq(logical0,zero)','bb:bool = compare.eq(logical1,one)','ok:bool = bool.and(a,bb)'
],"branch ok geometry(r,e,c) no()");
b+=block("geometry","r:u64,e:u64,c:u64",[
'off0:u64 = const() {"value":64}','off1:u64 = const() {"value":72}','t0:u64 = call(r,off0) {"function":"f7"}','t1:u64 = call(r,off1) {"function":"f7"}',
'good:u64 = call(r,e,c,t0,t1) {"function":"f18"}'
],"ret(good)")+no;
chunks.push(fn("f20","r:u64",b));
b=block("start","r:u64,expected:u64,op:u64",[
'two:u64 = const() {"value":2}','one:u64 = const() {"value":1}','last:u64 = const() {"value":18446744073709551614}',
'lo:bool = compare.ge(expected,two)','hi:bool = compare.lt(expected,last)','opok:bool = compare.le(op,one)',
'parity:u64 = bit.and(expected,one)','same:bool = compare.eq(parity,op)','a:bool = bool.and(lo,hi)','bb:bool = bool.and(opok,same)','ok:bool = bool.and(a,bb)'
],"branch ok registration(r,expected) no()");
b+=block("registration","r:u64,expected:u64",[
'one:u64 = const() {"value":1}','valid:u64 = call(r) {"function":"f20"}','ok:bool = compare.eq(valid,one)'
],"branch ok quiet(r,expected) no()");
b+=block("quiet","r:u64,expected:u64",[
'one:u64 = const() {"value":1}','valid:u64 = call() {"function":"f23"}','ok:bool = compare.eq(valid,one)'
],"branch ok exchange(r,expected) no()");
b+=block("exchange","r:u64,expected:u64",[
'off:u64 = const() {"value":16}','e:u64 = call(r,off) {"function":"f7"}','one:u64 = const() {"value":1}','next:u64 = int.add.wrap(expected,one)',
'_ = x86.fence.mfence()','seen:u64 = x86.atomic.cmpxchg64(e,expected,next)','ok:bool = compare.eq(seen,expected)'
],"branch ok done(next) no()");
b+=block("done","next:u64",['_ = x86.fence.mfence()'],"ret(next)")+no;
chunks.push(fn("f21","r:u64,expected:u64,op:u64",b));
const capargs="r:u64,prior:u64,epoch:u64,current:u64,q:u64,out:u64",capvals="r,prior,epoch,current,q,out";
b=block("start",capargs,[
'three:u64 = const() {"value":3}','one:u64 = const() {"value":1}','last:u64 = const() {"value":18446744073709551613}',
'lo:bool = compare.ge(epoch,three)','hi:bool = compare.le(epoch,last)','parity:u64 = bit.and(epoch,one)','odd:bool = compare.eq(parity,one)','a:bool = bool.and(lo,hi)','ok:bool = bool.and(a,odd)'
],"branch ok registration("+capvals+") no()");
b+=block("registration",capargs,[
'one:u64 = const() {"value":1}','valid:u64 = call(r) {"function":"f20"}','ok:bool = compare.eq(valid,one)'
],"branch ok quiet("+capvals+") no()");
b+=block("quiet",capargs,[
'one:u64 = const() {"value":1}','valid:u64 = call() {"function":"f23"}','ok:bool = compare.eq(valid,one)'
],"branch ok extents("+capvals+") no()");
b+=block("extents",capargs,[
'one:u64 = const() {"value":1}','valid:u64 = call(r,q,out) {"function":"f24"}','ok:bool = compare.eq(valid,one)'
],"branch ok held("+capvals+") no()");

b+=block("held",capargs,[
'off:u64 = const() {"value":16}','e:u64 = call(r,off) {"function":"f7"}','seen:u64 = x86.atomic.cmpxchg64(e,epoch,epoch)','same:bool = compare.eq(seen,epoch)'
],"branch same capture("+capvals+") no()");
b+=block("capture",capargs,[
'frame:u64 = call('+capvals+') {"function":"f17"}'
],"ret(frame)")+no;
chunks.push(fn("f22",capargs,b));
b=block("start","",[
'flags:u64 = x86.rflags.read()','ifmask:u64 = const() {"value":512}','zero:u64 = const() {"value":0}','bits:u64 = bit.and(flags,ifmask)','quiet:bool = compare.eq(bits,zero)'
],"branch quiet mode() no()");
b+=block("mode","",[
'msr:u32 = const() {"value":27}','actual:u64 = x86.msr.read(msr)','mask:u64 = const() {"value":18446744073709550592}','filtered:u64 = bit.and(actual,mask)',
'want:u64 = const() {"value":4276094976}','ok:bool = compare.eq(filtered,want)'
],"branch ok cpu() no()");
b+=block("cpu","",[
'address:u64 = const() {"value":4276092960}','raw:u32 = x86.mmio.read32(address)','mask:u32 = const() {"value":4278190080}','zero:u32 = const() {"value":0}',
'id:u32 = bit.and(raw,mask)','ok:bool = compare.eq(id,zero)'
],"branch ok yes() no()")+yes+no;
chunks.push(fn("f23","",b));

b=block("start","r:u64,q:u64,out:u64",[
'qn:u64 = const() {"value":304}','on:u64 = const() {"value":624}','one:u64 = const() {"value":1}',
'qs:u64 = call(q,qn) {"function":"f5"}','os:u64 = call(out,on) {"function":"f5"}','qa:bool = compare.eq(qs,one)','oa:bool = compare.eq(os,one)','ok:bool = bool.and(qa,oa)'
],"branch ok stacks(r,q,out) no()");
b+=block("stacks","r:u64,q:u64,out:u64",[
'off0:u64 = const() {"value":64}','off1:u64 = const() {"value":72}','t0:u64 = call(r,off0) {"function":"f7"}','t1:u64 = call(r,off1) {"function":"f7"}',
'span:u64 = const() {"value":16384}','lo0:u64 = int.sub.wrap(t0,span)','lo1:u64 = int.sub.wrap(t1,span)',
'whole:u64 = const() {"value":16392}','qn:u64 = const() {"value":304}','on:u64 = const() {"value":624}','one:u64 = const() {"value":1}',
'q0:u64 = call(q,qn,lo0,whole) {"function":"f6"}','q1:u64 = call(q,qn,lo1,whole) {"function":"f6"}',
'o0:u64 = call(out,on,lo0,whole) {"function":"f6"}','o1:u64 = call(out,on,lo1,whole) {"function":"f6"}',
'qa:bool = compare.eq(q0,one)','qb:bool = compare.eq(q1,one)','oa:bool = compare.eq(o0,one)','ob:bool = compare.eq(o1,one)',
'qq:bool = bool.and(qa,qb)','oo:bool = bool.and(oa,ob)','ok:bool = bool.and(qq,oo)'
],"branch ok yes() no()")+yes+no;
chunks.push(fn("f24","r:u64,q:u64,out:u64",b));

const oldExport="exports(f0,f1,f2,f3,f4,f17)",newExport="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22)",append=chunks.join("");
if(parent.split(oldExport).length!==2||!parent.endsWith("\n"))throw Error("parent spans");
const source=parent.replace(oldExport,newExport)+append;
const edits=[{offset:parent.indexOf(oldExport),before:oldExport,after:newExport},{offset:parent.length,before:"",after:append}];
function apply(s,steps,forward){const list=forward?steps:[...steps].map((e,i)=>({offset:e.offset+steps.slice(0,i).reduce((n,x)=>n+x.after.length-x.before.length,0),before:e.after,after:e.before}));for(const e of [...list].sort((a,b)=>b.offset-a.offset)){if(s.slice(e.offset,e.offset+e.before.length)!==e.before)throw Error("inverse span");s=s.slice(0,e.offset)+e.after+s.slice(e.offset+e.before.length);}return s;}
if(apply(parent,edits,true)!==source||apply(source,edits,false)!==parent)throw Error("whole inverse");
return{source,inverse:{schema:"heptakernel.whole-text-position-inverse.v1",parent:I.identity(parent),candidate:I.identity(source),edits,method:"Apply in descending offsets. For inverse convert each child offset by cumulative earlier length deltas, then swap before/after."},added_functions:chunks.map((s,i)=>({name:"f"+(18+i),identity:I.identity(s)})),scope:"UNEXECUTED_SOURCE_CANDIDATE"};
})