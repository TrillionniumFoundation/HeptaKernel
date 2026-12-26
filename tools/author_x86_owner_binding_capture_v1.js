(function buildOwnerBindingCapture(parent,I){
  "use strict";
  const must=(x,m)=>{if(!x)throw Error(m);};
  must(I.identity(parent).git_blob==="12d96b77abf8df12e00cde4ab5b653dda228024f","actual owner parent");
  must(parent.endsWith("\n"),"parent LF");
  const P="privilege,atomic,read,write,trap", S="trap";
  const fn=(n,args,body,e=P)=>"fn f"+n+"("+args+") -> (u64) effects("+e+") entry(start)\n"+body+"\nend\n";
  const block=(name,args,lines,term)=>"block "+name+"("+args+")\n"+lines.map(x=>"  "+x).join("\n")+"\n  "+term;
  const c=(n,v,t="u64")=>n+":"+t+' = const() {"value":'+v+"}";
  const call=(n,f,args)=>n+":u64 = call("+args+') {"function":"f'+f+'"}';
  const body=[];
  body.push(fn(5,"p:u64,n:u64",block("start","p:u64,n:u64",[
    c("z",0),c("mask",7),c("limit",1073741824),"rem:u64 = bit.and(p,mask)","aligned:bool = compare.eq(rem,z)","nonzero:bool = compare.ne(p,z)","nokay:bool = compare.le(n,limit)","bound:u64 = int.sub.wrap(limit,n)","below:bool = compare.le(p,bound)","a:bool = bool.and(aligned,nonzero)","b:bool = bool.and(nokay,below)","valid:bool = bool.and(a,b)"
  ],"branch valid yes() no()")+"\n"+block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)"),S));
  body.push(fn(6,"a:u64,an:u64,b:u64,bn:u64",block("start","a:u64,an:u64,b:u64,bn:u64",[
    "ae:u64 = int.add.wrap(a,an)","be:u64 = int.add.wrap(b,bn)","left:bool = compare.le(ae,b)","right:bool = compare.le(be,a)","apart:bool = bool.or(left,right)"
  ],"branch apart yes() no()")+"\n"+block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)"),S));
  body.push(fn(7,"p:u64,offset:u64",block("start","p:u64,offset:u64",[
    c("zero",0),"address:u64 = int.add.wrap(p,offset)","observed:u64 = x86.atomic.cmpxchg64(address,zero,zero)"
  ],"ret(observed)")));
  body.push(fn(8,"p:u64,offset:u64,value:u64",block("start","p:u64,offset:u64,value:u64",[
    c("zero",0),"address:u64 = int.add.wrap(p,offset)","old:u64 = x86.atomic.cmpxchg64(address,zero,value)","empty:bool = compare.eq(old,zero)"
  ],"branch empty yes() no()")+"\n"+block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)")));
  body.push(fn(9,"frame:u64,top:u64",block("start","frame:u64,top:u64",[
    c("z",0),c("m7",7),c("m15",15),c("span",16376),c("extent",160),c("limit",1073741824),"fr:u64 = bit.and(frame,m15)","tr:u64 = bit.and(top,m7)","fa:bool = compare.eq(fr,z)","ta:bool = compare.eq(tr,z)","nz:bool = compare.ne(frame,z)","tl:bool = compare.gt(top,span)","th:bool = compare.le(top,limit)","lo:u64 = int.sub.wrap(top,span)","low:bool = compare.ge(frame,lo)","high:bool = compare.le(frame,top)","room:u64 = int.sub.wrap(top,frame)","fits:bool = compare.ge(room,extent)","a:bool = bool.and(fa,ta)","b:bool = bool.and(nz,tl)","d:bool = bool.and(th,low)","e:bool = bool.and(high,fits)","f:bool = bool.and(a,b)","g:bool = bool.and(d,e)","valid:bool = bool.and(f,g)"
  ],"branch valid yes() no()")+"\n"+block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)"),S));
  const read=(n,off,p="r")=>[c("off_"+n,off),call(n,7,p+",off_"+n)];
  const magic=(s)=>{let n=0n;for(let i=0;i<s.length;i++)n|=BigInt(s.charCodeAt(i))<<BigInt(8*i);return n.toString();};
  const regMagic=magic("HOSREG01"), bindingMagic=magic("HOSPLAN1"), requestMagic=magic("HAGRET01");
  let x=[...read("magic",0),...read("version",8),c("want",regMagic),c("one",1),"m:bool = compare.eq(magic,want)","v:bool = compare.eq(version,one)","ok:bool = bool.and(m,v)"];
  let f10=block("start","r:u64",x,"branch ok cells(r) no()");
  x=[c("size",8),c("one",1)];
  for(const [name,off] of [["epoch",16],["owner",24],["s0",32],["s1",40]])x.push(...read(name,off),call(name+"_span",5,name+",size"),name+"_ok:bool = compare.eq("+name+"_span,one)");
  x.push("a:bool = bool.and(epoch_ok,owner_ok)","b:bool = bool.and(s0_ok,s1_ok)","all:bool = bool.and(a,b)");
  f10+="\n"+block("cells","r:u64",x,"branch all maps(r) no()");
  x=[...read("l0",48),...read("l1",56),c("one",1),"a:bool = compare.le(l0,one)","b:bool = compare.le(l1,one)","different:bool = compare.ne(l0,l1)","c:bool = bool.and(a,b)","valid:bool = bool.and(c,different)"];
  f10+="\n"+block("maps","r:u64",x,"branch valid tops(r) no()");
  x=[...read("t0",64),...read("t1",72),c("span",16376),c("limit",1073741824),c("mask",7),c("z",0),"a0:bool = compare.gt(t0,span)","a1:bool = compare.le(t0,limit)","b0:bool = compare.gt(t1,span)","b1:bool = compare.le(t1,limit)","merged:u64 = bit.or(t0,t1)","rem:u64 = bit.and(merged,mask)","aligned:bool = compare.eq(rem,z)","lo0:u64 = int.sub.wrap(t0,span)","lo1:u64 = int.sub.wrap(t1,span)","left:bool = compare.le(t0,lo1)","right:bool = compare.le(t1,lo0)","apart:bool = bool.or(left,right)","a:bool = bool.and(a0,a1)","b:bool = bool.and(b0,b1)","c:bool = bool.and(a,b)","d:bool = bool.and(aligned,apart)","valid:bool = bool.and(c,d)"];
  f10+="\n"+block("tops","r:u64",x,"branch valid yes() no()")+"\n"+block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)");
  body.push(fn(10,"r:u64",f10));
  const regions=[["r",80],["q",304],["out",624],["epoch",8],["owner",8],["s0",8],["s1",8]];
  const pairSpecs=[];
  for(let i=0;i<regions.length;i++)for(let j=i+1;j<regions.length;j++)pairSpecs.push([regions[i],regions[j]]);
  for(const v of regions)for(const w of [["lo0",16376],["lo1",16376]])pairSpecs.push([v,w]);
  x=[];
  for(const [n,o] of [["epoch",16],["owner",24],["s0",32],["s1",40],["t0",64],["t1",72]])x.push(...read(n,o));
  x.push(c("span",16376),"lo0:u64 = int.sub.wrap(t0,span)","lo1:u64 = int.sub.wrap(t1,span)");
  const carry=["r","q","out","epoch","owner","s0","s1","lo0","lo1"];
  let f11=block("start","r:u64,q:u64,out:u64",x,"jump group0("+carry.join(",")+")");
  for(let n=0;n<4;n++){
    const group=pairSpecs.slice(n*10,(n+1)*10), y=[c("one",1)];
    let acc=null;
    group.forEach(([a,b],j)=>{y.push(c("an"+j,a[1]),c("bn"+j,b[1]),call("apart"+j,6,a[0]+",an"+j+","+b[0]+",bn"+j),"ok"+j+":bool = compare.eq(apart"+j+",one)");if(acc!==null){y.push("both"+j+":bool = bool.and("+acc+",ok"+j+")");acc="both"+j;}else acc="ok"+j;});
    f11+="\n"+block("group"+n,carry.map(v=>v+":u64").join(","),y,"branch "+acc+" "+(n===3?"yes()":"group"+(n+1)+"("+carry.join(",")+")")+" no()");
  }
  f11+="\n"+block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)");
  body.push(fn(11,"r:u64,q:u64,out:u64",f11));
  x=[...read("owner",24),...read("s0",32),...read("s1",40),call("chosen",4,"owner,prior,s0,s1"),c("z",0),c("one",1),"valid:bool = compare.ne(chosen,z)","parity:u64 = bit.and(prior,one)"];
  let f12=block("start","r:u64,prior:u64,expected_epoch:u64,current:u64",x,"branch valid choose(r,expected_epoch,current,s0,s1,chosen,parity) no()");
  f12+="\n"+block("choose","r:u64,e:u64,current:u64,s0:u64,s1:u64,chosen:u64,parity:u64",[c("z",0),"even:bool = compare.eq(parity,z)"],"branch even even(r,e,current,s0,s1,chosen) odd(r,e,current,s0,s1,chosen)");
  for(const [label,active,target,at,tt] of [["even","s0","s1",64,72],["odd","s1","s0",72,64]]){
    f12+="\n"+block(label,"r:u64,e:u64,current:u64,s0:u64,s1:u64,chosen:u64",[
      "same:bool = compare.eq(chosen,"+target+")"
    ],"branch same values(r,e,current,"+active+","+target+","+at+","+tt+") no()");
  }
  // Block-edge operands are SSA values, never inline integer literals.
  f12=f12.replace("branch same values(r,e,current,s0,s1,64,72) no()","branch same even_tops(r,e,current,s0,s1) no()")
           .replace("branch same values(r,e,current,s1,s0,72,64) no()","branch same odd_tops(r,e,current,s1,s0) no()");
  for(const [label,a,t] of [["even_tops",64,72],["odd_tops",72,64]]){
    f12+="\n"+block(label,"r:u64,e:u64,current:u64,active:u64,target:u64",[c("ao",a),c("to",t)],"jump values(r,e,current,active,target,ao,to)");
  }
  f12+="\n"+block("values","r:u64,e:u64,current:u64,active:u64,target:u64,ao:u64,to:u64",[
    c("z",0),call("av",7,"active,z"),call("frame",7,"target,z"),"empty:bool = compare.eq(av,z)",call("at",7,"r,ao"),call("tt",7,"r,to"),call("ca",9,"current,at"),call("ct",9,"frame,tt"),c("one",1),"a:bool = compare.eq(ca,one)","b:bool = compare.eq(ct,one)","both:bool = bool.and(a,b)","valid:bool = bool.and(empty,both)"
  ],"branch valid epoch(r,e,frame) no()");
  f12+="\n"+block("epoch","r:u64,e:u64,frame:u64",[...read("ep",16),c("z",0),call("actual",7,"ep,z"),"same:bool = compare.eq(actual,e)"],"branch same yes(frame) no()");
  f12+="\n"+block("yes","frame:u64",[],"ret(frame)")+"\n"+block("no","",[c("zero",0)],"ret(zero)");
  body.push(fn(12,"r:u64,prior:u64,expected_epoch:u64,current:u64",f12));
  body.push(fn(13,"out:u64",block("start","out:u64",[c("zero",0)],"jump loop(out,zero)")+"\n"+
    block("loop","p:u64,i:u64",[c("limit",624),"more:bool = compare.lt(i,limit)"],"branch more read(p,i) yes()")+"\n"+
    block("read","p:u64,i:u64",[call("value",7,"p,i"),c("z",0),"empty:bool = compare.eq(value,z)",c("step",8),"next:u64 = int.add.wrap(i,step)"],"branch empty loop(p,next) no()")+"\n"+
    block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)")));
  const fields=[[8,"const",1],[16,"prior"],[24,"prior"],[32,"epoch"],[40,"epoch"],[48,"reg",24],[56,"reg",32],[64,"reg",40],[72,"reg",48],[80,"reg",56],[88,"frame0"],[96,"frame1"],[104,"reg",64],[112,"reg",72],[120,"value0"],[128,"value1"],[136,"next"],[144,"const",0],[152,"const",0]];
  const baseArgs="r:u64,prior:u64,epoch:u64,current:u64,frame:u64,out:u64", baseVars="r,prior,epoch,current,frame,out";
  let f14=block("start",baseArgs,[c("one",1),c("z",0),"parity:u64 = bit.and(prior,one)","even:bool = compare.eq(parity,z)"],"branch even even("+baseVars+") odd("+baseVars+")");
  for(const par of ["even","odd"]){
    let list=fields.map(([off,kind,v])=>({off,kind,v}));
    for(let i=0;i<list.length;i++){
      const f=list[i],y=[c("offset",f.off),c("one",1)];let value;
      if(f.kind==="const"){y.push(c("value",f.v));value="value";}
      else if(f.kind==="reg"){y.push(...read("value",f.v));value="value";}
      else if(f.kind==="next"){y.push("value:u64 = int.add.wrap(prior,one)");value="value";}
      else if(f.kind==="frame0")value=par==="even"?"current":"frame";
      else if(f.kind==="frame1")value=par==="even"?"frame":"current";
      else if(f.kind==="value0"){if(par==="even"){y.push(c("value",0));value="value";}else value="frame";}
      else if(f.kind==="value1"){if(par==="odd"){y.push(c("value",0));value="value";}else value="frame";}
      else value=f.kind;
      y.push(call("written",8,"out,offset,"+value),"ok:bool = compare.eq(written,one)");
      f14+="\n"+block(i===0?par:par+i,baseArgs,y,"branch ok "+(i+1===list.length?"yes()":par+(i+1)+"("+baseVars+")")+" no()");
    }
  }
  f14+="\n"+block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)");
  body.push(fn(14,baseArgs,f14));
  body.push(fn(15,"q:u64,out:u64",block("start","q:u64,out:u64",[c("zero",0)],"jump loop(q,out,zero)")+"\n"+
    block("loop","q:u64,out:u64,i:u64",[c("limit",304),"more:bool = compare.lt(i,limit)"],"branch more copy(q,out,i) yes()")+"\n"+
    block("copy","q:u64,out:u64,i:u64",[call("value",7,"q,i"),c("base",160),"dest:u64 = int.add.wrap(base,i)",call("written",8,"out,dest,value"),c("one",1),"ok:bool = compare.eq(written,one)",c("step",8),"next:u64 = int.add.wrap(i,step)"],"branch ok loop(q,out,next) no()")+"\n"+
    block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)")));
  body.push(fn(16,"frame:u64,q:u64,out:u64",block("start","frame:u64,q:u64,out:u64",[c("zero",0)],"jump loop(frame,q,out,zero)")+"\n"+
    block("loop","frame:u64,q:u64,out:u64,i:u64",[c("limit",160),"more:bool = compare.lt(i,limit)"],"branch more read(frame,q,out,i) yes()")+"\n"+
    block("read","frame:u64,q:u64,out:u64,i:u64",[call("actual",7,"frame,i"),c("qb",304),"qo:u64 = int.add.wrap(qb,i)",call("expected",7,"out,qo"),"same:bool = compare.eq(actual,expected)"],"branch same copy(frame,q,out,i,actual) no()")+"\n"+
    block("copy","frame:u64,q:u64,out:u64,i:u64,value:u64",[c("base",464),"dest:u64 = int.add.wrap(base,i)",call("written",8,"out,dest,value"),c("one",1),"ok:bool = compare.eq(written,one)",c("step",8),"next:u64 = int.add.wrap(i,step)"],"branch ok loop(frame,q,out,next) no()")+"\n"+
    block("yes","",[c("one",1)],"ret(one)")+"\n"+block("no","",[c("zero",0)],"ret(zero)")));
  const args="r:u64,prior:u64,epoch:u64,current:u64,q:u64,out:u64",vars="r,prior,epoch,current,q,out";
  x=[c("rn",80),c("qn",304),c("on",624),c("frame_n",160),c("one",1),c("z",0),c("last","18446744073709551613"),call("rs",5,"r,rn"),call("qs",5,"q,qn"),call("os",5,"out,on"),call("fs",5,"current,frame_n"),"ra:bool = compare.eq(rs,one)","qa:bool = compare.eq(qs,one)","oa:bool = compare.eq(os,one)","fa:bool = compare.eq(fs,one)","fresh:bool = compare.le(prior,last)","nonzero:bool = compare.ne(epoch,z)","a:bool = bool.and(ra,qa)","b:bool = bool.and(oa,fa)","c:bool = bool.and(fresh,nonzero)","d:bool = bool.and(a,b)","valid:bool = bool.and(c,d)"];
  let f17=block("start",args,x,"branch valid live("+vars+") no()");
  f17+="\n"+block("live",args,[c("idx",27,"u32"),"actual:u64 = x86.msr.read(idx)",c("mask","18446744073709550592"),"mode:u64 = bit.and(actual,mask)",c("required",4276094976),"ok:bool = compare.eq(mode,required)"],"branch ok cpu("+vars+") no()");
  f17+="\n"+block("cpu",args,[c("address",4276092960),"raw:u32 = x86.mmio.read32(address)",c("mask",4278190080,"u32"),"id:u32 = bit.and(raw,mask)",c("z",0,"u32"),"ok:bool = compare.eq(id,z)"],"branch ok irq("+vars+") no()");
  f17+="\n"+block("irq",args,[c("israddr",4276093216),"isr:u32 = x86.mmio.read32(israddr)",c("bitmask",131072,"u32"),"bits:u32 = bit.and(isr,bitmask)","active:bool = compare.eq(bits,bitmask)",c("lvtaddr",4276093728),"lvt:u32 = x86.mmio.read32(lvtaddr)",c("lvtmask",196863,"u32"),"lvbits:u32 = bit.and(lvt,lvtmask)",c("periodic",131153,"u32"),"periodicok:bool = compare.eq(lvbits,periodic)","ok:bool = bool.and(active,periodicok)"],"branch ok registration("+vars+") no()");
  f17+="\n"+block("registration",args,[call("valid",10,"r"),c("one",1),"ok:bool = compare.eq(valid,one)"],"branch ok separation("+vars+") no()");
  f17+="\n"+block("separation",args,[call("valid",11,"r,q,out"),c("one",1),"ok:bool = compare.eq(valid,one)"],"branch ok snapshot("+vars+") no()");
  f17+="\n"+block("snapshot",args,[call("frame",12,"r,prior,epoch,current"),c("z",0),"ok:bool = compare.ne(frame,z)"],"branch ok empty("+vars+",frame) no()");
  const extargs=args+",frame:u64",extvars=vars+",frame";
  f17+="\n"+block("empty",extargs,[call("valid",13,"out"),c("one",1),"ok:bool = compare.eq(valid,one)"],"branch ok request_header("+extvars+") no()");
  f17+="\n"+block("request_header",extargs,[...read("magic",0,"q"),...read("version",8,"q"),c("want",requestMagic),c("one",1),"m:bool = compare.eq(magic,want)","v:bool = compare.eq(version,one)","ok:bool = bool.and(m,v)"],"branch ok fields("+extvars+") no()");
  f17=f17.replace("branch ok fields("+extvars+") no()","branch ok request_slot("+extvars+") no()");
  f17+="\n"+block("request_slot",extargs,[c("one",1),c("z",0),"parity:u64 = bit.and(prior,one)","even:bool = compare.eq(parity,z)"],"branch even request_even("+extvars+") request_odd("+extvars+")");
  for(const [label,off] of [["request_even",56],["request_odd",48]]){
    f17+="\n"+block(label,extargs,[...read("logical",off),...read("selected",32,"q"),...read("reserved0",128,"q"),...read("reserved1",136,"q"),c("z",0),"same:bool = compare.eq(logical,selected)","a:bool = compare.eq(reserved0,z)","b:bool = compare.eq(reserved1,z)","c:bool = bool.and(a,b)","ok:bool = bool.and(same,c)"],"branch ok fields("+extvars+") no()");
  }
  f17+="\n"+block("fields",extargs,[call("valid",14,"r,prior,epoch,current,frame,out"),c("one",1),"ok:bool = compare.eq(valid,one)"],"branch ok request("+extvars+") no()");
  f17+="\n"+block("request",extargs,[call("valid",15,"q,out"),c("one",1),"ok:bool = compare.eq(valid,one)"],"branch ok capture("+extvars+") no()");
  f17+="\n"+block("capture",extargs,[call("valid",16,"frame,q,out"),c("one",1),"ok:bool = compare.eq(valid,one)"],"branch ok revalidate("+extvars+") no()");
  f17+="\n"+block("revalidate",extargs,["_ = x86.fence.mfence()",call("again",12,"r,prior,epoch,current"),"same:bool = compare.eq(again,frame)"],"branch same publish(out,frame) no()");
  f17+="\n"+block("publish","out:u64,frame:u64",["_ = x86.fence.mfence()",c("zero",0),c("magic",bindingMagic),call("valid",8,"out,zero,magic"),c("one",1),"ok:bool = compare.eq(valid,one)"],"branch ok done(frame) no()");
  f17+="\n"+block("done","frame:u64",["_ = x86.fence.mfence()"],"ret(frame)")+"\n"+block("no","",[c("zero",0)],"ret(zero)");
  body.push(fn(17,args,f17));
  const oldExport="exports(f0,f1,f2,f3,f4)\n", newExport="exports(f0,f1,f2,f3,f4,f17)\n";
  const at=parent.indexOf(oldExport);must(at>=0,"parent exports");
  const addition=body.join("");
  const source=parent.slice(0,at)+newExport+parent.slice(at+oldExport.length)+addition;
  const edits=[{parent_offset:at,child_offset:at,before:oldExport,after:newExport},{parent_offset:parent.length,child_offset:source.length-addition.length,before:"",after:addition}];
  let back=source;for(const e of edits.slice().reverse()){must(back.slice(e.child_offset,e.child_offset+e.after.length)===e.after,"inverse span");back=back.slice(0,e.child_offset)+e.before+back.slice(e.child_offset+e.after.length);}
  must(back===parent,"whole inverse");
  return {source, inverse:{schema:"heptakernel.owner-binding-capture-complete-inverse.v1",parent:I.identity(parent),child:I.identity(source),edits}, registration_magic:regMagic,binding_magic:bindingMagic,request_magic:requestMagic,region_pair_checks:pairSpecs.length};
})
