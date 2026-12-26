(function reviewOwnerCapturePeer(T,I){
"use strict";
const sourceReview=(function reviewOwnerCaptureIndependent(T,I){
  "use strict";
  const audit=[],need=(ok,name)=>{audit.push(name);if(!ok)throw Error("owner capture independent: "+name);},same=(a,b)=>I.canonical(a)===I.canonical(b);
  const pins={parent:"12d96b77abf8df12e00cde4ab5b653dda228024f",subject:"7e45859998da3e1a2ae8106f4c6dc5a3f9cb71d0",author:"96d9a255615c9646ae23c2cba99bdf1a7adccd42",inverse:"e0e7eab07047f75d21e454a228c5fc89a1ac57af",capture_parent:"9cf177d2c169b689dcaa99aaa9594759128996ed",capture_child:"440ff8606359946c47b82f4afa0db7242c6fcaa4",capture_revision:"4d23792d11ad415d196970150d315a9d398409e0",exports_revision:"5d0d91d3a17879eea4ebf4afbe11a4dbfd3d8e97",consumer_abi:"777e2ebde728dbf5ac8c202004c4c65090555d00"};
  for(const [r,g] of Object.entries(pins))need(typeof T[r]==="string"&&I.identity(T[r]).git_blob===g,"full input "+r);
  function whole(P,C,D,label){
    need(same(I.identity(P),D.parent),label+" parent identity");
    need(same(I.identity(C),D.child),label+" child identity");
    let a=P;for(const e of D.edits.slice().reverse()){need(a.slice(e.parent_offset,e.parent_offset+e.before.length)===e.before,label+" forward span "+e.parent_offset);a=a.slice(0,e.parent_offset)+e.after+a.slice(e.parent_offset+e.before.length);}need(a===C,label+" complete forward");
    let b=C;for(const e of D.edits.slice().reverse()){need(b.slice(e.child_offset,e.child_offset+e.after.length)===e.after,label+" inverse span "+e.child_offset);b=b.slice(0,e.child_offset)+e.before+b.slice(e.child_offset+e.after.length);}need(b===P,label+" complete inverse");
  }
  whole(T.parent,T.subject,JSON.parse(T.inverse),"parent");
  whole(T.capture_parent,T.capture_child,JSON.parse(T.capture_revision),"capture revision");
  whole(T.capture_child,T.subject,JSON.parse(T.exports_revision),"exports revision");
  const built=eval(T.author)(T.parent,I);
  need(built.source===T.subject,"pure text author exact source");
  need(same(built.inverse,JSON.parse(T.inverse)),"pure text author exact inverse");
  need(built.region_pair_checks===35,"author pair count");
  const fnMap=s=>Object.fromEntries([...s.matchAll(/^fn (f\d+)\([^\n]*\n[\s\S]*?^end\n/gm)].map(m=>[m[1],m[0]]));
  const F=fnMap(T.subject),P=fnMap(T.parent),R=fnMap(T.capture_child),D={};
  need(Object.keys(F).length===18,"18 functions");need(Object.keys(P).length===5,"five complete parent functions");
  for(let n=0;n<5;n++)need(F["f"+n]===P["f"+n],"retained original f"+n);
  for(let n=0;n<18;n++)need(F["f"+n]===R["f"+n],"export revision retains complete f"+n);
  need(T.subject.startsWith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0,f1,f2,f3,f4,f17)\n"),"exact profile and six exports");
  const params=x=>x?x.split(",").map(s=>{const p=s.split(":");need(p.length===2&&["u64","u32","bool"].includes(p[1]),"typed parameter "+s);return{name:p[0],type:p[1]};}):[];
  for(const [n,s] of Object.entries(F)){
    const h=s.match(/^fn (f\d+)\(([^)]*)\) -> \((u64)\) effects\(([^)]*)\) entry\(([^)]*)\)\n/);
    need(!!h,"header "+n);
    const blocks=[...s.matchAll(/^block ([^\n]+)\n((?:(?!^block |^end$)[\s\S])*)/gm)].map(m=>{
      const h=m[1].match(/^(\w+)\(([^)]*)\)$/);need(!!h,"block header "+n);
      const lines=m[2].trimEnd().split("\n").filter(Boolean).map(l=>l.trim());
      need(lines.length>0,"nonempty "+n+"."+h[1]);
      return{name:h[1],params:params(h[2]),lines,ir:lines.length-1,calls:lines.map(l=>l.match(/\{"function":"(f\d+)"\}/)?.[1]).filter(Boolean)};
    });
    D[n]={params:params(h[2]),returns:h[3],effects:h[4].split(","),entry:h[5],blocks};
    need(D[n].params.length<=6,"six physical function parameters "+n);
    need(blocks.every(b=>b.params.length<=16),"sixteen block parameter cap "+n);
    need(new Set(blocks.map(b=>b.name)).size===blocks.length,"unique blocks "+n);
    const entry=blocks.find(b=>b.name===h[5]);need(!!entry&&same(entry.params,D[n].params),"entry signature "+n);
  }
  const ops=new Set();
  for(const [f,d] of Object.entries(D))for(const b of d.blocks){
    const scope=new Map(b.params.map(p=>[p.name,p.type]));
    function type(v){need(scope.has(v),"SSA local "+f+"."+b.name+":"+v);return scope.get(v);}
    function edge(name,args){const t=d.blocks.find(x=>x.name===name);need(!!t,"edge target "+f+"."+name);need(args.length===t.params.length,"edge arity "+f+"."+name);args.forEach((v,i)=>need(type(v)===t.params[i].type,"edge type "+f+"."+name+":"+i));}
    for(const line of b.lines.slice(0,-1)){
      const m=line.match(/^(?:(\w+):(u64|u32|bool)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?$/);
      need(!!m,"instruction grammar "+f+"."+b.name);
      const name=m[1]||m[3],rt=m[2]||null,op=m[4],args=m[5]?m[5].split(","):[],attr=m[6]||"";
      ops.add(op);const ts=args.map(type);
      if(op==="const"){const v=attr.match(/^\{"value":(\d+)\}$/);need(args.length===0&&!!v,"constant literal "+f+"."+b.name);need(rt==="u64"||rt==="u32","constant type");need(BigInt(v[1])<(1n<<BigInt(rt==="u64"?64:32)),"full width constant "+f+"."+b.name);}
      else if(op==="call"){const target=attr.match(/^\{"function":"(f\d+)"\}$/)?.[1];need(!!D[target],"existing callee "+target);need(ts.length===D[target].params.length&&ts.every((x,i)=>x===D[target].params[i].type)&&rt===D[target].returns,"call full signature "+f+"."+b.name+"."+target);need(D[target].effects.every(x=>d.effects.includes(x)),"call effect closure "+f+"."+target);}
      else if(op.startsWith("compare.")){need(["compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"].includes(op)&&ts.length===2&&ts[0]===ts[1]&&rt==="bool","comparison types "+f+"."+b.name);}
      else if(op==="bool.and"||op==="bool.or"){need(ts.length===2&&ts.every(x=>x==="bool")&&rt==="bool","boolean types "+f+"."+b.name);}
      else if(["bit.and","bit.or","int.add.wrap","int.sub.wrap"].includes(op)){need(ts.length===2&&ts[0]===ts[1]&&ts[0]===rt&&["u64","u32"].includes(rt),"arithmetic types "+f+"."+b.name);}
      else if(op==="x86.atomic.cmpxchg64"){need(ts.length===3&&ts.every(x=>x==="u64")&&rt==="u64","CAS signature");need(["privilege","atomic","read","write","trap"].every(x=>d.effects.includes(x)),"CAS read and write effects");}
      else if(op==="x86.msr.read"){need(ts.length===1&&ts[0]==="u32"&&rt==="u64","MSR signature");}
      else if(op==="x86.mmio.read32"){need(ts.length===1&&ts[0]==="u64"&&rt==="u32","MMIO signature");}
      else if(op==="x86.fence.mfence"){need(ts.length===0&&name==="_"&&rt===null,"fence signature");}
      else need(false,"unreviewed operation "+op);
      if(name!=="_"){need(!scope.has(name),"SSA single definition "+f+"."+b.name+":"+name);scope.set(name,rt);}
    }
    const term=b.lines.at(-1);let m;
    if(m=term.match(/^ret\((\w+)\)$/))need(type(m[1])===d.returns,"return type "+f+"."+b.name);
    else if(m=term.match(/^jump (\w+)\(([^)]*)\)$/))edge(m[1],m[2]?m[2].split(","):[]);
    else if(m=term.match(/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/)){need(type(m[1])==="bool","branch condition "+f+"."+b.name);edge(m[2],m[3]?m[3].split(","):[]);edge(m[4],m[5]?m[5].split(","):[]);}
    else need(false,"terminal grammar "+f+"."+b.name);
  }
  const C={},plus=(a,b)=>({ir:a.ir+b.ir,blocks:a.blocks+b.blocks,cas:a.cas+b.cas}),times=(a,n)=>({ir:a.ir*n,blocks:a.blocks*n,cas:a.cas*n}),max=v=>({ir:Math.max(...v.map(x=>x.ir)),blocks:Math.max(...v.map(x=>x.blocks)),cas:Math.max(...v.map(x=>x.cas))});
  const blockCost=b=>b.calls.reduce((x,f)=>plus(x,cost(f)),{ir:b.ir,blocks:1,cas:b.lines.filter(l=>l.includes("= x86.atomic.cmpxchg64(")).length});
  function cost(f){
    if(C[f])return C[f];const blocks=Object.fromEntries(D[f].blocks.map(b=>[b.name,b]));
    if(["f13","f15","f16"].includes(f)){
      const n={f13:78,f15:38,f16:20}[f],bytes=n*8;
      need(F[f].includes('zero:u64 = const() {"value":0}')&&F[f].includes('limit:u64 = const() {"value":'+bytes+'}')&&F[f].includes("more:bool = compare.lt(i,limit)")&&F[f].includes('step:u64 = const() {"value":8}')&&F[f].includes("next:u64 = int.add.wrap(i,step)"),"bounded eight byte induction "+f);
      need(blocks.yes.ir===blocks.no.ir&&blocks.yes.calls.length===0&&blocks.no.calls.length===0,"loop refusal no larger than completion "+f);
      let v=plus(blockCost(blocks.start),blockCost(blocks.yes));v=plus(v,times(blockCost(blocks.loop),n+1));
      if(blocks.read)v=plus(v,times(blockCost(blocks.read),n));if(blocks.copy)v=plus(v,times(blockCost(blocks.copy),n));return C[f]=v;
    }
    const memo={},active=new Set();
    function walk(n){if(memo[n])return memo[n];need(!active.has(n),"acyclic nonloop CFG "+f+"."+n);active.add(n);const b=blocks[n],targets=[...b.lines.at(-1).matchAll(/([A-Za-z]\w*)\(/g)].map(m=>m[1]).filter(x=>x!=="ret");let v=blockCost(b);if(targets.length)v=plus(v,max(targets.map(walk)));active.delete(n);return memo[n]=v;}
    return C[f]=walk(D[f].entry);
  }
  for(const f of Object.keys(D))cost(f);
  const close=(f,s=new Set())=>{if(s.has(f))return s;s.add(f);for(const x of D[f].blocks.flatMap(b=>b.calls))close(x,s);return s;};
  const depth=(f,path=[])=>{need(!path.includes(f),"acyclic calls "+f);return 1+Math.max(0,...D[f].blocks.flatMap(b=>b.calls).map(x=>depth(x,[...path,f])));};
  const closure=[...close("f17")].sort((a,b)=>Number(a.slice(1))-Number(b.slice(1))),frames=depth("f17");
  need(closure.every(f=>!["f0","f1","f2","f3"].includes(f)),"capture never parks takes publishes generation or calls switch");
  need(frames===3,"three frame closure");need(D.f2.blocks[0].ir===66,"legacy f2 66 retained and excluded");
  need(Math.max(...closure.flatMap(f=>D[f].blocks.map(b=>b.ir)))===50,"new closure maximum50 IR per block");
  need(same(C.f17,{ir:3282,blocks:831,cas:283}),"independent bounded CFG totals");
  need(C.f17.ir<=5528&&C.f17.blocks<=1457,"under declared conservative code bounds");
  need(F.f7.includes("observed:u64 = x86.atomic.cmpxchg64(address,zero,zero)"),"zero CAS observation is RMW");
  need(F.f8.includes("old:u64 = x86.atomic.cmpxchg64(address,zero,value)"),"CAS0 write helper");
  need(F.f4.includes("observed:u64 = x86.atomic.cmpxchg64(po,pp,pp)"),"owner compare is unchanged atomic write effect");
  need(F.f16.includes('qb:u64 = const() {"value":304}')&&F.f16.includes('expected:u64 = call(out,qo) {"function":"f7"}')&&!F.f16.includes('expected:u64 = call(q,qo)'),"frame checked against copied B request");
  const root=Object.fromEntries(D.f17.blocks.map(b=>[b.name,b]));
  const order=["start","live","cpu","irq","registration","separation","snapshot","empty","request_header","request_slot","request_even","request_odd","fields","request","capture","revalidate","publish","done","no"];
  need(same(D.f17.blocks.map(b=>b.name),order),"explicit admission and publication blocks");
  need(root.revalidate.lines[0]==="_ = x86.fence.mfence()"&&root.revalidate.lines[1]==='again:u64 = call(r,prior,epoch,current) {"function":"f12"}'&&root.revalidate.lines.at(-1)==="branch same publish(out,frame) no()","second snapshot before publication");
  need(root.publish.lines[0]==="_ = x86.fence.mfence()"&&root.publish.lines[1]==='zero:u64 = const() {"value":0}'&&root.publish.lines[2]==='magic:u64 = const() {"value":3552848952062857032}'&&root.publish.lines[3]==='valid:u64 = call(out,zero,magic) {"function":"f8"}'&&root.publish.lines.at(-1)==="branch ok done(frame) no()","magic final output CAS");
  need(same(root.done.lines,["_ = x86.fence.mfence()","ret(frame)"]),"published success fence and frame return");
  const B=JSON.parse(T.consumer_abi).binding;
  need(B.bytes===464&&same(B.selected_request,[160,304])&&B.magic_decimal==="3552848952062857032","actual downstream B contract");
  const fields=[[8,"const",1],[16,"arg","prior"],[24,"arg","prior"],[32,"arg","epoch"],[40,"arg","epoch"],[48,"reg",24],[56,"reg",32],[64,"reg",40],[72,"reg",48],[80,"reg",56],[88,"parity","frame0"],[96,"parity","frame1"],[104,"reg",64],[112,"reg",72],[120,"parity","value0"],[128,"parity","value1"],[136,"next",1],[144,"const",0],[152,"const",0]];
  const b14=Object.fromEntries(D.f14.blocks.map(b=>[b.name,b]));
  for(const parity of ["even","odd"])fields.forEach(([off,kind,v],i)=>{
    const b=b14[i===0?parity:parity+i],s=b.lines.join("\n");need(s.includes('offset:u64 = const() {"value":'+off+'}'),"field offset "+parity+":"+off);
    let expected=v;
    if(kind==="const"){need(s.includes('value:u64 = const() {"value":'+v+'}'),"field constant "+parity+":"+off);expected="value";}
    if(kind==="reg"){need(s.includes('off_value:u64 = const() {"value":'+v+'}')&&s.includes('value:u64 = call(r,off_value) {"function":"f7"}'),"registration mapping "+parity+":"+off);expected="value";}
    if(kind==="next"){need(s.includes("value:u64 = int.add.wrap(prior,one)"),"nonwrapping successor expression");expected="value";}
    if(kind==="parity"){
      const a=parity==="even";expected=v==="frame0"?(a?"current":"frame"):v==="frame1"?(a?"frame":"current"):v==="value0"?(a?"value":"frame"):(a?"frame":"value");
      if(expected==="value")need(s.includes('value:u64 = const() {"value":0}'),"active cell zero "+parity+":"+off);
    }
    need(s.includes('written:u64 = call(out,offset,'+expected+') {"function":"f8"}'),"full u64 field write "+parity+":"+off);
    need(b.lines.at(-1)==="branch ok "+(i===fields.length-1?"yes()":parity+(i+1)+"(r,prior,epoch,current,frame,out)")+" no()","field write fail stops "+parity+":"+off);
  });
  need(F.f15.includes('base:u64 = const() {"value":160}')&&F.f15.includes('limit:u64 = const() {"value":304}')&&F.f16.includes('base:u64 = const() {"value":464}')&&F.f16.includes('limit:u64 = const() {"value":160}'),"complete output concatenation");
  const pairRegs=[["r",80],["q",304],["out",624],["epoch",8],["owner",8],["s0",8],["s1",8]],pairs=[];
  for(let i=0;i<pairRegs.length;i++)for(let j=i+1;j<pairRegs.length;j++)pairs.push([pairRegs[i],pairRegs[j]]);
  for(const r of pairRegs)for(const w of [["lo0",16376],["lo1",16376]])pairs.push([r,w]);
  const actualPairs=[];
  for(const b of D.f11.blocks.filter(b=>/^group/.test(b.name)))for(const line of b.lines){const m=line.match(/^apart(\d+):u64 = call\((\w+),an\d+,(\w+),bn\d+\) \{"function":"f6"\}$/);if(m){const n=m[1],av=b.lines.join("\n").match(new RegExp("an"+n+':u64 = const\\(\\) \\{"value":(\\d+)\\}')),bv=b.lines.join("\n").match(new RegExp("bn"+n+':u64 = const\\(\\) \\{"value":(\\d+)\\}'));need(!!av&&!!bv,"separation constant pair");actualPairs.push([[m[2],Number(av[1])],[m[3],Number(bv[1])]]);}}
  need(same(actualPairs,pairs)&&pairs.length===35,"all35 complete interval pairs in original order");
  return{schema:"heptakernel.owner-capture-independent-static-peer.v1",checks:audit.length,input_identities:Object.fromEntries(Object.keys(pins).map(r=>[r,I.identity(T[r])])),source_identity:I.identity(T.subject),retained_functions:5,all_functions:18,exports:["f0","f1","f2","f3","f4","f17"],capture_closure:closure,costs:C,capture_frames:frames,new_closure_max_ir_per_block:50,legacy_f2_start_ir:66,scope:{h:0,compiler:0,vm:0,hia:0,native:0,producer:0,main:0,whole_file_old_vm_parse:false,physical_capture_proved:false},contract_review_pending:true,audit_identity:I.identity(I.canonical(audit))};
})(T,I);
const finiteData=(function reviewOwnerCaptureFiniteData(){
  "use strict";
  const U=(1n<<64n)-1n,L=1n<<30n,tests=[],need=(x,n)=>{tests.push(n);if(!x)throw Error(n);};
  const allowed=(p,n)=>p!==0n&&(p&7n)===0n&&n<=L&&p<=L-n;
  const rangeMachine=(p,n)=>p!==0n&&(p&7n)===0n&&n<=L&&p<=((L-n)&U);
  const numbers=[0n,1n,7n,8n,15n,16n,79n,80n,159n,160n,303n,304n,623n,624n,L-625n,L-624n,L-304n,L-160n,L-80n,L-8n,L-1n,L,L+1n,U-7n,U];
  for(const p of numbers)for(const n of [8n,80n,160n,304n,624n,0n,L,L+1n,U])need(rangeMachine(p,n)===allowed(p,n),"complete low RAM interval "+p+":"+n);
  const window=(f,t)=>f>0n&&(f&15n)===0n&&(t&7n)===0n&&t>16376n&&t<=L&&f>=t-16376n&&f<=t&&t-f>=160n;
  const windowMachine=(f,t)=>f!==0n&&(f&15n)===0n&&(t&7n)===0n&&t>16376n&&t<=L&&f>=((t-16376n)&U)&&f<=t&&((t-f)&U)>=160n;
  const tops=[0n,16368n,16376n,16384n,16392n,32768n,0x20000n,L-8n,L,L+8n,U-7n,U];
  for(const top of tops)for(const frame of [...numbers,top>=16376n?top-16376n:0n,top>=160n?top-160n:0n,top>=152n?top-152n:0n])need(windowMachine(frame,top)===window(frame,top),"complete160 geometry "+frame+":"+top);
  for(const t of [32768n,0x20000n,L])for(const f of [t-160n,t-176n]){
    need(window(f,t),"legal full frame "+f+":"+t);
    need(!window(f+8n,t),"8-only alignment insufficient "+f+":"+t);
    for(let k=0n;k<20n;k++)need(f+8n*k+8n<=t&&f+8n*k>=t-16376n,"each frame CAS fits "+f+":"+k);
  }
  const apart=(a,an,b,bn)=>a+an<=b||b+bn<=a;
  for(const an of [8n,80n,160n,304n,624n,16376n])for(const bn of [8n,80n,160n,304n,624n,16376n]){
    const a=0x100000n;
    for(const delta of [-bn-8n,-bn,-bn+8n,-8n,0n,8n,an-8n,an,an+8n]){
      const b=a+delta,wrapped=(((a+an)&U)<=b)||(((b+bn)&U)<=a),intersection=!(a+an<=b||b+bn<=a);
      need(wrapped===apart(a,an,b,bn)&&apart(a,an,b,bn)===!intersection,"full pair boundary "+an+":"+bn+":"+delta);
    }
  }
  const set=(a,offset,n)=>{for(let i=0;i<8;i++)a[offset+i]=Number((n>>BigInt(i*8))&255n);};
  const get=(a,offset)=>{let n=0n;for(let i=0;i<8;i++)n|=BigInt(a[offset+i])<<BigInt(i*8);return n;};
  const outputs=[];
  for(const prior of [0n,1n,2n,3n,U-3n,U-2n])for(const epoch of [1n,0x100000001n,U])for(const logical0 of [0n,1n]){
    const r={owner:0x100008n,s0:0x100010n,s1:0x100018n,l0:logical0,l1:1n-logical0,t0:0x20000n,t1:0x30000n};
    const active=Number(prior&1n),target=1-active,current=(active===0?r.t0:r.t1)-176n,frame=(target===0?r.t0:r.t1)-160n;
    const q=Array(304).fill(0);for(let i=0;i<38;i++)set(q,i*8,((BigInt(i)+1n)*0x100000001000001n)&U);
    set(q,0,3544425563450458440n);set(q,8,1n);set(q,32,target===0?r.l0:r.l1);set(q,128,0n);set(q,136,0n);
    const vals=[3552848952062857032n,1n,prior,prior,epoch,epoch,r.owner,r.s0,r.s1,r.l0,r.l1,active===0?current:frame,active===1?current:frame,r.t0,r.t1,active===0?0n:frame,active===1?0n:frame,prior+1n,0n,0n];
    const out=Array(624).fill(0),stores=[];
    for(let i=1;i<20;i++){set(out,i*8,vals[i]);stores.push(i*8);}
    for(let i=0;i<38;i++){set(out,160+i*8,get(q,i*8));stores.push(160+i*8);}
    for(let i=0;i<20;i++){set(out,464+i*8,get(q,144+i*8));stores.push(464+i*8);}
    need(get(out,0)===0n,"magic absent before publication "+prior+":"+epoch+":"+logical0);
    set(out,0,vals[0]);stores.push(0);
    need(stores.length===78&&stores.at(-1)===0&&new Set(stores).size===78,"624 bytes once with last magic "+prior+":"+epoch+":"+logical0);
    for(let i=0;i<20;i++)need(get(out,i*8)===vals[i],"full u64 B header "+prior+":"+epoch+":"+logical0+":"+i);
    for(let i=0;i<304;i++)need(out[160+i]===q[i],"all Q bytes "+prior+":"+epoch+":"+logical0+":"+i);
    for(let i=0;i<160;i++)need(out[464+i]===q[144+i]&&out[464+i]===out[304+i],"all captured and B frame bytes "+prior+":"+epoch+":"+logical0+":"+i);
    need((prior&1n)===BigInt(active)&&prior+1n<=U-1n,"old parity and nonwrap successor "+prior);
    outputs.push({prior:prior.toString(),epoch:epoch.toString(),logical0:Number(logical0),selected_physical_frame:frame.toString(),last_publication_offset:stores.at(-1),header_words:vals.map(String)});
  }
  for(const p of [U-1n,U])need(p>U-2n,"exhausted generation rejected "+p);
  const publication=[];for(let i=1;i<20;i++)publication.push(i*8);for(let i=0;i<38;i++)publication.push(160+i*8);for(let i=0;i<20;i++)publication.push(464+i*8);publication.push(0);
  for(let stop=0;stop<publication.length;stop++){
    const prefix=publication.slice(0,stop);
    need(!prefix.includes(0),"any prepublication refusal leaves initiallyzero magic "+stop);
    need(prefix.every(x=>x>=8&&x+8<=624),"any earlier partial output is private and bounded "+stop);
  }
  const boundaries=[
    {name:"dirty output",input_magic:"3552848952062857032",empty_check:false,return_value:"0",result_magic:"3552848952062857032",meaning:"The no-publication guarantee requires the initial zero output precondition; a dirty refused buffer is not cleared."},
    {name:"owner changes after recheck",events:["recheck owner equals prior","recheck slots/epoch return same frame","external owner publication changes generation","capture publishes B.magic"],meaning:"The final recheck does not lock the owner; serialization must cover capture through same-call consumption and the physical handoff."},
    {name:"frame changes after word copy",events:["copy all20 frame words matching copied Q","external writer changes frame","recheck unchanged owner/slot/epoch","capture publishes B.magic"],meaning:"Owner-cell equality does not establish frame-byte stability; actual mapped frame ownership remains external."},
    {name:"request changes after header",events:["validate Q magic/version/slot/reserved","external writer changes Q header","copy304 Q bytes","capture matches frame against copied B request","publish"],meaning:"Q stability remains an input obligation; capture does not replace the full aggregate planner or gate."}
  ];
  need(boundaries.length===4,"four explicit excluded-concurrency or dirty-output boundaries");
  return{schema:"heptakernel.owner-capture-independent-finite-data.v1",checks:tests.length,layout_cases:outputs.length,range_cases:numbers.length*9,window_cases:tops.length*(numbers.length+3),pair_cases:36*9,layouts:outputs,boundary_counterexamples:boundaries,not_subject_execution:true,not_actual_atomic_events:true,not_physical_capture_proof:true};
})();
const abiReview=(function reviewOwnerCaptureAbi(T,I){
 const audit=[],need=(v,n)=>{audit.push(n);if(!v)throw Error("capture ABI: "+n);},same=(a,b)=>I.canonical(a)===I.canonical(b),a=JSON.parse(T.abi);
 const pins={abi:"0ab4a6ebfef86c79dd8dd04fea53e4288a781ffd",doc:"bfb82ca7699acb78438ef29df0a6d9ae8020dcd3",event_reference:"5a48aaf50c48a58492d11157cc36baea6107a92f",stable_specification:"e4bfaa1067f851cd2633ab72cc96f1d9ab3ddd02",cases:"dd1c7bb31b4a70516335cc5d2bdd1c65c40c5fa6",parent_cases:"ce01b45adefa8fa152535238cdde83d8309fc822",frame_content:"83834ae93d357f7c41b4fa9289798373a21b6cf1"};
 for(const [r,g] of Object.entries(pins))need(typeof T[r]==="string"&&I.identity(T[r]).git_blob===g,"full input "+r);
 need(same(a.source_identity,I.identity(T.subject))&&same(a.parent_source,I.identity(T.parent))&&same(a.parent_inverse,I.identity(T.inverse)),"full source lineage");
 need(a.interface.entry==="f17"&&a.interface.physical_words===6&&same(a.interface.parameters.map(p=>p.slice(0,2)),[["r","u64"],["prior","u64"],["epoch","u64"],["current","u64"],["q","u64"],["out","u64"]]),"six full u64 parameters");
 need(same(a.interface.effects,["privilege","atomic","read","write","trap"]),"effects");
 need(same(a.exports,["f0","f1","f2","f3","f4","f17"]),"exact public exports");
 need(a.registration.bytes===80&&a.output.bytes===624&&same(a.output.parts.map(p=>[p.offset,p.bytes]),[[0,464],[464,160]]),"complete extents");
 need(same(a.registration.fields.map(r=>r[0]),[0,8,16,24,32,40,48,56,64,72]),"registration offsets");
 need(a.registration.magic_decimal==="3544411269800087368"&&a.registration.magic_ascii==="HOSREG01","registration magic");
 need(same(a.output.binding_fields.map(r=>r[0]),[0,8,16,24,32,40,48,56,64,72,80,88,96,104,112,120,128,136,144,152,160]),"binding offsets");
 need(a.limits.existing_instruction_budget===65536&&a.limits.existing_block_budget===8192&&a.limits.frame_budget===4&&a.limits.compiler_parameter_limit===16&&a.limits.source_bytes_limit===131072,"original limits");
 need(a.limits.new_entry_depth===3&&a.limits.new_block_instruction_max===50&&a.limits.maximum_block_parameter_words===9,"closure shape");
 need(same(a.limits.new_entry_expanded_structural_bound,{blocks:1457,depth:3,instructions:5528}),"conservative bounds");
 need(same(a.limits.unchanged_parent_f2_block,{block:"start",function:"f2",instructions:66,ordinary_VM_compatibility_claimed:false,reachable_from_new_entry:false}),"old66 block incompatibility");
 need(a.limits.ordinary_VM.includes("cannot execute privileged kernel-tlb")&&a.limits.ordinary_VM.includes("unchanged"),"no ordinary VM qualification");
 need(a.atomic_access.source_permissions.includes("mapped RW")&&a.atomic_access.source_permissions.includes("RMW with write effect")&&a.atomic_access.source_permissions.includes("read-protected"),"CAS requires RW input memory");
 need(a.atomic_access.exclusion.includes("No multiword lock")&&a.atomic_access.exclusion.includes("exclusive stable")&&a.atomic_access.exclusion.includes("real handoff"),"exclusion through handoff");
 need(a.failure.late.includes("partial private payload")&&a.failure.late.includes("initially-zero exclusively-owned")&&a.failure.late.includes("Discard"),"partial late refusal");
 need(a.failure.preexisting_or_external_output.includes("not cleared")&&a.failure.preexisting_or_external_output.includes("return plus"),"dirty marker boundary");
 need(a.failure.atomicity_counterexamples.includes("after the last revalidation")&&a.failure.atomicity_counterexamples.includes("not accepted physical executions"),"concurrency examples not qualification");
 need(a.callers.still_missing.length===5&&a.callers.still_missing.some(s=>s.includes("nonrecycled epoch"))&&a.callers.still_missing.some(s=>s.includes("1960"))&&a.callers.still_missing.some(s=>s.includes("serialized physical transaction"))&&a.callers.still_missing.some(s=>s.includes("default_runtime_connected is false")),"remaining production gaps");
 need(a.callers.new_source_connection.includes("independent entries")&&a.callers.new_source_connection.includes("Do not nest"),"four frame consumers independent");
 for(const [k,v] of Object.entries(a.qualification))need(k==="Git_static_only"?v===true:k==="physical_execution_or_atomic_transaction_proved"?v===false:v===0,"qualification "+k);
 need(a.reference.interpretation.includes("coalesces immutable registration reads")&&a.reference.interpretation.includes("not a complete HIA instruction trace"),"event scope");
 need(T.doc.includes("No existing main243 callback produces this registration automatically")&&T.doc.includes("not IRET authorization"),"doc scope");
 need(T.frame_content.startsWith("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n")&&(T.frame_content.match(/^fn /gm)||[]).length===31,"private helper same-profile precedent");
 return{checks:audit.length,identities:Object.fromEntries(Object.keys(pins).map(r=>[r,I.identity(T[r])])),audit_identity:I.identity(I.canonical(audit)),concrete_contract_blockers:[]};
})(T,I);
const caseReview=(function reviewOwnerCaptureOriginalCases(T,I,stableExpected){
 const audit=[],need=(v,n)=>{audit.push(n);if(!v)throw Error("capture cases: "+n);},same=(a,b)=>I.canonical(a)===I.canonical(b);
 const c=JSON.parse(T.cases),parent=JSON.parse(T.parent_cases),hexWords=hex=>Array.from({length:hex.length/16},(_,j)=>{let n=0n;for(let i=0;i<8;i++)n|=BigInt("0x"+hex.slice(j*16+2*i,j*16+2*i+2))<<BigInt(8*i);return n.toString();});
 need(same(c.counts,{cases:161,external_assumption_counterexamples:2,late_or_output_races:5,retained_plan_successes:71,stable:154}),"original161 census");
 need(same(c.original_plan_cases_identity,I.identity(T.parent_cases)),"parent cases complete identity");
 const retained=c.cases.filter(x=>x.origin.kind==="frozen-logical-plan-reference"),original=parent.cases.filter(x=>x.expected.kind==="OWNER_HANDOFF_PLAN");
 need(retained.length===71&&original.length===71,"71 retained originals");
 retained.forEach((x,i)=>{const p=original[i],binding=parent.images[p.input.binding_image].hex,B=hexWords(binding),Q=hexWords(p.expected.output_hex),active=Number(BigInt(B[2])&1n);
 need(x.origin.case===p.id&&x.origin.binding_image===p.input.binding_image&&x.origin.old_binding_hex===binding,"full retained source "+i);
 need(x.origin.logical_plan_return===p.expected.return_u64&&same(x.request_words,Q)&&same(x.raw_words,Q.slice(18)),"complete retained request/raw "+i);
 need(same(x.registration,["3544411269800087368","1","939536384",B[6],B[7],B[8],B[9],B[10],B[13],B[14]])&&same(x.arguments,["939524096",B[2],B[4],B[11+active],"939528192","939532288"]),"retained full64 registration/arguments "+i);});
 const ref=eval(T.event_reference),spec=eval(T.stable_specification),rows=[],counts={stable:0,publish:0,refuse:0,race_refusals:0,external_publish_counterexamples:0,retained_16aligned_publish:0,retained_8only_refuse:0};
 for(let i=0;i<c.cases.length;i++){
   const x=c.cases[i];need(x.arguments.length===6&&x.registration.length===10&&x.request_words.length===38&&x.raw_words.length===20&&x.output_words.length===78,"whole input shape "+i);
   const rr=ref(x,I),r=rr.summary,atomics=rr.events.filter(e=>e.kind==="cmpxchg64");
   need(r.physical_execution_proved===false&&rr.model_scope.includes("not a HIA trace"),"mathematical scope "+i);
   need(r.logical_changes_outside_private_output===0,"no input value changes "+i);
   need(atomics.length===r.cmpxchg_events&&atomics.every(e=>["address","expected","replacement","observed"].every(k=>typeof e[k]==="string")),"full64 CAS event tuples "+i);
   if(x.perturbations.length===0){
     counts.stable++;const own=stableExpected(x),s=spec(x);
     need(r.published===own.published&&r.return_u64===own.return_u64&&s.published===own.published&&s.return_u64===own.return_u64,"independent stable result "+i);
     if(own.published){
       counts.publish++;for(const k of ["binding_hex","raw_hex","output_hex"])need(r[k]===own[k]&&s[k]===own[k],"complete "+k+" "+i);
       const setters=atomics.filter(e=>/^(binding\[|binding-request\[|raw-output\[|publish-magic$)/.test(e.tag)),out=BigInt(x.arguments[5]);
       need(setters.length===78&&setters.at(-1).tag==="publish-magic"&&setters.at(-1).address===out.toString(),"78 words marker last "+i);
       need(setters.slice(0,-1).every(e=>BigInt(e.address)>out&&BigInt(e.address)+8n<=out+624n),"all payload CAS bounds "+i);
       need(r.binding_hex.slice(304*2,464*2)===r.raw_hex,"whole copied frame equality "+i);
       need(r.cmpxchg_events===257,"coalesced reference CAS count not source trace "+i);
       if(x.origin.kind==="frozen-logical-plan-reference")counts.retained_16aligned_publish++;
     }else{
       counts.refuse++;need(!atomics.some(e=>e.tag==="publish-magic"&&e.observed==="0"&&e.replacement==="3552848952062857032"),"no successful marker on refusal "+i);
       if(x.origin.kind==="frozen-logical-plan-reference"){counts.retained_8only_refuse++;const target=1-Number(BigInt(x.arguments[1])&1n);need(BigInt(x.arguments[3])%16n!==0n||BigInt(x.slot_values[target])%16n!==0n,"retained16 alignment refusal "+i);}
     }
   }else if(x.classification==="external-assumption-counterexample"){
     counts.external_publish_counterexamples++;need(r.published&&r.return_u64!=="0"&&rr.external_changes.length===1&&rr.external_changes[0].phase==="after_revalidate","postcheck external boundary "+i);
   }else{counts.race_refusals++;need(!r.published&&r.return_u64==="0","late or output race refuses "+i);}
   rows.push({id:x.id,classification:x.classification,return_u64:r.return_u64,published:r.published,stage:r.stage,output_hex_identity:I.identity(r.output_hex),events_identity:r.events_identity,cmpxchg_events:r.cmpxchg_events,physical_execution_proved:false});
 }
 need(same(counts,{stable:154,publish:76,refuse:78,race_refusals:5,external_publish_counterexamples:2,retained_16aligned_publish:68,retained_8only_refuse:3}),"precise finite outcomes");
 return{checks:audit.length,counts,rows,rows_identity:I.identity(I.canonical(rows)),audit_identity:I.identity(I.canonical(audit))};
})(T,I,(function independentOwnerCaptureStable(x){
 const U=(1n<<64n)-1n,L=1n<<30n,[r,g,e,current,q,o]=x.arguments.map(BigInt),R=x.registration.map(BigInt),Q=x.request_words.map(BigInt),raw=x.raw_words.map(BigInt),O=x.output_words.map(BigInt);
 const no=()=>({published:false,return_u64:"0"}),span=(p,n)=>p>0n&&p%8n===0n&&p+n<=L,over=(x,y)=>x[0]<y[1]&&y[0]<x[1];
 const intervals=[[r,r+80n],[q,q+304n],[o,o+624n],...R.slice(2,6).map(p=>[p,p+8n])],windows=[[R[8]-16376n,R[8]],[R[9]-16376n,R[9]]],active=Number(g%2n),target=1-active,S=x.slot_values.map(BigInt),f=S[target],h=x.hardware;
 if(![...x.arguments,...x.registration,...x.request_words,...x.raw_words,...x.output_words,x.owner_value,x.epoch_value,...x.slot_values].every(v=>/^(0|[1-9][0-9]*)$/.test(v)&&BigInt(v)<=U))return no();
 if(!span(r,80n)||!span(q,304n)||!span(o,624n)||!span(current,160n)||g>U-2n||e===0n)return no();
 if((BigInt(h.msr)&18446744073709550592n)!==4276094976n||(BigInt(h.apic_id)&4278190080n)!==0n||(BigInt(h.isr)&131072n)!==131072n||(BigInt(h.lvt)&196863n)!==131153n)return no();
 if(R[0]!==3544411269800087368n||R[1]!==1n||R.slice(2,6).some(p=>!span(p,8n))||R[6]>1n||R[7]>1n||R[6]===R[7]||R.slice(8).some(t=>t<=16376n||t>L||t%8n!==0n))return no();
 if(over(windows[0],windows[1])||intervals.some((x,i)=>intervals.slice(i+1).some(y=>over(x,y))||windows.some(y=>over(x,y))))return no();
 const fit=(p,w)=>p>0n&&p%16n===0n&&p>=w[0]&&p+160n<=w[1];
 if(BigInt(x.owner_value)!==g||BigInt(x.epoch_value)!==e||S[active]!==0n||!fit(current,windows[active])||!fit(f,windows[target]))return no();
 if(O.some(v=>v!==0n)||Q[0]!==3544425563450458440n||Q[1]!==1n||Q[4]!==R[6+target]||Q[16]!==0n||Q[17]!==0n||raw.some((v,i)=>v!==Q[18+i]))return no();
 const frames=[];frames[active]=current;frames[target]=f;
 const B=[3552848952062857032n,1n,g,g,e,e,R[3],R[4],R[5],R[6],R[7],frames[0],frames[1],R[8],R[9],S[0],S[1],g+1n,0n,0n];
 const hex=ws=>ws.map(v=>{let h="";for(let i=0;i<8;i++){h+=Number(v&255n).toString(16).padStart(2,"0");v>>=8n;}return h;}).join("");
 return{published:true,return_u64:f.toString(),binding_hex:hex(B)+hex(Q),raw_hex:hex(raw),output_hex:hex(B)+hex(Q)+hex(raw)};
}));
sourceReview.contract_review_pending=false;
return {schema:"heptakernel.owner-capture-independent-peer-complete.v1",status:"STATIC_REVIEW_COMPLETE_NO_CONCRETE_BLOCKER_IN_DECLARED_SCOPE",checks:sourceReview.checks+finiteData.checks+abiReview.checks+caseReview.checks,source_review:sourceReview,finite_data:finiteData,abi_review:abiReview,original_cases:caseReview,effect_record_scope:{source_success_CAS_static_bound:283,reference_success_CAS_events:257,coalesced_registration_reads:26,source_registration_read_sites_on_success:36,reference_registration_reads:10,not_actual_events:true,not_complete_HIA_trace:true},scope:{H:0,Python:0,VM:0,HIA:0,compiler:0,native:0,guest:0,producer:0,main:0,default_runtime_changes:0,whole_file_ordinary_VM_compatibility:false,physical_capture_proved:false},remaining_integration:JSON.parse(T.abi).callers.still_missing};
})
