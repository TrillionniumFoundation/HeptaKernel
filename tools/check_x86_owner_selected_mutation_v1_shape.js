(function inspectOwnerSelectedMutation(source,parent,I){
  "use strict";
  const checks=[];
  function ck(name,ok,detail=null){checks.push({name,ok:!!ok,...(detail===null?{}:{detail})});if(!ok)throw Error(name);}
  const types=["u64","u32","bool"], widths={u64:64,u32:32};
  const sig=s=>s===""?[]:s.split(",").map(x=>{const m=/^([A-Za-z_][A-Za-z_0-9]*):(u64|u32|bool)$/.exec(x);if(!m)throw Error("parameter:"+x);return{name:m[1],type:m[2]};});
  function parse(s){
    const fs={};for(const m of s.matchAll(/^fn (f\d+)\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(start\)\n([\s\S]*?)^end\n/gm)){
      ck("function.unique."+m[1],!fs[m[1]]);
      const blocks={};
      // Read block boundaries without a trailing-whitespace alternative.
      const body=m[4], heads=[...body.matchAll(/^block ([A-Za-z_]\w*)\(([^)]*)\)\n/gm)];
      for(let j=0;j<heads.length;j++){const b=heads[j],e=j+1<heads.length?heads[j+1].index:body.length;const lines=body.slice(b.index+b[0].length,e).split("\n").map(v=>v.trim()).filter(Boolean);blocks[b[1]]={args:sig(b[2]),instructions:lines.slice(0,-1),term:lines.at(-1)};}
      fs[m[1]]={args:sig(m[2]),effects:m[3].split(","),blocks,text:m[0]};
    }return fs;
  }
  ck("parent.identity",I.identity(parent).git_blob==="727763b5328ddfd92fbb1a9892d16e03154e43e4");
  ck("profile.exact",source.split("\n")[0]==="hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf");
  ck("exports.exact",source.split("\n")[1]==="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22,f25,f26)");
  const fs=parse(source),pf=parse(parent);
  ck("function.count",Object.keys(fs).length===27);
  for(let n=0;n<26;n++)ck("retained.full.fn"+n,fs["f"+n].text===pf["f"+n].text);
  const ops=new Set(), calls={},blockCounts={},irCounts={};let maxArgs=0,maxBlock=0,totalBlocks=0,totalIR=0;
  for(const [name,f]of Object.entries(fs)){
    ck(name+".signature_limit",f.args.length<=6);maxArgs=Math.max(maxArgs,f.args.length);
    ck(name+".entry",!!f.blocks.start&&JSON.stringify(f.blocks.start.args)===JSON.stringify(f.args));
    ck(name+".blocks_limit",Object.keys(f.blocks).length<=96);
    calls[name]=[];blockCounts[name]=Object.keys(f.blocks).length;irCounts[name]=0;
    for(const [bn,b]of Object.entries(f.blocks)){
      const key=name+"."+bn,env=new Map();
      ck(key+".parameter_limit",b.args.length<=16);
      maxArgs=Math.max(maxArgs,b.args.length);
      for(const p of b.args){ck(key+".param."+p.name,!env.has(p.name));env.set(p.name,p.type);}
      maxBlock=Math.max(maxBlock,b.instructions.length);
      ck(key+".line_limit",b.instructions.length<=64 || (name==="f2"&&bn==="start"&&b.instructions.length===66&&fs.f2.text===pf.f2.text));
      function known(v){ck(key+".defined."+v,env.has(v));return env.get(v);}
      function edge(label,raw){ck(key+".edge."+label,!!f.blocks[label]);const actual=raw?raw.split(","):[];const want=f.blocks[label].args;ck(key+".edge_arity."+label,actual.length===want.length);actual.forEach((v,i)=>ck(key+".edge_type."+label+"."+i,known(v)===want[i].type));}
      for(const line of b.instructions){
        const m=/^(?:([A-Za-z_]\w*):(u64|u32|bool)|(_)) = ([A-Za-z0-9_.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
        ck(key+".instruction_grammar",!!m,line);const out=m[1]||"_",typ=m[2]||null,op=m[4],argv=m[5]?m[5].split(","):[],attr=m[6]||null;
        ops.add(op);let required=[];
        if(op==="const"){ck(key+".const.arguments",argv.length===0&&out!=="_");const v=/^\{"value":([0-9]+)\}$/.exec(attr||"");ck(key+".const.literal",!!v);ck(key+".const.width",BigInt(v[1])<(1n<<BigInt(widths[typ]||1)));}
        else if(op==="call"){const a=/^\{"function":"(f\d+)"\}$/.exec(attr||"");ck(key+".call.target",!!a&&!!fs[a[1]]);const target=fs[a[1]];ck(key+".call.arity",argv.length===target.args.length);argv.forEach((v,i)=>ck(key+".call.type."+i,known(v)===target.args[i].type));ck(key+".call.result",typ==="u64");required=target.effects;calls[name].push(a[1]);}
        else if(["int.add.wrap","int.sub.wrap","bit.and","bit.or"].includes(op)){ck(key+".integer.op",argv.length===2&&!!widths[typ]&&argv.every(v=>known(v)===typ)&&attr===null);}
        else if(["bool.and","bool.or"].includes(op)){ck(key+".bool.op",argv.length===2&&typ==="bool"&&argv.every(v=>known(v)==="bool")&&attr===null);}
        else if(/^compare\.(eq|ne|lt|le|gt|ge)$/.test(op)){ck(key+".compare",argv.length===2&&typ==="bool"&&known(argv[0])===known(argv[1])&&attr===null);}
        else if(op==="x86.atomic.cmpxchg64"){ck(key+".CAS.signature",typ==="u64"&&argv.length===3&&argv.every(v=>known(v)==="u64")&&attr===null);required=["privilege","atomic","read","write","trap"];}
        else if(op==="x86.fence.mfence"){ck(key+".fence.signature",out==="_"&&argv.length===0&&attr===null);required=["privilege"];}
        else if(op==="x86.msr.read"){ck(key+".MSR.signature",typ==="u64"&&argv.length===1&&known(argv[0])==="u32"&&attr===null);required=["privilege","read","trap"];}
        else if(op==="x86.rflags.read"){ck(key+".RFLAGS.signature",typ==="u64"&&argv.length===0&&attr===null);required=["privilege","read","trap"];}
        else if(op==="x86.mmio.read32"){ck(key+".MMIO.signature",typ==="u32"&&argv.length===1&&known(argv[0])==="u64"&&attr===null);required=["privilege","read","trap"];}
        else ck(key+".closed_opcode",false,op);
        for(const e of required)ck(key+".effect."+e,f.effects.includes(e));
        if(out!=="_"){ck(key+".SSA."+out,!env.has(out));env.set(out,typ);}
      }
      let t;
      if((t=/^ret\((\w+)\)$/.exec(b.term)))ck(key+".return",known(t[1])==="u64");
      else if((t=/^jump (\w+)\(([^)]*)\)$/.exec(b.term)))edge(t[1],t[2]);
      else if((t=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(b.term))){ck(key+".condition",known(t[1])==="bool");edge(t[2],t[3]);edge(t[4],t[5]);}
      else ck(key+".terminator",false,b.term);
      totalIR+=b.instructions.length+1;irCounts[name]+=b.instructions.length+1;totalBlocks++;
    }
  }
  const primitiveOps=[...ops].sort();
  const parentOps=new Set([...parent.matchAll(/ = ([A-Za-z0-9_.]+)\(/g)].map(m=>m[1]));
  for(const op of primitiveOps)ck("opcode.already_in_frozen_registration_parent."+op,parentOps.has(op));
  const mult={f13:78,f15:38,f16:20};
  const costs={},depths={};
  function cost(n,trail=[]){if(costs[n])return costs[n];ck("call.acyclic."+n,!trail.includes(n));let instructions=irCounts[n],blocks=blockCounts[n],depth=1;for(const sub of calls[n]){const v=cost(sub,[...trail,n]);instructions+=v.instructions;blocks+=v.blocks;depth=Math.max(depth,1+v.depth);}const w=mult[n]||1;return costs[n]={instructions:instructions*w,blocks:blocks*w,depth};}
  for(const n of Object.keys(fs)){cost(n);depths[n]=costs[n].depth;}
  const reachable=new Set();function walk(n){if(reachable.has(n))return;reachable.add(n);for(const d of calls[n])walk(d);}walk("f26");
  ck("new_entry.does_not_call.f2",!reachable.has("f2"));
  for(const n of ["f0","f1","f3","f4","f20","f23"])ck("new_entry.reuses_actual."+n,reachable.has(n));
  for(const n of ["f17","f19","f21","f22","f24","f25"])ck("new_entry.no_capture_init_release."+n,!reachable.has(n));
  ck("new_entry.exact_four_words",fs.f26.args.length===4&&fs.f26.args.every(x=>x.type==="u64"));
  const loopProofs={};
  function blockCost(n,bn){const b=fs[n].blocks[bn],v={instructions:b.instructions.length+1,blocks:1};for(const s of b.instructions){const m=/call\(.*\) \{"function":"(f\d+)"\}/.exec(s);if(m){v.instructions+=costs[m[1]].instructions;v.blocks+=costs[m[1]].blocks;}}return v;}
  for(const [n,count,bodyNames]of [["f13",78,["read"]],["f15",38,["copy"]],["f16",20,["read","copy"]]]){
    const exact={instructions:0,blocks:0};
    for(const [bn,m]of [["start",1],["loop",count+1],...bodyNames.map(x=>[x,count]),["yes",1],["no",1]]){const b=blockCost(n,bn);exact.instructions+=b.instructions*m;exact.blocks+=b.blocks*m;}
    ck(n+".whole_bound_covers_extra_loop_test",costs[n].instructions>=exact.instructions&&costs[n].blocks>=exact.blocks);
    loopProofs[n]={finite_count:count,loop_tests:count+1,expanded_path_upper:exact,whole_function_multiplier_upper:costs[n]};
  }
  for(const [n,f]of Object.entries(fs)){
    const visiting=new Set(),done=new Set();
    function visit(bn){if(done.has(bn))return;ck(n+"."+bn+".CFG_no_other_cycle",!visiting.has(bn));visiting.add(bn);
      const term=f.blocks[bn].term,targets=[...term.matchAll(/(?:^jump |^branch \w+ | )(\w+)\(([^)]*)\)/g)].map(x=>x[1]);
      for(const target of targets){if((n==="f13"&&bn==="read"||n==="f15"&&bn==="copy"||n==="f16"&&bn==="copy")&&target==="loop")continue;visit(target);}
      visiting.delete(bn);done.add(bn);
    }visit("start");
    ck(n+".all_blocks_reachable_in_text_CFG",done.size===Object.keys(f.blocks).length);
  }
  ck("budget.frames",Math.max(...Object.values(depths))<=4);
  for(const n of ["f19","f21","f22","f25","f26"])ck(n+".budget.instructions",costs[n].instructions<=65536);
  for(const n of ["f19","f21","f22","f25","f26"])ck(n+".budget.blocks",costs[n].blocks<=8192);
  ck("source.bytes",I.identity(source).bytes<=131072);
  ck("source.lines",source.split("\n").length<=4096);
  ck("public.six_words",fs.f17.args.length===6&&fs.f17.args.every(x=>x.type==="u64"));
  ck("current.raw.160",fs.f9.text.includes('extent:u64 = const() {"value":160}'));
  ck("frames.alignment16",fs.f9.text.includes('m15:u64 = const() {"value":15}'));
  ck("capture.copied_request_frame",fs.f16.text.includes('qb:u64 = const() {"value":304}')&&fs.f16.text.includes('expected:u64 = call(out,qo) {"function":"f7"}'));
  ck("publication.only_magic_last",fs.f17.blocks.publish.instructions.some(x=>x.includes('call(out,zero,magic) {"function":"f8"}'))&&fs.f14.text.includes('offset:u64 = const() {"value":152}')&&!fs.f14.text.includes('offset:u64 = const() {"value":0}'));
  return {schema:"heptakernel.owner-selected-mutation-shape-review.v1",status:"STATIC_TEXT_ONLY",source:I.identity(source),parent:I.identity(parent),checks,summary:{checks:checks.length,functions:27,blocks:totalBlocks,instructions_including_terminators:totalIR,max_parameter_words:maxArgs,max_block_instructions:maxBlock,max_new_block_instructions:Math.max(...Object.entries(fs).filter(([n])=>Number(n.slice(1))>=5).flatMap(([,f])=>Object.values(f.blocks).map(b=>b.instructions.length))),retained_parent_block_exception:{function:"f2",block:"start",instructions:66,reachable_from_new_entry:false,ordinary_VM_compatibility_claimed:false},source_lines:source.split("\n").length,opcodes:primitiveOps,call_depths:depths,conservative_expanded_cost:Object.fromEntries(["f19","f21","f22","f25","f26"].map(n=>[n,costs[n]])),whole_function_cost_multipliers:mult,finite_loop_proofs:loopProofs,new_entry_function_closure:[...reachable].sort((a,b)=>Number(a.slice(1))-Number(b.slice(1))),method:"Every block and both sides of every acyclic branch are included. Whole f13 is multiplied by78, f15 by38 and f16 by20. The repeated start/exit allowance is separately proved to cover the N+1 loop tests. This is a total-cost bound, not a claim that the loop header runs only N times. Every static call includes its complete recursively expanded bound. No instruction has been executed."}};
})
