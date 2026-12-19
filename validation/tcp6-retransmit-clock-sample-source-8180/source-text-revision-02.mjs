// Fixed revision-2 source-text relations; no HIA evaluator or external calls.
// Inputs are four complete immutable ASCII source texts, never executable modules.
function asciiIdentity(raw) {
  if (typeof raw !== "string" || raw.length > 4194304) throw Error("identity input");
  const b = [];
  for (let i=0;i<raw.length;i++){const c=raw.charCodeAt(i);if(c>127)throw Error("non-ASCII identity input");b.push(c);}
  const len=b.length, bitlen=len*8;b.push(128);while(b.length%64!==56)b.push(0);
  const hi=Math.floor(bitlen/4294967296),lo=bitlen>>>0;
  for(const v of [hi,lo])for(let j=3;j>=0;j--)b.push((v>>>(8*j))&255);
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const rr=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let off=0;off<b.length;off+=64){
    const w=new Array(64);
    for(let j=0;j<16;j++)w[j]=((b[off+j*4]<<24)|(b[off+j*4+1]<<16)|(b[off+j*4+2]<<8)|b[off+j*4+3])>>>0;
    for(let j=16;j<64;j++){const x=w[j-15],y=w[j-2],s0=rr(x,7)^rr(x,18)^(x>>>3),s1=rr(y,17)^rr(y,19)^(y>>>10);w[j]=(w[j-16]+s0+w[j-7]+s1)>>>0;}
    let[a,c,d,e,f,g,h,i]=H;
    for(let j=0;j<64;j++){const s1=rr(f,6)^rr(f,11)^rr(f,25),ch=(f&g)^(~f&h),t1=(i+s1+ch+K[j]+w[j])>>>0,s0=rr(a,2)^rr(a,13)^rr(a,22),maj=(a&c)^(a&d)^(c&d),t2=(s0+maj)>>>0;i=h;h=g;g=f;f=(e+t1)>>>0;e=d;d=c;c=a;a=(t1+t2)>>>0;}
    const v=[a,c,d,e,f,g,h,i];for(let j=0;j<8;j++)H[j]=(H[j]+v[j])>>>0;
  }
  return {bytes:len,sha256:H.map(x=>x.toString(16).padStart(8,"0")).join("")};
}
const PINS={
  "candidate": {
    "git_blob": "dbaac9aaafb69b2f6b06f4d30735315eb20a5112",
    "bytes": 70385,
    "sha256": "7c2903bafa53ac7abc814c6acf45124b4875a87989cfcc9ad11f4d3b2cbd649d"
  },
  "prior": {
    "git_blob": "4044f69d51082e9ec96a1403e619357268b37ec7",
    "bytes": 70453,
    "sha256": "2afc075377bbd4c97b540cf0ea66a0d7b34b713c156962062c7d1584ee8bce9b"
  },
  "tcp": {
    "git_blob": "c10243ef213b11859d370be0f95cc8927dc3fe6b",
    "bytes": 60080,
    "sha256": "9e73fc2b132b2d7a5a1b3c217f362eec4adc53213cf5d1f7ad28209cff31b9fb"
  },
  "clock": {
    "git_blob": "fd62a29499723da488ab0cb7093c48f5b6021810",
    "bytes": 64868,
    "sha256": "7d88d828f8fe84f45c91a4ecaf47b171357b5854bc30ae01aa364813b27dbd54"
  }
};
const EDITS=[
  [
    "header",
    "hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n",
    "hia-asm.v1 hepta.hia.program.kernel-buf.v1 selfhost_elf\n"
  ],
  [
    "entry_signature",
    "fn native_tcp6_retransmit_clock_sample(start_owner:readbuf,start_output:mutbuf,start_timer:mutbuf,start_clock_state:u64) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\n",
    "fn native_tcp6_retransmit_clock_sample(start_owner:readbuf,start_output:mutbuf,start_timer:mutbuf) -> (u64) effects(privilege,atomic,read,write,trap) entry(start)\n"
  ],
  [
    "start_parameters",
    "block start(start_owner:readbuf,start_output:mutbuf,start_timer:mutbuf,start_clock_state:u64)\n",
    "block start(start_owner:readbuf,start_output:mutbuf,start_timer:mutbuf)\n"
  ],
  [
    "shape_phi",
    "  branch shapes_valid operation(start_owner,start_output,start_timer,start_clock_state) refused()\n",
    "  branch shapes_valid operation(start_owner,start_output,start_timer) refused()\n"
  ],
  [
    "operation_parameters",
    "block operation(op_owner:readbuf,op_output:mutbuf,op_timer:mutbuf,op_clock_state:u64)\n",
    "block operation(op_owner:readbuf,op_output:mutbuf,op_timer:mutbuf)\n"
  ],
  [
    "operation_phi",
    "  branch operation_valid sample(op_owner,op_output,op_timer,op_clock_state,operation_value) refused()\n",
    "  branch operation_valid sample(op_owner,op_output,op_timer,operation_value) refused()\n"
  ],
  [
    "sample_parameters",
    "block sample(sample_owner:readbuf,sample_output:mutbuf,sample_timer:mutbuf,sample_clock_state:u64,sample_operation:u64)\n",
    "block sample(sample_owner:readbuf,sample_output:mutbuf,sample_timer:mutbuf,sample_operation:u64)\n"
  ],
  [
    "fixed_clock_address",
    "  sampled_epoch:u64 = call(sample_clock_state) {\"function\":\"f13\"}\n",
    "  fixed_clock_state:u64 = const() {\"value\":5373952}\n  sampled_epoch:u64 = call(fixed_clock_state) {\"function\":\"f13\"}\n"
  ]
];

export function inspectClockSampleRevision2(input) {
  let checks=0;
  const need=(v,label)=>{if(!v)throw Error(label);checks++;};
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const split=s=>s?s.split(","):[];
  const params=s=>split(s).map(x=>{const m=/^([A-Za-z_][A-Za-z_0-9]*):([A-Za-z_][A-Za-z_0-9]*)$/.exec(x);need(m,"typed parameter");return{name:m[1],type:m[2]};});
  const functions=raw=>{
    const matches=[...raw.matchAll(/^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^\n]*)\) -> \(([^\n]*)\) effects\(([^\n]*)\) entry\((\w+)\)\n[\s\S]*?^end\n/gm)];
    need(matches.length===raw.split("\n").filter(x=>x.startsWith("fn ")).length,"complete function delimiters");
    need(new Set(matches.map(m=>m[1])).size===matches.length,"unique function names");
    for(let i=1;i<matches.length;i++)need(matches[i-1].index+matches[i-1][0].length===matches[i].index,"complete adjacent bodies");
    need(matches.length>0&&matches.at(-1).index+matches.at(-1)[0].length===raw.length,"complete module tail");
    return matches.map(m=>({name:m[1],params:params(m[2]),result:split(m[3]),effects:split(m[4]),entry:m[5],raw:m[0],offset:m.index}));
  };
  need(same(Object.keys(input).sort(),Object.keys(PINS).sort()),"four fixed inputs only");
  const whole_inputs={};
  for(const [role,pin]of Object.entries(PINS)){const id=asciiIdentity(input[role]);need(id.bytes===pin.bytes&&id.sha256===pin.sha256,"whole source "+role);whole_inputs[role]={...pin};}
  let changed=input.prior;const edits=[];
  for(const [name,before,after]of EDITS){const offset=changed.indexOf(before);need(offset>=0&&changed.indexOf(before,offset+1)<0,"unique edit "+name);edits.push({name,offset_in_sequential_before:offset,before,after});changed=changed.slice(0,offset)+after+changed.slice(offset+before.length);}
  need(changed===input.candidate,"complete forward equality");
  let inverse=changed;for(const e of [...edits].reverse()){need(inverse.slice(e.offset_in_sequential_before,e.offset_in_sequential_before+e.after.length)===e.after,"inverse span "+e.name);inverse=inverse.slice(0,e.offset_in_sequential_before)+e.before+inverse.slice(e.offset_in_sequential_before+e.after.length);}
  need(inverse===input.prior,"complete inverse equality");
  const before=functions(input.prior),after=functions(input.candidate),tcp=functions(input.tcp),clock=functions(input.clock);
  const clockNames=["clock_status","clock_admit","f13","irq_load","irq_store"];
  need(before.length===24&&after.length===24&&tcp.length===18&&clock.length===28,"fixed whole inventories");
  const inherited=tcp.concat(clockNames.map(name=>{const f=clock.find(f=>f.name===name);need(f,"selected clock definition");return f;}));
  need(after[0].name==="native_tcp6_retransmit_clock_sample","new first function");
  for(let i=0;i<inherited.length;i++){need(after[i+1].raw===inherited[i].raw,"whole inherited "+inherited[i].name);need(after[i+1].raw===before[i+1].raw,"whole prior suffix "+i);}
  need(input.candidate.slice(0,after[0].offset)==="hia-asm.v1 hepta.hia.program.kernel-buf.v1 selfhost_elf\nexports(native_tcp6_retransmit_clock_sample)\n","exact public header");
  need(!/^import /m.test(input.candidate),"no imports");
  const signatures=new Map(after.map(f=>[f.name,f]));
  const allCalls=[],allEdges=[],globalSSA=[],wholeFunctions=[],counts={functions:24,blocks:0,operations:0,calls:0,edges:0,phi_arguments:0};
  let newEntry=null;
  for(let fi=0;fi<after.length;fi++){
    const f=after[fi],lines=f.raw.split("\n"),types=new Map(),blocks=new Map(),statements=[];
    let current=null,ops=0;
    for(let li=1;li<lines.length;li++){
      const line=lines[li];if(!line||line==="end")continue;
      const b=/^block (\w+)\(([^)]*)\)$/.exec(line);
      if(b){need(!blocks.has(b[1]),"unique block "+f.name);current={name:b[1],params:params(b[2]),lines:[],terminal:false};blocks.set(current.name,current);for(const p of current.params){need(!types.has(p.name),"unique global SSA "+f.name+"."+p.name);types.set(p.name,p.type);}continue;}
      need(current,"statement follows block");
      need(!current.terminal,"no statement after terminator "+f.name);
      current.lines.push(line);statements.push({block:current.name,line});
      if(/^  (branch |jump |ret\()/.test(line)){current.terminal=true;continue;}
      const a=/^  ([A-Za-z_]\w*):(\w+) = ([A-Za-z_][\w.]*)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
      const bare=/^  _ = ([A-Za-z_][\w.]*)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
      need(a||bare,"fixed source assignment syntax "+f.name);
      if(a){need(!types.has(a[1]),"unique global SSA "+f.name+"."+a[1]);types.set(a[1],a[2]);}
      ops++;
    }
    need(blocks.size>0&&blocks.has(f.entry),"entry block exists");
    need(same(blocks.get(f.entry).params,f.params),"function/entry parameters");
    need([...blocks.values()].every(b=>b.terminal),"all blocks terminated");
    const callRows=[],edgeRows=[];
    for(const {block,line}of statements){
      const a=/^  ([A-Za-z_]\w*):(\w+) = ([A-Za-z_][\w.]*)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
      if(a&&a[3]==="call"){
        const m=/^\{"function":"(\w+)"\}$/.exec(a[5]??"");need(m,"exact call metadata");
        const target=signatures.get(m[1]),args=split(a[4]);need(target,"complete private call closure");
        need(args.length===target.params.length,"call arity");
        const actualTypes=args.map(x=>{need(types.has(x),"defined call argument");return types.get(x);});
        need(same(actualTypes,target.params.map(x=>x.type)),"call parameter types");
        need(same([a[2]],target.result),"call return type");
        need(target.effects.every(e=>f.effects.includes(e)),"callee effects subset");
        const row={caller:f.name,block,target:target.name,arguments:args,types:actualTypes,result:{name:a[1],type:a[2]},callee_effects:target.effects};callRows.push(row);allCalls.push(row);
      }
      let branches=[];const br=/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line),j=/^  jump (\w+)\(([^)]*)\)$/.exec(line);
      if(br){need(types.get(br[1])==="bool","branch predicate type");branches=[{to:br[2],args:split(br[3])},{to:br[4],args:split(br[5])}];}
      else if(j)branches=[{to:j[1],args:split(j[2])}];
      else if(line.startsWith("  ret(")){const rr=/^  ret\(([^)]*)\)$/.exec(line);need(rr,"return syntax");need(same(split(rr[1]).map(x=>types.get(x)),f.result),"return types");}
      for(const edge of branches){need(blocks.has(edge.to),"edge target exists");need(same(edge.args.map(x=>types.get(x)),blocks.get(edge.to).params.map(x=>x.type)),"phi arity/types");const row={function:f.name,from:block,...edge};edgeRows.push(row);allEdges.push(row);counts.phi_arguments+=edge.args.length;}
    }
    counts.blocks+=blocks.size;counts.operations+=ops;counts.calls+=callRows.length;counts.edges+=edgeRows.length;
    globalSSA.push({function:f.name,blocks:blocks.size,definitions:types.size});
    const origin=fi===0?null:inherited[fi-1];
    wholeFunctions.push({name:f.name,role:fi===0?"new_entry":fi<=18?"tcp_parent":"clock_parent",candidate_offset:f.offset,...asciiIdentity(f.raw),...(origin?{parent_offset:origin.offset}:{})});
    if(fi===0){
      need(same(f.params.map(p=>p.type),["readbuf","mutbuf","mutbuf"])&&same(f.result,["u64"]),"six-word public signature");
      need(same(f.effects,["privilege","atomic","read","write","trap"]),"new effects");
      need(blocks.size===6&&ops===26&&callRows.length===3&&edgeRows.length===6&&types.size===42,"new entry exact counts");
      need(same([...blocks.keys()],["start","operation","sample","invoke","clock_refused","refused"]),"new exact CFG");
      const available=new Map();
      for(const b of blocks.values()){
        const local=new Map(b.params.map(p=>[p.name,p.type]));available.set(b.name,local);
        for(const line of b.lines){
          const a=/^  (\w+):(\w+) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
          if(a){
            const [,name,type,op,argtext,meta]=a,args=split(argtext),ts=args.map(x=>{need(local.has(x),"new local use-before-definition");return local.get(x);});
            if(op==="const"){need(args.length===0,"constant no arguments");const c=/^\{"value":([0-9]+)\}$/.exec(meta??"");need(c,"exact decimal const");const n=BigInt(c[1]);need(n>=0n&&n<=(1n<<64n)-1n,"u64/usize constant domain");need(["u64","usize"].includes(type),"const scalar type");}
            else if(op==="buffer.len")need(["readbuf","mutbuf"].includes(ts[0])&&ts.length===1&&type==="usize","buffer length type");
            else if(op.startsWith("compare."))need(["compare.eq","compare.ge","compare.le","compare.lt"].includes(op)&&ts.length===2&&ts[0]===ts[1]&&["usize","u64"].includes(ts[0])&&type==="bool","comparison types");
            else if(op==="bool.and")need(same(ts,["bool","bool"])&&type==="bool","bool type");
            else if(op==="call"){const target=/^\{"function":"(\w+)"\}$/.exec(meta)[1];need(["tc_get","f13","rt_main"].includes(target),"only declared new calls");}
            else if(op==="int.cast")need(same(ts,["u32"])&&type==="u64"&&meta==='{"mode":"wrap"}',"unsigned widening cast");
            else need(false,"no other new operation");
            local.set(name,type);
          }else{
            const names=line.startsWith("  branch ")?line.slice(9).match(/\b[A-Za-z_]\w*\b/g):line.slice(6).match(/\b[A-Za-z_]\w*\b/g);
            if(line.startsWith("  branch ")){for(const row of edgeRows.filter(e=>e.from===b.name))for(const arg of row.args)need(local.has(arg),"new edge local argument");}
            else if(line.startsWith("  ret("))for(const arg of split(line.slice(6,-1)))need(local.has(arg),"new return local");
            else need(false,"new terminal syntax");
          }
        }
      }
      need(f.raw.includes('fixed_clock_state:u64 = const() {"value":5373952}'),"only admitted fixed address");
      need(!f.raw.includes("sample_clock_state")&&!f.raw.includes("start_clock_state"),"no public address");
      need(!/byte\.store|buffer\.store|loan\.|int\.store/.test(f.raw),"no direct new writes");
      newEntry={...asciiIdentity(f.raw),blocks:[...blocks.values()].map(b=>({name:b.name,params:b.params,lines:b.lines})),typed_calls:callRows,edges:edgeRows,definitions:types.size,operations:ops};
    }
  }
  need(same(counts,{functions:24,blocks:136,operations:1362,calls:204,edges:157,phi_arguments:430}),"complete exact source inventory");
  const reachable=new Set(["native_tcp6_retransmit_clock_sample"]);let growth=true;while(growth){growth=false;for(const c of allCalls)if(reachable.has(c.caller)&&!reachable.has(c.target)){reachable.add(c.target);growth=true;}}
  need(reachable.size===23&&!reachable.has("tcp6_retransmit"),"retained old entry is not called");
  const L=(1n<<64n)-18n,Emax=L-1n,floor=(1n<<64n)-16n,max=(1n<<64n)-1n,U32=(1n<<32n)-1n;
  need(Emax<floor&&floor<max&&U32<floor,"full-width status separation");
  return {schema:"heptakernel.tcp6-clock-sample-source-revision-02.v1",status:"FIXED_REVISION_02_SOURCE_TEXT_RELATIONS_PASS",checks,whole_inputs,edits,whole_forward_equal:true,whole_inverse_equal:true,counts,whole_functions:wholeFunctions,global_SSA:globalSSA,typed_calls:allCalls,typed_phi_edges:allEdges,new_entry:newEntry,reachable_from_export:[...reachable],retained_uncalled_entry:"tcp6_retransmit",integer_facts:{limit_max:L.toString(),normal_epoch_max:Emax.toString(),clock_error_floor:floor.toString(),bad:max.toString(),tcp_u32_max:U32.toString(),condition:"Normal sampling additionally requires all unchanged clock predicates and the physical/normal-return premises; lower values do not prove TCP-state acceptance."},scope:{source_text_only:true,new_source_inspection_calls:1,prior_inspection_replayed:false,hia_evaluation:false,compiler_execution:false,overlay_execution:false,target_execution:false,device_access:false,guest_execution:false,machine_ABI_qualified:false}};
}
