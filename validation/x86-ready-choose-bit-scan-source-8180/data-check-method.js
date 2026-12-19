/* SPDX-License-Identifier: GPL-2.0-only
 * Static grammar/type/CFG checks over one scalar source, plus independent
 * integer data comparisons. This does not execute HIA, Python, or native code.
 */
function checkReadyCandidateStructure(source) {
  const need = (ok, text) => { if (!ok) throw new Error(text); };
  const lines = source.trimEnd().split("\n");
  need(lines.shift() === "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf", "existing scalar profile");
  need(lines.shift() === "exports(native_x86_ready_choose_bit_scan)", "one dedicated scalar export");
  need(lines.shift() === "import native_linux_fls64(u64) -> (u32) effects(trap)", "one exact existing provider import");
  const header = lines.shift();
  need(header === "fn native_x86_ready_choose_bit_scan(ready:u64,count:u64,current:u64) -> (u64) effects(trap) entry(start)",
       "unchanged scalar selector argument and result widths");
  need(lines.pop() === "end", "complete scalar function EOF");
  const parseParams = text => text === "" ? [] : text.split(",").map(item => {
    const match = /^([A-Za-z_][A-Za-z_0-9]*):(u64|u32|bool)$/.exec(item);
    need(match !== null, "typed block parameter");
    return {name:match[1],type:match[2]};
  });
  const blocks = new Map(), allNames = new Set();
  let current;
  for (const line of lines) {
    const head = /^block ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(line);
    if (head) {
      need(!blocks.has(head[1]), "unique block");
      current = {name:head[1],params:parseParams(head[2]),instructions:[],terminal:null,edges:[],calls:0};
      blocks.set(current.name,current);
    } else {
      need(current && /^  \S/.test(line) && current.terminal === null, "whole instruction before one block terminator");
      if (/^  (branch |ret\()/.test(line)) current.terminal = line.trim();
      else current.instructions.push(line.trim());
    }
  }
  need(blocks.has("start") && blocks.size <= 16, "bounded scalar CFG");
  let operations=0, importedCalls=0;
  const opCounts={}, constants=[];
  for (const block of blocks.values()) {
    const names = new Map();
    const define=(name,type)=>{need(!names.has(name),"SSA definition unique within block");names.set(name,type);allNames.add(name);};
    for(const row of block.params) define(row.name,row.type);
    const type=name=>{need(names.has(name),"operand defined in this block: "+name);return names.get(name);};
    for(const line of block.instructions) {
      const match=/^([A-Za-z_][A-Za-z_0-9]*):(u64|u32|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line);
      need(match!==null,"complete ordinary typed instruction");
      const [,name,result,op,argtext,attrs]=match,args=argtext?argtext.split(","):[];
      const ts=args.map(type);
      operations++;opCounts[op]=(opCounts[op]||0)+1;
      if(op==="const") {
        const value=/^\{"value":([0-9]+)\}$/.exec(attrs||"");
        need(args.length===0&&value&&result!=="bool","whole unsigned integer constant");
        need(BigInt(value[1])<(1n<<BigInt(result==="u64"?64:32)),"constant fits its type");
        constants.push({name,type:result,value:value[1]});
      } else if(op.startsWith("compare.")) {
        need(["compare.eq","compare.ne","compare.lt","compare.le"].includes(op)&&args.length===2&&
          ts[0]===ts[1]&&ts[0]==="u64"&&result==="bool"&&!attrs,"unsigned scalar comparison");
      } else if(op==="bool.and") {
        need(args.length===2&&ts.every(x=>x==="bool")&&result==="bool"&&!attrs,"Boolean conjunction");
      } else if(["bit.and","int.add.wrap","int.sub.wrap","int.shl.checked","int.shr.checked"].includes(op)) {
        need(args.length===2&&ts.every(x=>x==="u64")&&result==="u64"&&!attrs,"ordinary u64 arithmetic/bit operation");
      } else if(op==="call") {
        need(args.length===1&&ts[0]==="u64"&&result==="u32"&&attrs==='{"function":"native_linux_fls64"}',
             "only one typed provider edge");
        block.calls++;importedCalls++;
      } else if(op==="int.cast") {
        need(args.length===1&&ts[0]==="u32"&&result==="u64"&&attrs==='{"mode":"wrap"}',
             "exact unsigned32-to64 widening");
      } else throw Error("non-scalar or unreviewed operation: "+op);
      define(name,result);
    }
    const edge=(name,argsText)=>{
      need(blocks.has(name),"declared successor block");
      const args=argsText?argsText.split(","):[],target=blocks.get(name);
      need(args.length===target.params.length&&args.every((arg,i)=>type(arg)===target.params[i].type),
           "complete successor argument types");
      block.edges.push(name);
    };
    const branch=/^branch ([A-Za-z_][A-Za-z_0-9]*) ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\) ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)$/.exec(block.terminal||"");
    if(branch){need(type(branch[1])==="bool","Boolean branch");edge(branch[2],branch[3]);edge(branch[4],branch[5]);}
    else {const ret=/^ret\(([A-Za-z_][A-Za-z_0-9]*)\)$/.exec(block.terminal||"");
      need(ret&&type(ret[1])==="u64","whole scalar return");
    }
  }
  const visiting=new Set(),visited=new Set(),memo=new Map();
  function walk(name){
    need(!visiting.has(name),"candidate CFG has no cycle");
    if(memo.has(name))return memo.get(name);
    visiting.add(name);visited.add(name);
    const row=blocks.get(name),children=row.edges.map(walk);
    const result={blocks:1+Math.max(0,...children.map(x=>x.blocks)),
                  calls:row.calls+Math.max(0,...children.map(x=>x.calls))};
    visiting.delete(name);memo.set(name,result);return result;
  }
  const maximum=walk("start");
  need(visited.size===blocks.size&&maximum.calls===1&&importedCalls===1,"all blocks reachable; at most one provider call");
  return {status:"STATIC_SCALAR_STRUCTURE_PASS",functions:1,blocks:blocks.size,typed_operations:operations,
    distinct_ssa_names:allNames.size,operations:opCounts,constants,
    maximum_cfg_blocks_per_path:maximum.blocks,maximum_provider_calls_per_path:maximum.calls,
    all_blocks_syntactically_reachable:true,unchecked_or_memory_operations:0,
    checked_shift_path_bounds:"Manual proof: count<64 on checkbits, and current<63 before tail computes current+1.",
    source_or_native_executions:0};
}
function checkReadyScalarData() {
  const U64=(1n<<64n)-1n, need=(ok,text)=>{if(!ok)throw new Error(text);};
  let state=0x8180d8ff3474d870n, fingerprint=0xcbf29ce484222325n;
  const groups={}, outcomes={selected:0,idle:0,invalid:0};
  let cases=0, providerContractApplications=0, fairnessCycles=0, fairnessTransitions=0;
  const fls64Contract=x=>{need(x>0n&&x<=U64,"positive mathematical provider argument");return BigInt(x.toString(2).length);};
  function candidateProjection(ready,count,current) {
    need([ready,count,current].every(x=>typeof x==="bigint"&&0n<=x&&x<=U64),"three unsigned64 data inputs");
    if(count===0n||count>64n||current>=count) return {value:65n,argument:null};
    if(count<64n&&(ready>>count)!==0n) return {value:65n,argument:null};
    if(ready===0n) return {value:64n,argument:null};
    let chosen=ready;
    if(current!==63n){
      const next=current+1n;
      need(next>=1n&&next<=63n,"candidate checked-shift data range");
      const boundary=1n<<next;
      const suffix=ready&((-boundary)&U64);
      if(suffix!==0n)chosen=suffix;
    }
    const onehot=chosen&((-chosen)&U64);
    need(onehot!==0n&&(onehot&(onehot-1n))===0n,"one positive selected bit");
    return {value:fls64Contract(onehot)-1n,argument:onehot};
  }
  // This is the unchanged original oracle's arithmetic rule, translated to
  // integer data: enumerate ready indices and minimize cyclic distance.
  function originalOracle(mask,n,cur) {
    if(n<1n||n>64n||cur<0n||cur>=n||(mask>>n)!==0n)return 65n;
    let chosen=64n,distance=65n;
    for(let index=0n;index<n;index++){
      if((mask&(1n<<index))===0n)continue;
      const candidateDistance=(index-cur-1n+n)%n;
      if(candidateDistance<distance){distance=candidateDistance;chosen=index;}
    }
    return chosen;
  }
  function next(){
    state^=(state<<13n)&U64;state^=state>>7n;state^=(state<<17n)&U64;state&=U64;
    return state;
  }
  function fold(word){
    for(let shift=0n;shift<64n;shift+=8n){
      fingerprint^=(word>>shift)&255n;
      fingerprint=(fingerprint*0x100000001b3n)&U64;
    }
  }
  function check(group,mask,n,cur){
    need(cases<600000,"finite scalar data recipe");
    const projected=candidateProjection(mask,n,cur), expected=originalOracle(mask,n,cur);
    need(projected.value===expected,"scalar result mismatch in "+group);
    if(projected.argument!==null){providerContractApplications++;outcomes.selected++;}
    else if(projected.value===64n)outcomes.idle++;else outcomes.invalid++;
    groups[group]=(groups[group]||0)+1;
    for(const word of [mask,n,cur,projected.value])fold(word);
    cases++;return projected.value;
  }
  for(let width=1;width<=12;width++)
    for(let mask=0;mask<2**width;mask++)
      for(let current=0;current<width;current++)
        check("exhaustive_widths_1_through_12",BigInt(mask),BigInt(width),BigInt(current));
  for(let width=1;width<=64;width++){
    const n=BigInt(width),all=(1n<<n)-1n;
    for(let current=0;current<width;current++){
      const cur=BigInt(current);
      for(const mask of [0n,all,1n<<cur,1n<<((cur+1n)%n),1n<<(n-1n)])
        check("all_width_boundary_masks",mask,n,cur);
      if(width<64)check("invalid_upper_bit",1n<<n,n,cur);
    }
    for(const mask of [0n,1n,U64]){
      check("invalid_current",mask,n,n);
      check("invalid_current",mask,n,U64);
    }
    for(let sample=0;sample<128;sample++){
      const mask=next()&all,initial=next()%n;
      check("deterministic_mask_samples",mask,n,initial);
      if(mask!==0n){
        const wanted=new Set();
        for(let index=0n;index<n;index++)if(mask&(1n<<index))wanted.add(index.toString());
        const visited=new Set();let current=initial;
        for(let step=0;step<wanted.size;step++){
          const value=check("stable_mask_fairness",mask,n,current);
          need(!visited.has(value.toString()),"no repeated task before one complete ready cycle");
          visited.add(value.toString());current=value;fairnessTransitions++;
        }
        need(visited.size===wanted.size&&[...wanted].every(x=>visited.has(x)),"every ready task visited once");
        fairnessCycles++;
      }
    }
  }
  for(let low=0n;low<64n;low++)
    for(let high=low;high<64n;high++)
      for(let current=0n;current<64n;current++)
        check("all_u64_one_two_bit_masks_all_cursors",(1n<<low)|(1n<<high),64n,current);
  for(const count of [0n,65n,U64])
    for(const mask of [0n,1n,U64])
      for(const current of [0n,63n,U64])
        check("invalid_count",mask,count,current);
  return {schema:"heptakernel.ready-choose-scalar-data.v1",status:"MATHEMATICAL_DATA_COMPARISONS_PASS",
    cases,groups,outcomes,provider_contract_applications:providerContractApplications,
    fairness_cycles:fairnessCycles,fairness_transitions:fairnessTransitions,
    seed_hex:"8180d8ff3474d870",terminal_seed_hex:state.toString(16).padStart(16,"0"),
    transcript_fnv1a64:fingerprint.toString(16).padStart(16,"0"),
    transcript_format:"Each case folds ready,count,current,projected_result as four little-endian u64 words in recipe order.",
    original_oracle_rule_preserved:true,original_native_fixture_replayed:false,
    candidate_HIA_executed:false,provider_HIA_executed:false,Python_executed:false,
    native_executed:false,source_structure_execution:false,compiler_invocations:0,
    claim:"Integer projection compared to the original cyclic-distance oracle. Static source relation and manual full-domain argument remain distinct from compilation or execution.",
    runtime_qualified:false,full_linux_acceptance:"HOLD"};
}

function validateReadyChooseCandidate(inputs,H) {
  const fixed = [
  {
    "path": "src/x86_ready_choose_bit_scan.hepta.in",
    "bytes": 2291,
    "sha256": "ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa",
    "git_blob": "e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c"
  },
  {
    "path": "src/linux_bit_scan.hepta.in",
    "bytes": 2118,
    "sha256": "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
    "git_blob": "e14280f013433cae97b001e80c2accbfbb2a4f32"
  },
  {
    "path": "src/x86_native_ready_bitmap.hepta",
    "bytes": 2125,
    "sha256": "a1ad215c6d569f077f7d9e9d2fb06140aab1a19fb4020b1eafb94c40370e0b6c",
    "git_blob": "812fd7d44ac55100673a2645baef756902201904"
  },
  {
    "path": "tests/test_x86_native_ready_bitmap.py",
    "bytes": 4829,
    "sha256": "bc8cb8587046416ece4b49fa8e272cd8792373be9138d24b9da3971a4acb1b59",
    "git_blob": "9ae40fb1359d7ce1f65410d0496989e0781e038c"
  }
];
  const need=(ok,text)=>{if(!ok)throw new Error(text);};
  need(Array.isArray(inputs)&&inputs.length===fixed.length&&new Set(inputs.map(row=>row.path)).size===fixed.length,
       "exact complete scalar source inputs");
  const texts=new Map(),observed=[];
  for(const wanted of fixed) {
    const row=inputs.find(item=>item.path===wanted.path);
    need(row&&typeof row.source==="string","whole explicit source text");
    const actual=H.identityData(H.utf8Data(row.source));
    need(actual.bytes===wanted.bytes&&actual.sha256===wanted.sha256&&actual.git_blob===wanted.git_blob,
         "whole fixed source identity: "+wanted.path);
    texts.set(wanted.path,row.source);observed.push({...wanted});
  }
  const candidate=texts.get("src/x86_ready_choose_bit_scan.hepta.in");
  const old=texts.get("src/x86_native_ready_bitmap.hepta");
  const gate=text=>text.slice(text.indexOf("block start("),text.indexOf("\nblock width("));
  need(gate(candidate)===gate(old),"entire original count/current admission block unchanged");
  const original=texts.get("tests/test_x86_native_ready_bitmap.py");
  const start=original.indexOf("def oracle("),end=original.indexOf("\ndef worker",start);
  need(start>=0&&end>start,"whole original pure oracle definition as data");
  const oracle=original.slice(start,end),oracleId=H.identityData(H.utf8Data(oracle));
  need(oracleId.git_blob==="2c688d8d168525932e00a01d3510a5d4bf8c1ff7"&&oracleId.bytes===240,
       "unchanged complete original oracle definition");
  return {schema:"heptakernel.ready-choose-bit-scan-source-data-check.v1",status:"SOURCE_STRUCTURE_AND_MATHEMATICAL_DATA_PASS",
    inputs:observed,structure:checkReadyCandidateStructure(candidate),arithmetic:checkReadyScalarData(),
    source_relation:{original_admission_block_byte_equal:true,original_oracle_definition:oracleId,
      provider_import:"native_linux_fls64(u64) -> (u32) effects(trap)",provider_source_unchanged:true},
    executions:{Python:0,HIA_source_model:0,HIA_compiler:0,native:0,guest:0,workflow_activation:0,ref_updates:0},
    actual_kernel_callers_changed:0,actual_caller_adoption_qualified:false,runtime_qualified:false,full_linux_acceptance:"HOLD"};
}
