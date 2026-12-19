function reviewReadyBddSources(input, H) {
  const pins = {
    v1: {bytes:26549, sha256:"3f6806e47d59be62d329e07d3092ea9c767154344b272c8c1acb4993de01e0aa", git_blob:"b79f17ea22737f8f8fe130acd2ac39187dc5b36c"},
    v2: {bytes:27865, sha256:"3145d32d265fe4f7337ca549a07a80b25aa28e3951591b7b60e1814326418715", git_blob:"b6d2fbed87a89ca7db6c27713502fef1aaac2da0"},
    legacy: {bytes:7333, sha256:"dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e", git_blob:"e84c5d490e0d556a386af425a5f10414087d9bba"},
    selector: {bytes:2291, sha256:"ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa", git_blob:"e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c"},
    provider: {bytes:2118, sha256:"f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e", git_blob:"e14280f013433cae97b001e80c2accbfbb2a4f32"}
  };
  function need(ok, message) { if (!ok) throw new Error(message); }
  function id(text) { return H.identityData(H.utf8Data(text)); }
  need(Object.keys(input).sort().join(",") === Object.keys(pins).sort().join(","), "exact inputs");
  const inputs = {};
  for (const [name, pin] of Object.entries(pins)) {
    need(typeof input[name] === "string", "whole text "+name);
    inputs[name]=id(input[name]);
    for (const key of ["bytes","sha256","git_blob"]) need(inputs[name][key]===pin[key], "whole input "+name+"/"+key);
  }
  function sections(text) {
    const p=text.indexOf("\ndef prove(raws):\n"), m=text.indexOf("\ndef main():\n");
    need(p>0 && m>p && text.indexOf("\ndef prove(raws):\n",p+1)<0 && text.indexOf("\ndef main():\n",m+1)<0, "unique boundaries");
    return {prefix:text.slice(0,p), prove:text.slice(p,m), main:text.slice(m)};
  }
  const a=sections(input.v1), b=sections(input.v2);
  need(a.prefix===b.prefix,"complete engine/parser/control prefix unchanged");
  const oldSchema='"schema": "heptakernel.ready-selector-source-bdd-equivalence.v1"';
  const newSchema='"schema": "heptakernel.ready-selector-source-bdd-equivalence.v2"';
  need(a.main.split(oldSchema).length===2 && b.main===a.main.replace(oldSchema,newSchema), "only main initial schema change");
  const forward=a.prefix+b.prove+a.main.replace(oldSchema,newSchema);
  const inverse=b.prefix+a.prove+b.main.replace(newSchema,oldSchema);
  need(forward===input.v2 && inverse===input.v1,"whole forward and inverse");
  const unchangedDefinitions=[...a.prefix.matchAll(/^(?:def|class) ([A-Za-z_][A-Za-z_0-9]*)[(:]/gm)].map(m=>m[1]);
  function selected(text,name) {
    const lines=text.split("\n");
    need(lines.pop()==="","final LF");
    const starts=[];
    for(let i=0;i<lines.length;i++) if(lines[i].startsWith("fn "+name+"(")) starts.push(i);
    need(starts.length===1,"unique selected function "+name);
    const first=starts[0], end=lines.indexOf("end",first+1);
    need(end>first && !lines.slice(first+1,end).some(x=>x.startsWith("fn ")),"full selected boundary "+name);
    return lines.slice(first,end+1).join("\n")+"\n";
  }
  const selections={
    f1:selected(input.legacy,"f1"),
    native_x86_ready_choose_bit_scan:selected(input.selector,"native_x86_ready_choose_bit_scan"),
    native_linux_fls64:selected(input.provider,"native_linux_fls64")
  };
  const functions={};
  for(const [name,text] of Object.entries(selections)) {
    const lines=text.trimEnd().split("\n");
    need(/^fn [A-Za-z_][A-Za-z_0-9]*\(.*\) -> \((?:u32|u64)\) effects\(trap\) entry\(start\)$/.test(lines[0]),"pure retained header "+name);
    const blocks=[], operations=[], calls=[], constants=[];
    const declared=new Set();
    let ended=false;
    for(const line of lines.slice(1,-1)) {
      let m;
      if((m=/^block ([A-Za-z_][A-Za-z_0-9]*)\((.*)\)$/.exec(line))) {
        need(blocks.length===0||ended,"preceding block ended");
        need(!declared.has(m[1]),"duplicate block");
        declared.add(m[1]); blocks.push({name:m[1],parameters:m[2],transfers:[]}); ended=false; continue;
      }
      need(blocks.length>0 && !ended,"instruction in block");
      const block=blocks[blocks.length-1];
      if((m=/^  ([A-Za-z_][A-Za-z_0-9]*):(bool|u32|u64) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line))) {
        operations.push({block:block.name,name:m[1],kind:m[2],operation:m[3]});
        if(m[3]==="const") {
          const value=/^\{"value":([0-9]+)\}$/.exec(m[5]||"");
          need(value!==null,"exact decimal constant");
          const n=BigInt(value[1]), width=m[2]==="bool"?1:m[2]==="u32"?32:64;
          need(n>=0n && n<(1n<<BigInt(width)),"constant range");
          constants.push({block:block.name,name:m[1],kind:m[2],decimal:value[1]});
        }
        if(m[3]==="call") {
          const target=/^\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}$/.exec(m[5]||"");
          need(target!==null,"complete call attr");
          calls.push(target[1]);
        }
        continue;
      }
      if((m=/^  branch [A-Za-z_][A-Za-z_0-9]* ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\) ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)$/.exec(line))) {block.transfers.push(m[1],m[2]); ended=true; continue;}
      if((m=/^  jump ([A-Za-z_][A-Za-z_0-9]*)\([^)]*\)$/.exec(line))) {block.transfers.push(m[1]); ended=true; continue;}
      need(/^  ret\([A-Za-z_][A-Za-z_0-9]*\)$/.test(line),"complete retained instruction");
      ended=true;
    }
    need(ended && blocks[0].name==="start","complete function");
    for(const block of blocks) for(const next of block.transfers) need(declared.has(next),"local block transfer");
    for(const target of calls) need(Object.hasOwn(selections,target),"selected pure call closure");
    functions[name]={identity:id(text),header:lines[0],blocks,operation_count:operations.length,operation_vocabulary:[...new Set(operations.map(x=>x.operation))].sort(),calls,constants};
  }
  need(functions.f1.calls.length===0 && functions.native_linux_fls64.calls.length===0,"leaf calls");
  need(functions.native_x86_ready_choose_bit_scan.calls.length===1 && functions.native_x86_ready_choose_bit_scan.calls[0]==="native_linux_fls64","one retained provider call");
  need(input.selector.includes('import native_linux_fls64(u64) -> (u32) effects(trap)\n'),"whole source import contract");
  const partitionRows=[],seen=new Set();
  let countCases=0,minOldShift=64,maxOldShift=-1,minTailShift=64,maxTailShift=-1,checkedTailCases=0;
  for(let count=1;count<=64;count++) {
    for(let cursor=0;cursor<count;cursor++) {
      const key=count+":"+cursor; need(!seen.has(key),"partition duplicate"); seen.add(key);
      const order=[];
      for(let d=1;d<=count;d++) order.push((cursor+d)%count);
      need(order.length===count && new Set(order).size===count && order.every(x=>x>=0&&x<count),"complete cyclic priority");
      const reference=[];for(let bit=cursor+1;bit<count;bit++)reference.push(bit);for(let bit=0;bit<=cursor;bit++)reference.push(bit);
      need(order.join(",")===reference.join(","),"independent cyclic order");
      minOldShift=Math.min(minOldShift,...order);maxOldShift=Math.max(maxOldShift,...order);
      if(cursor!==63) { const next=cursor+1;need(next>=1&&next<=63,"tail admitted shift");minTailShift=Math.min(minTailShift,next);maxTailShift=Math.max(maxTailShift,next);checkedTailCases++; }
      else need(count===64,"only last-index bypass");
      const lowBits=BigInt(count), countMasks=1n<<lowBits;
      const invalidReadyMasks=count===64?0n:(1n<<64n)-countMasks;
      partitionRows.push({count,cursor,logical_cyclic_order:order,all_mask_domain:"18446744073709551616",high_bit_rejection_domain:invalidReadyMasks.toString()});
      countCases++;
    }
  }
  need(countCases===2080 && seen.size===2080,"complete finite guard-positive domain");
  const validPairs=2080n, allCountCursorPairs=1n<<128n;
  const validU64Triples=validPairs*(1n<<64n);
  const invalidU64Triples=(allCountCursorPairs-validPairs)*(1n<<64n);
  need(validU64Triples+invalidU64Triples===(1n<<192n),"complete count/current/mask split");
  const partitionCanonical=partitionRows.map(x=>JSON.stringify(x)).join("\n")+"\n";
  return {
    schema:"heptakernel.ready-selector-bdd-source-peer-data.v1",
    status:"PASS_SOURCE_STRUCTURE_AND_FINITE_DOMAIN_DATA_ONLY",
    input_identities:inputs,total_input_bytes:Object.values(inputs).reduce((n,x)=>n+x.bytes,0),
    revision:{complete_forward_inverse_equal:true,unchanged_engine_prefix:id(a.prefix),unchanged_top_level_definitions:unchangedDefinitions,changed_prove_before:id(a.prove),changed_prove_after:id(b.prove),main_delta:"Only initial FAIL schema v1 -> v2",source_v2:id(input.v2)},
    selected_functions:functions,
    finite_domain:{valid_count_current_pairs:countCases,per_pair_all_ready_mask_domain:"2^64",count_current_invalid_pairs:(allCountCursorPairs-validPairs).toString(),valid_guard_triples:validU64Triples.toString(),invalid_guard_triples:invalidU64Triples.toString(),entire_u64_triples:(1n<<192n).toString(),partition_rows_identity:id(partitionCanonical),cyclic_order_relation:"All 2080 rotations match independent distance 1..count enumeration.",old_probe_shift_range:[minOldShift,maxOldShift],new_tail_shift_range:[minTailShift,maxTailShift],new_tail_domain_pairs:checkedTailCases,at_last_bypass_pairs:countCases-checkedTailCases},
    review_execution:{runtime:"functions.exec V8; this newly written reviewer data method only",author_checker_invocations:0,Python_invocations:0,BDD_proofs_run:0,compiler_calls:0,native_target_calls:0,guest_boots:0},
    qualification:{source_identity_and_revision_binding:true,selected_pure_source_shape:true,finite_guard_partition_arithmetic:true,independent_symbolic_or_exhaustive_mask_proof:false,successful_author_proof_observed:false,HIA_compiler_correctness:false,machine_code_semantics:false,atomic_scheduler_runtime:false}
  };
}