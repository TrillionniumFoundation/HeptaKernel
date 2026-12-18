function reviewWait4Source(inputs, identityData, utf8Data) {
  function need(ok, why) { if (!ok) throw Error(why); }
  function id(text) { return identityData(utf8Data(text)); }
  function parse(text) {
    const pieces = text.split(/(?=^fn )/m);
    const header = pieces.shift();
    const functions = new Map();
    for (const body of pieces) {
      const head = /^fn ([A-Za-z_][A-Za-z_0-9]*)\(([^\n]*)\) -> \(([^\n]*)\) effects\(([^\n]*)\) entry\(([^\n]*)\)\n/.exec(body);
      need(head, "function header");
      const name = head[1];
      need(!functions.has(name), "duplicate function " + name);
      const blocks = [...body.matchAll(/^block ([A-Za-z_][A-Za-z_0-9]*)\(([^\n]*)\)\n/gm)];
      need(blocks.length && new Set(blocks.map(x=>x[1])).size===blocks.length, "blocks " + name);
      const defnames = [], source_ops = [];
      for (const line of body.split("\n").slice(1)) {
        if (line.startsWith("block ")) {
          const match=/^block \w+\((.*)\)$/.exec(line);
          for (const p of match[1] ? match[1].split(",") : []) {
            const pair=/^([A-Za-z_][A-Za-z_0-9]*):([A-Za-z0-9]+)$/.exec(p);
            need(pair, "block parameter " + name);
            defnames.push(pair[1]);
          }
        } else if (line.startsWith("  ")) {
          const assign=/^  ([A-Za-z_][A-Za-z_0-9]*):([A-Za-z0-9]+) = ([A-Za-z0-9_.]+)\(/.exec(line);
          if(assign)defnames.push(assign[1]);
          const discard=/^  _ = ([A-Za-z0-9_.]+)\(/.exec(line);
          if(assign||discard)source_ops.push(assign?assign[3]:discard[1]);
          else need(/^  (ret\(|jump |branch )/.test(line),"unparsed source operation " + name);
        } else need(line===""||line==="end","unparsed line " + name);
      }
      need(new Set(defnames).size===defnames.length,"duplicate SSA definition " + name);
      const declared = head[2] ? head[2].split(",").map(p=>p.split(":")[0]) : [];
      const entry=blocks.find(b=>b[1]===head[5]);
      need(entry,"entry exists " + name);
      need(entry[2]===head[2],"entry signature " + name);
      const usedCalls=[...body.matchAll(/\{\"function\":\"([^\"]+)\"\}/g)].map(m=>m[1]);
      const names=new Set(defnames);
      const N=names.size;
      need(N>0 && N<=2048,"SSA slot count " + name);
      functions.set(name,{name,body,params:declared.length,block_count:blocks.length,
        source_operations:source_ops.length,source_operations_including_terminators:source_ops.length+blocks.length,
        ssa_slots:N, maximum_slot:N-1,
        predicted_local_reservation_bytes:(N+1)*16+576,
        predicted_push_rbp_bytes:8, calls:usedCalls, unique_calls:[...new Set(usedCalls)]});
    }
    const imports=[...header.matchAll(/^import (\w+)\(/gm)].map(x=>x[1]);
    const exports=/^exports\(([^\n]*)\)$/m.exec(header)[1].split(",");
    need(new Set(imports).size===imports.length,"duplicate imports");
    need(exports.every(x=>functions.has(x)),"missing export");
    for(const f of functions.values())for(const c of f.calls)need(functions.has(c)||imports.includes(c),"unbound call "+c);
    const state=new Map(), memo=new Map();
    function walk(name) {
      if(!functions.has(name))return {names:[name],known_local_bytes:0,complete:false};
      if(memo.has(name))return memo.get(name);
      need(state.get(name)!==1,"recursive function cycle " + name);
      state.set(name,1);
      const f=functions.get(name);
      const choices=f.unique_calls.map(c=>walk(c));
      let best={names:[],known_local_bytes:0,complete:true};
      for(const x of choices)if(x.known_local_bytes+8>best.known_local_bytes)best={names:x.names,known_local_bytes:x.known_local_bytes+8,complete:x.complete};
      const result={names:[name,...best.names],known_local_bytes:f.predicted_local_reservation_bytes+8+best.known_local_bytes,complete:best.complete};
      state.set(name,2);memo.set(name,result);return result;
    }
    for(const f of functions.keys())walk(f);
    function reachable(root) {
      const reached=new Set(), todo=[root];while(todo.length){const n=todo.pop();if(reached.has(n))continue;reached.add(n);if(functions.has(n))todo.push(...functions.get(n).unique_calls);}
      return [...reached].sort();
    }
    return {header,functions,imports,exports,walk,reachable,
      summary:{functions:functions.size,blocks:[...functions.values()].reduce((s,f)=>s+f.block_count,0),source_operations:[...functions.values()].reduce((s,f)=>s+f.source_operations,0),source_operations_including_terminators:[...functions.values()].reduce((s,f)=>s+f.source_operations_including_terminators,0)},
      external_calls:imports.map(name=>({name,call_sites:[...functions.values()].reduce((s,f)=>s+f.calls.filter(x=>x===name).length,0)}))};
  }
  const base=parse(inputs.base),candidate=parse(inputs.candidate);
  need(base.header===candidate.header,"public header changed");
  const relation=JSON.parse(inputs.relation);
  let forward=inputs.base;
  for(const c of relation.literal_contexts){need(forward.split(c.old).length===2,"old context unique");forward=forward.replace(c.old,()=>c.new);}
  let appended="";
  for(const a of relation.append_order){
    if(a.kind==="new_private_helper")appended+=a.text;
    else {const raw=inputs.modules[a.path];need(raw.startsWith(a.removed_header),"module header");const body=raw.slice(a.removed_header.length);need(JSON.stringify(id(body))===JSON.stringify(a.retained_body_identity),"retained body identity");appended+=body;}
  }
  forward+=appended;need(forward===inputs.candidate,"forward relation");
  let reverse=inputs.candidate.slice(0,-appended.length);
  for(const c of [...relation.literal_contexts].reverse()){need(reverse.split(c.new).length===2,"new context unique");reverse=reverse.replace(c.new,()=>c.old);}
  need(reverse===inputs.base,"reverse relation");
  const changed=[];
  for(const [name,f]of base.functions)if(f.body!==candidate.functions.get(name)?.body)changed.push(name);
  need(JSON.stringify(changed)===JSON.stringify(["native_vfs_frame_bridge"]),"changed original functions");
  need(JSON.stringify(base.external_calls)===JSON.stringify(candidate.external_calls),"external call tally changed");
  need(candidate.summary.functions<=128 && candidate.summary.blocks<=1536 && candidate.summary.source_operations_including_terminators<=8192,"payload source caps");
  const selected=candidate.reachable(inputs.integration_helper);
  need(!selected.includes("native_task_normal_terminal_publish")&&!selected.includes("native_task_wait_consume"),"terminal ownership escaped");
  need(!selected.some(n=>candidate.imports.includes(n)),"new wait helper calls external provider");
  const baseframe=base.functions.get("native_vfs_frame_bridge"),newframe=candidate.functions.get("native_vfs_frame_bridge");
  return {schema:"hia.wait4-nochild.source-static-review.v1",status:"SOURCE_DATA_PASS_NOT_COMPILED",
    base:id(inputs.base),candidate:id(inputs.candidate),relation:id(inputs.relation),
    original_complete_bodies_kept:true,changed_original_functions:changed,
    source_shape:{base:base.summary,candidate:candidate.summary},public_header_unchanged:true,
    imports:candidate.external_calls,exports:candidate.exports,
    source_caps:{functions:128,blocks:1536,instructions:8192,claim:"conservative source line count includes terminators; no compiler admission observed"},
    source_frame_prediction:{basis:"locked generator frame=(highest SSA slot+2)*16+576; push rbp=8; ordinary local call return-address=8; no instruction bytes or new compiler output observed",
      original_frame_slots:baseframe.ssa_slots,candidate_frame_slots:newframe.ssa_slots,
      original_local_bytes:baseframe.predicted_local_reservation_bytes,candidate_local_bytes:newframe.predicted_local_reservation_bytes,
      local_delta_bytes:newframe.predicted_local_reservation_bytes-baseframe.predicted_local_reservation_bytes,
      full_candidate_default_peak_qualified:false,old_margin_reusable:false,
      wait_helper_path:candidate.walk(inputs.integration_helper),
      wait_named_path_without_outer_wrappers:["native_vfs_frame_bridge",...candidate.walk(inputs.integration_helper).names]},
    wait_helper_reachable:selected,
    no_wait_helper_publish_consume_external:true,
    function_inventory:[...candidate.functions.values()].map(({body,...row})=>row),
    candidate_invocations:0,compiler_invocations:0,native_invocations:0,guest_invocations:0};
}
