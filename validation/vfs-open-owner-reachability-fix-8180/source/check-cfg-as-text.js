"use strict";
// Text-only CFG and original account_nodes bookkeeping. No HIA operation is evaluated.
function countComma(s) { return s.trim() === "" ? 0 : s.split(",").length; }
function inspectSource(raw) {
  const errors = [], rows = [];
  const exportsLine = raw.split("\n").find(x => x.startsWith("exports("));
  if (!exportsLine || !/^exports\([A-Za-z0-9_,]+\)$/.test(exportsLine)) throw Error("explicit exports");
  const exported = exportsLine.slice(8, -1).split(",");
  let totalNodes = 4 + exported.length + 1;
  const definitions = [...raw.matchAll(/^fn ([^\n]+)\n([\s\S]*?)^end\n/gm)];
  for (const d of definitions) {
    const h = d[1].match(/^([A-Za-z0-9_]+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([A-Za-z0-9_]+)\)$/);
    if (!h) throw Error("header: " + d[1]);
    const name = h[1], entry = h[5], params = countComma(h[2]), results = countComma(h[3]);
    let nodes = 7 + 3 * params + results, instructions = 0, edges = 0, returns = 0;
    const blocks = [...d[2].matchAll(/^block ([A-Za-z0-9_]+)\(([^)]*)\)\n([\s\S]*?)(?=^block |\s*$)/gm)]
      .map(m => ({name:m[1], parameters:m[2], body:m[3], targets:[]}));
    // Use explicit line offsets; a blank body delimiter must never truncate a block.
    const starts = [...d[2].matchAll(/^block ([A-Za-z0-9_]+)\(([^)]*)\)\n/gm)];
    blocks.length = 0;
    for (let i = 0; i < starts.length; i++) {
      const m = starts[i], body = d[2].slice(m.index + m[0].length, i+1<starts.length?starts[i+1].index:d[2].length);
      blocks.push({name:m[1],parameters:m[2],body,targets:[]});
    }
    const map = new Map(blocks.map(b => [b.name,b]));
    if (map.size !== blocks.length || !map.has(entry)) errors.push({function:name,kind:"block-name-or-entry"});
    const declared = new Set();
    for (const b of blocks) {
      const ps = b.parameters.trim() ? b.parameters.split(",") : [];
      nodes += 4 + 3 * ps.length;
      for (const p of ps) { const v=p.split(":")[0]; if(declared.has(v))errors.push({function:name,kind:"duplicate-value",value:v}); declared.add(v); }
      const lines = b.body.split("\n").map(x=>x.trim()).filter(Boolean);
      const terminal = lines.pop();
      for (const line of lines) {
        const m = line.match(/^(_|[A-Za-z0-9_]+:[A-Za-z0-9_]+) = ([A-Za-z0-9_.]+)\(([^)]*)\)(.*)$/);
        if (!m) throw Error("ordinary operation text: "+line);
        const outputs=m[1]==="_"?0:1, argc=countComma(m[3]), op=m[2];
        nodes += 5 + argc + 3*outputs + (["const","call","int.cast"].includes(op)?1:0);
        instructions++;
        if(outputs){const v=m[1].split(":")[0];if(declared.has(v))errors.push({function:name,kind:"duplicate-value",value:v});declared.add(v);}
      }
      let t;
      if((t=terminal.match(/^ret\(([^)]*)\)$/))){nodes+=3+countComma(t[1]);returns++;}
      else if((t=terminal.match(/^jump ([A-Za-z0-9_]+)\(([^)]*)\)$/))){b.targets.push(t[1]);nodes+=4+countComma(t[2]);edges++;}
      else if((t=terminal.match(/^branch [A-Za-z0-9_]+ ([A-Za-z0-9_]+)\(([^)]*)\) ([A-Za-z0-9_]+)\(([^)]*)\)$/))){b.targets.push(t[1],t[3]);nodes+=1+4+countComma(t[2])+4+countComma(t[4]);edges+=2;}
      else throw Error("terminal text: "+terminal);
      for(const target of b.targets){
        if(!map.has(target))errors.push({function:name,kind:"missing-target",from:b.name,target});
        if(target===entry)errors.push({function:name,kind:"edge-to-entry",from:b.name,target});
      }
    }
    const reached = new Set(), pending = [entry];
    while(pending.length){const b=pending.pop();if(reached.has(b)||!map.has(b))continue;reached.add(b);pending.push(...map.get(b).targets);}
    const unreachable=blocks.filter(b=>!reached.has(b.name)).map(b=>b.name);
    for(const block of unreachable)errors.push({function:name,kind:"unreachable-block",block});
    if(declared.size>2048)errors.push({function:name,kind:"value-limit"});
    if(blocks.length>256)errors.push({function:name,kind:"per-function-block-limit"});
    rows.push({function:name,entry,parameters:params,results,blocks:blocks.length,instructions,edges,returns,core_nodes:nodes,declared_values:declared.size,unreachable});
    totalNodes += nodes;
  }
  const body = {functions:rows.length,blocks:rows.reduce((n,x)=>n+x.blocks,0),instructions:rows.reduce((n,x)=>n+x.instructions,0),core_nodes:totalNodes};
  if(body.functions>128||body.blocks>1536||body.instructions>8192||body.core_nodes>262144)errors.push({kind:"module-limit",counts:body});
  return {schema:"heptakernel.vfs-owner-text-cfg-accounting.v1",exports:exported,counts:body,errors,functions:rows,HIA_operations_executed:0,compiler_calls:0};
}
return {inspectSource};
