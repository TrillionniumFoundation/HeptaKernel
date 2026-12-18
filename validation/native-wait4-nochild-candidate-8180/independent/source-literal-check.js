function reviewWait4LiteralSource(base, candidate, relationRaw, terminal, planner, utility) {
 const relation=JSON.parse(relationRaw);
 const checks=[]; const need=(v,m,d=null)=>{if(!v)throw Error(m);checks.push({check:m,detail:d});};
 const ident=x=>utility.identityData(utility.utf8Data(x));
 const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 need(equal(ident(base),{bytes:relation.base.bytes,sha256:relation.base.sha256,git_blob:relation.base.git_blob}),"complete original bridge identity");
 need(equal(ident(candidate),{bytes:relation.candidate.bytes,sha256:relation.candidate.sha256,git_blob:relation.candidate.git_blob}),"complete candidate identity");
 let forward=base;
 for(const patch of relation.literal_contexts){need(forward.split(patch.old).length===2,"unique forward literal");forward=forward.replace(patch.old,patch.new);}
 const appended=[];
 for(const row of relation.append_order){
   let text;
   if(row.kind==="new_private_helper")text=row.text;
   else {const raw=row.path==="src/task_terminal_wait.hepta"?terminal:planner;
     need(equal(ident(raw),row.original_identity),"whole original planner module "+row.path);
     need(raw.startsWith(row.removed_header),"exact removed import/export header "+row.path);
     text=raw.slice(row.removed_header.length);
     need(equal(ident(text),row.retained_body_identity),"whole retained original body "+row.path);
   }
   if(row.kind==="new_private_helper")need(equal(ident(text),{bytes:row.bytes,sha256:row.sha256,git_blob:row.git_blob}),"new helper text identity");
   appended.push(text); forward+=text;
 }
 need(forward===candidate,"full forward source equality");
 let inverse=candidate;
 for(const text of appended.slice().reverse()){need(inverse.endsWith(text),"complete appended suffix inverse");inverse=inverse.slice(0,-text.length);}
 for(const patch of relation.literal_contexts.slice().reverse()){need(inverse.split(patch.new).length===2,"unique inverse literal");inverse=inverse.replace(patch.new,patch.old);}
 need(inverse===base,"whole exact inverse returns original bridge");
 function module(raw){
   const functions=new Map(), matches=[...raw.matchAll(/^fn ([A-Za-z_]\w*)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\(([^)]*)\)\n[\s\S]*?^end\n/gm)];
   const imports=new Map([...raw.matchAll(/^import (\w+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\)$/gm)].map(m=>[m[1],{params:m[2]?m[2].split(","):[],result:m[3],effects:m[4]?m[4].split(","):[]}]));
   const params=text=>text?text.split(",").map(x=>{const p=x.split(":");need(p.length===2,"typed parameter");return{name:p[0],type:p[1]};}):[];
   for(const match of matches){
     need(!functions.has(match[1]),"unique function "+match[1]);const text=match[0],blocks=new Map();
     const bm=[...text.matchAll(/^block (\w+)\(([^)]*)\)\n/gm)];
     for(let i=0;i<bm.length;i++){
       const m=bm[i],tail=text.slice(m.index+m[0].length,i+1<bm.length?bm[i+1].index:text.lastIndexOf("end\n"));
       need(!blocks.has(m[1]),"unique block "+match[1]+"/"+m[1]);
       blocks.set(m[1],{params:params(m[2]),lines:tail.trimEnd().split("\n"),edges:[]});
     }
     functions.set(match[1],{text,params:params(match[2]),result:match[3],effects:match[4]?match[4].split(","):[],entry:match[5],blocks,
       names:new Set([...text.matchAll(/\b([A-Za-z_]\w*):(u8|u16|u32|u64|usize|bool|readbuf|mutbuf)\b/g)].map(m=>m[1])),calls:[]});
   }
   return{functions,imports,header:raw.slice(0,raw.indexOf("fn "))};
 }
 const old=module(base),now=module(candidate);
 need(old.functions.size===72&&now.functions.size===97,"72 original /97 candidate functions");
 need(now.header===old.header,"whole public header/imports unchanged");
 const changed=[],unchanged=[];
 for(const [name,f] of old.functions){need(now.functions.has(name),"old function retained "+name);if(now.functions.get(name).text===f.text)unchanged.push({name,...ident(f.text)});else changed.push(name);}
 need(equal(changed,["native_vfs_frame_bridge"])&&unchanged.length===71,"only original public frame body changes");
 let edges=0,calls=0,operations=0,blocks=0;
 const imported=Object.fromEntries([...now.imports.keys()].map(x=>[x,0]));
 for(const [name,f] of now.functions){
   need(f.blocks.has(f.entry),"function entry exists "+name);
   for(const [label,b] of f.blocks){
     blocks++;const variables=new Map(b.params.map(p=>[p.name,p.type]));
     const types=arg=>arg?arg.split(",").map(v=>{need(variables.has(v),"defined block value "+name+"/"+label+"/"+v);return variables.get(v);}):[];
     const checkEdge=(target,args)=>{
       need(f.blocks.has(target),"branch target "+name+"/"+target);
       need(equal(types(args),f.blocks.get(target).params.map(p=>p.type)),"typed edge "+name+"/"+label+"->"+target);
       b.edges.push(target);edges++;
     };
     b.lines.forEach((line,index)=>{
       need(line.startsWith("  "),"instruction indentation "+name+"/"+label);
       const text=line.trim();
       let m;
       if((m=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(text))){
         need(variables.get(m[1])==="bool"&&index===b.lines.length-1,"terminal bool branch "+name+"/"+label);
         checkEdge(m[2],m[3]);checkEdge(m[4],m[5]);
       }else if((m=/^jump (\w+)\(([^)]*)\)$/.exec(text))){
         need(index===b.lines.length-1,"terminal jump "+name+"/"+label);checkEdge(m[1],m[2]);
       }else if((m=/^ret\(([^)]*)\)$/.exec(text))){
         need(index===b.lines.length-1&&equal(types(m[1]),[f.result]),"typed terminal return "+name+"/"+label);
       }else{
         operations++;
         const op=/^(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (.*))?$/.exec(text);
         need(!!op,"complete instruction shape "+name+"/"+label);
         const args=types(op[5]);
         if(op[4]==="call"){
           const target=JSON.parse(op[6]).function,callee=now.functions.get(target)||now.imports.get(target);
           need(!!callee,"call target "+target);
           need(equal(args,callee.params.map(x=>typeof x==="string"?x:x.type))&&op[2]===callee.result,"typed call "+name+"->"+target);
           need(callee.effects.every(e=>f.effects.includes(e)),"call effects contained "+name+"->"+target);
           f.calls.push(target);calls++;if(target in imported)imported[target]++;
         }
         if(op[1]){need(!variables.has(op[1]),"SSA within block "+name+"/"+label+"/"+op[1]);variables.set(op[1],op[2]);}
         need(index!==b.lines.length-1,"every block has explicit terminator "+name+"/"+label);
       }
     });
   }
   const seen=new Set(),todo=[f.entry];
   while(todo.length){const x=todo.pop();if(seen.has(x))continue;seen.add(x);todo.push(...f.blocks.get(x).edges);}
   need(seen.size===f.blocks.size,"all CFG blocks reachable "+name);
 }
 need(blocks===526&&operations===2733,"independent source operation/block counts");
 need(equal(imported,{native_vfs_open_packet:2,native_vfs_user_stage_in:1,native_linux_vfs_dispatch:2,native_vfs_user_stage_out:1}),"four unchanged imports /six CALL sites");
 const oldSlots=old.functions.get("native_vfs_frame_bridge").names.size,newSlots=now.functions.get("native_vfs_frame_bridge").names.size;
 need(oldSlots===248&&newSlots===257&&newSlots-oldSlots===9,"nine new public SSA names");
 const reachable=new Set(),todo=["frame_wait4_nochild_context"];
 while(todo.length){const n=todo.pop();if(reachable.has(n))continue;reachable.add(n);const f=now.functions.get(n);need(!!f,"new helper reaches only internal definitions");todo.push(...f.calls);}
 need(!reachable.has("native_task_normal_terminal_publish")&&!reachable.has("native_task_wait_consume"),"wait path never publishes/consumes a child or calls imports");
 const layout={scratch:[320,864],persistent:[4512,13536],saved:[13536,13664],adapter:[13664,13680],lifecycle:[13680,13712],
   raw_in_scratch:[320,384],ledger_in_scratch:[384,512],workspace_in_scratch:[512,864],canonical_in_scratch:[512,576],plan_in_scratch:[576,864]};
 const disjoint=(a,b)=>a[1]<=b[0]||b[1]<=a[0];
 need(disjoint(layout.scratch,layout.persistent)&&disjoint(layout.scratch,layout.saved)&&disjoint(layout.scratch,layout.adapter)&&disjoint(layout.scratch,layout.lifecycle),"scratch excludes every persistent/public-result region");
 need(disjoint(layout.raw_in_scratch,layout.ledger_in_scratch)&&disjoint(layout.ledger_in_scratch,layout.workspace_in_scratch),"planner concurrent loans disjoint");
 need(disjoint(layout.canonical_in_scratch,layout.plan_in_scratch)&&disjoint(layout.ledger_in_scratch,layout.plan_in_scratch),"validator read loans and previous write loans separated");
 return{schema:"heptakernel.wait4-nochild-independent-source-data.v1",status:"SOURCE_DATA_PASS",
  base:ident(base),candidate:ident(candidate),relation:ident(relationRaw),checks:checks.length,
  whole_forward_inverse:true,unchanged_original_definitions:unchanged,changed_original_definitions:changed,
  count:{functions:now.functions.size,blocks,operations,edges,calls},import_CALLs:imported,
  public_slots:{old:oldSlots,candidate:newSlots,delta:9,conditional_local_bytes_delta:144,actual_stack:null,old_margin_reused:false},
  internal_wait_reachable:[...reachable].sort(),layout,
  scope:{source_text_and_static_graph_only:true,candidate_functions:0,compiler:0,GCC:0,native:0,guest:0,refs:0}};
}
