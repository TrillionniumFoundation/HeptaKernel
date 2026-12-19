// SPDX-License-Identifier: MIT
// Independent saved-byte/normal-call graph readback. No analyzed code is executed.
function checkSavedStackData(I,H){
  function need(x,why){if(!x)throw Error(why);}
  function id(s){return H.identityData(H.utf8Data(s));}
  function eq(a,b){return a.bytes===b.bytes&&a.sha256===b.sha256&&a.git_blob===b.git_blob;}
  function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
  const R=JSON.parse(I.result),E=JSON.parse(I.execution),S=JSON.parse(I.stdout);
  need(id(I.method).git_blob==="ec9ed6a8543cb6c8a3ae45b4c17bfa6f736e1ba1"&&
    id(I.result).git_blob==="243bf7c490398088552959bbbdbca61bfc45ce20","fixed author method/result");
  const object=H.decode64Data(I.object_base64);
  need(eq(H.identityData(object),R.inputs["object.data"]),"whole actual fixed object");
  need(eq(id(I.disassembly),R.inputs["disassembly.stdout"])&&
    eq(id(I.source),R.inputs["source.hepta.txt"])&&eq(id(I.old_reference),R.inputs["old-bound-reference.py.txt"]),
    "complete disassembly/source/budget reference");
  need(E.terminal.chunk_id==="baa109"&&E.terminal.exit_code===0&&E.terminal.output===""&&
    eq(E.method,id(I.method))&&eq(E.result,id(I.result))&&I.stderr==="","original analyzer terminal and empty stderr");
  need(eq(S.result,id(I.result))&&S.status===R.status&&S.runtime_and_general_stack_authority==="HOLD",
    "whole saved stdout binds result with HOLD");
  const text=object.slice(64,64+72470);
  need(eq(H.identityData(text),R.text),"whole fixed text");
  const ins=[];
  for(const line of I.disassembly.split("\n")){
    const m=line.match(/^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)\s*(.*?)\s*$/);
    if(!m){need(!line.trim()||line.trim()==="/tmp/heptakernel-8180-ready-static-stack-k-01/object.data:     file format elf64-x86-64"||
      line.trim()==="Disassembly of section .text:"||/^[0-9a-f]+ <[^>]+>:$/.test(line.trim()),"all disassembly lines accounted");continue;}
    const addr=parseInt(m[1],16),raw=m[2].trim().split(/\s+/).map(x=>parseInt(x,16));
    const op=m[3].trim().replace(/\s+/g," "),next=addr+raw.length;
    need(raw.length>=1&&raw.length<=15&&addr===(ins.length?ins[ins.length-1].next:0)&&
      raw.every((b,i)=>b===text[addr+i]),"every decoded raw instruction equals full text");
    ins.push({addr,next,raw,op,mnemonic:op.split(" ")[0]});
  }
  need(ins.length===12069&&ins.at(-1).next===text.length,"complete instruction-byte inventory");
  const declarations=[...I.source.matchAll(/^fn (f[0-9]+)\(([^)]*)\) -> \((u32|u64)\).*$/gm)]
    .map(m=>({name:m[1],arity:m[2]?m[2].split(",").length:0}));
  need(declarations.length===32,"complete source declaration order");
  const starts=ins.map((x,i)=>x.mnemonic==="push"?i:-1).filter(x=>x>=0);
  need(starts.length===33&&starts[0]===0,"all exact machine frame entries");
  function u32(raw,p){return raw[p]+raw[p+1]*256+raw[p+2]*65536+raw[p+3]*16777216;}
  function s32(raw,p){const n=u32(raw,p);return n>=2147483648?n-4294967296:n;}
  const frames=[];
  let references=0,returns=0;
  for(let k=0;k<starts.length;k++){
    const body=ins.slice(starts[k],starts[k+1]??ins.length),row=R.functions[k];
    const decl=k<32?declarations[k]:{name:"export_wrapper_f0",arity:6};
    need(same(body[0].raw,[0x55])&&same(body[1].raw,[0x48,0x89,0xe5])&&
      body[2].raw.length===7&&same(body[2].raw.slice(0,3),[0x48,0x81,0xec]),"exact encoded fixed frame prologue");
    const allocation=u32(body[2].raw,3);
    need(allocation>0&&allocation%16===0&&allocation<65536,"bounded positive allocation");
    need(row.name===decl.name&&row.address===body[0].addr&&row.end===body.at(-1).next&&
      row.allocation_bytes===allocation&&row.instruction_count===body.length,"reported frame against raw prologue and full span");
    const calls=[];
    for(let i=0;i<body.length;i++){
      const a=body[i];
      if(a.mnemonic==="call"){
        need(a.raw.length===5&&a.raw[0]===0xe8,"only direct relative CALL");
        const target=a.next+s32(a.raw,1),reported=a.op.match(/^call ([0-9a-f]+)(?: <[^>]+>)?$/);
        need(reported&&parseInt(reported[1],16)===target,"encoded direct call target matches decoded text");
        const record=row.calls.find(x=>x.address===a.addr);
        need(record&&record.target_address===target,"original call record matches raw encoding");
        calls.push({address:a.addr,target,record,setup:body.slice(i-2,i)});
      }
      if(i>=3){
        for(const match of a.op.matchAll(/(-?0x[0-9a-f]+)?\(%rbp\)/g)){
          const token=match[1]||"0",d=token.startsWith("-")?-parseInt(token.slice(1),16):parseInt(token,16);
          need(d>=-allocation&&d+8<=0,"actual direct frame window");
          need(d===-8||d+8<=-8,"actual other local window cannot partly overlap saved return-vector slot");
          references++;
        }
      }
      if(a.mnemonic==="ret"){
        need(same(a.raw,[0xc3])&&i>0&&same(body[i-1].raw,[0xc9])&&body[i-1].mnemonic==="leave","every actual normal RET follows exact LEAVE");
        returns++;
      }
    }
    need(calls.length===row.calls.length,"all reported call sites present exactly once");
    frames.push({name:decl.name,arity:decl.arity,address:body[0].addr,end:body.at(-1).next,allocation,calls});
  }
  const by=new Map(frames.map(x=>[x.address,x]));
  let vectors=0;
  for(const f of frames)for(const c of f.calls){
    const child=by.get(c.target);need(child&&child.name===c.record.target_name,"exact local callee frame");
    const a=c.setup[0],b=c.setup[1];
    need(a&&b&&a.raw.length===7&&b.raw.length===7&&same(a.raw.slice(0,3),[0x48,0x8d,0xbd])&&
      same(b.raw.slice(0,3),[0x48,0x8d,0xb5]),"encoded argument/return frame vectors");
    const arg=s32(a.raw,3),out=s32(b.raw,3),len=16*(child.arity-1)+8;
    need(arg>=-f.allocation&&arg+len<=-8&&out>=-f.allocation&&out+8<=-8&&
      (arg+len<=out||out+8<=arg),"complete internal vector spans and disjointness");
    need(c.record.argument_offset_from_RBP===arg&&c.record.return_offset_from_RBP===out&&
      c.record.argument_read_extent===len&&c.record.argument_count===child.arity&&
      c.record.return_write_extent===8,"original call-vector identities and extents");
    vectors++;
  }
  const memo=new Map(),visiting=new Set();
  function bound(addr){
    if(memo.has(addr))return memo.get(addr);
    need(!visiting.has(addr),"no recursive direct-call path");visiting.add(addr);
    const f=by.get(addr);let best={bytes:0,chain:[]};
    for(const c of f.calls){const b=bound(c.target);if(b.bytes>best.bytes)best=b;}
    const value={bytes:f.allocation+16+best.bytes,chain:[f.name,...best.chain]};
    visiting.delete(addr);memo.set(addr,value);return value;
  }
  for(const f of frames)need(same(bound(f.address),R.functions.find(x=>x.address===f.address).transitive_fixed_frame_bound),
    "all saved transitive bounds independently reconstructed");
  function through(addr){
    const f=by.get(addr);if(f.name==="f38")return bound(addr);
    const found=f.calls.map(x=>through(x.target)).filter(x=>x!==null);
    if(!found.length)return null;
    const child=found.reduce((a,b)=>a.bytes>=b.bytes?a:b);
    return {bytes:f.allocation+16+child.bytes,chain:[f.name,...child.chain]};
  }
  const root=bound(72371),helper=through(72371);
  need(root.bytes===15136&&helper.bytes===11840&&same(root,R.conditional_export_fixed_frame_bound)&&
    same(helper,R.conditional_export_path_via_new_selector_bound),"whole graph bounds");
  need(references===7656&&returns===104&&vectors===42,"complete actual frame-reference/return/vector counts");
  const limits=["USABLE=16376","OVERHEAD=512","CANARY=512","LIMIT=USABLE-OVERHEAD-CANARY"];
  need(limits.every(x=>I.old_reference.split("\n").filter(y=>y===x).length===1),"unchanged original budget constants");
  need(16376-512-512===15352&&15352-root.bytes===216&&R.fixed_frame_margin_bytes===216,"independent budget/margin arithmetic");
  need(R.unresolved_qualification.status==="HOLD_RUNTIME_AND_GENERAL_STACK_AUTHORITY"&&
    Object.entries(R.unresolved_qualification).every(([k,v])=>k==="status"||v===false),"all runtime/general authority gates remain false");
  return {schema:"heptakernel.ready-static-stack-independent-data.v1",status:"FIXED_BYTES_FRAME_GRAPH_AND_CONDITIONAL_BOUND_MATCH",
    method_reviewed:id(I.method),result_reviewed:id(I.result),actual_object:H.identityData(object),
    full_disassembly:id(I.disassembly),source:id(I.source),original_execution:id(I.execution),
    complete_instructions:ins.length,frames:frames.length,direct_calls:vectors,direct_frame_references:references,
    normal_returns:returns,bound:root,selector_path_bound:helper,limit:15352,margin:216,
    witness:root.chain.map(name=>{const f=frames.find(x=>x.name===name);return {name,allocation:f.allocation,return_and_saved_rbp:16,contribution:f.allocation+16};}),
    all_33_transitive_values_match:true,
    original_author_terminal:E.terminal,old_bound_calls:0,author_analysis_replays:0,compiler_or_target_calls:0,
    independent_machine_instruction_execution:false,independent_disassembler_invocation:false,
    independent_CFG_analyzer_reexecution:false,
    scope:"Independent V8 complete saved-byte coverage, frame prologues, raw direct-call targets, internal vector spans, return shapes and graph arithmetic; the author's full CFG state/edge procedure was separately source-reviewed.",
    conditional_model:R.model_conditions,unresolved:R.unresolved_qualification};
}
