// SPDX-License-Identifier: GPL-2.0-only
// Frozen-source data checker. No filesystem, imports, target or prior methods.
function checkF10CallInterfaces(sourceText, reportText, originalText, identifyAscii) {
  "use strict";
  const need=(ok,why)=>{if(!ok)throw new Error(why);};
  const eq=(a,b,why)=>need(JSON.stringify(a)===JSON.stringify(b),why);
  const small=(n,why)=>{need(typeof n==="number"&&Number.isSafeInteger(n),why);return n;};
  const triple=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
  const PINS={
    source:{bytes:85613,sha256:"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",git_blob:"d4de068775008199b30699cd89f756220d5b8f6a"},
    report:{bytes:1528942,sha256:"210ce174a33485a8f7f8e65516a07113484e41212cdc414d7e30fc384924537f",git_blob:"9ae015fd96a3c5c2d32047afc89cd28135b1e7f1"},
    original:{bytes:28789,sha256:"b3437f3a0b5974dd271535b63d97bba4f786a7d101d9a6f1fd1ffce8bba657aa",git_blob:"3878f8d5d641ad98865347a889b92051b4ac7a09"}
  };
  const METHOD={bytes:60024,sha256:"bc76e5e6dd4c61c8c92de90204fcd86b2217692fd2dce3ca3e2f18c3098fc555",git_blob:"de1e97e3b1fa99728483579e36dfa94a46f70405"};
  const OBJECT={bytes:73120,sha256:"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",git_blob:"ee8035b0ebab314f02a2bfa7f262f80721dd24bd"};
  const FLAGS=["CF","PF","AF","ZF","SF","OF"];
  const WINDOWS=[
    {callee:"f38",block:"preempt",start:26991,end:27066,count:11,call:27047,next:27052,target:70373,result:"pick",result_slot:-976,argc:3,return_at:null},
    {callee:"f11",block:"compensate",start:27320,end:27446,count:20,call:27404,next:27409,target:18083,result:"cr",result_slot:-1120,argc:5,return_at:27445},
    {callee:"f12",block:"blockpath",start:27446,end:27572,count:20,call:27530,next:27535,target:22013,result:"xr",result_slot:-1216,argc:5,return_at:27571}
  ];
  function ascii(raw,max,label){need(typeof raw==="string"&&raw.length<=max&&/^[\x00-\x7f]*$/.test(raw),label+" complete bounded ASCII");return raw;}
  function id(raw){
    ascii(raw,2097152,"identity input");const x=identifyAscii(raw);
    need(x&&small(x.bytes,"identity bytes")===raw.length&&/^[0-9a-f]{64}$/.test(x.sha256)&&/^[0-9a-f]{40}$/.test(x.git_blob),"pure identity callback contract");return triple(x);
  }
  // Wide integers and metadata decimals remain opaque exact tokens. They
  // are never accepted by small(), and wide immediates are not consumed.
  function json(raw){
    ascii(raw,2097152,"JSON");let p=0,nodes=0;
    const ws=()=>{while(p<raw.length&&/[ \n\r\t]/.test(raw[p]))p++;};
    function string(){
      const start=p;need(raw[p++]==='"',"string start");let escaped=false,closed=false;
      while(p<raw.length){const c=raw[p++];if(escaped){escaped=false;continue;}if(c==="\\"){escaped=true;continue;}if(c==='"'){closed=true;break;}}
      need(closed,"closed JSON string");return JSON.parse(raw.slice(start,p));
    }
    function value(depth){
      need(depth<=96&&++nodes<=250000,"bounded JSON structure");ws();
      if(raw[p]==='"')return string();
      if(raw[p]==="{"){p++;const out=Object.create(null),seen=new Set();ws();if(raw[p]==="}"){p++;return out;}
        for(;;){ws();need(raw[p]==='"',"object key");const k=string();need(!seen.has(k),"duplicate JSON key");seen.add(k);ws();need(raw[p++]===":","object colon");out[k]=value(depth+1);ws();const c=raw[p++];if(c==="}")return out;need(c===",","object separator");}
      }
      if(raw[p]==="["){p++;const out=[];ws();if(raw[p]==="]"){p++;return out;}for(;;){out.push(value(depth+1));ws();const c=raw[p++];if(c==="]")return out;need(c===",","array separator");}}
      for(const [token,result]of[["true",true],["false",false],["null",null]])if(raw.startsWith(token,p)){p+=token.length;return result;}
      const m=/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(raw.slice(p));need(m,"JSON value");p+=m[0].length;
      if(/[.eE]/.test(m[0]))return {unconsumed_exact_decimal_token:m[0]};
      const v=BigInt(m[0]);return v>=-9007199254740991n&&v<=9007199254740991n?Number(v):{unconsumed_exact_integer_token:m[0]};
    }
    const out=value(0);ws();need(p===raw.length,"complete JSON consumption");return out;
  }
  need(typeof identifyAscii==="function","explicit pure identity callback");
  const texts={source:sourceText,report:reportText,original:originalText};
  for(const [role,raw]of Object.entries(texts)){ascii(raw,PINS[role].bytes,role);eq(id(raw),PINS[role],"whole fixed "+role);}
  need(sourceText.length+reportText.length+originalText.length===1643344,"whole three-input byte count");
  const report=json(reportText),original=json(originalText);
  function completed(t,chunk){need(t&&t.chunk_id===chunk&&t.exit_code===0&&!Object.hasOwn(t,"session_id"),"original completed "+chunk);}
  need(original.schema==="heptakernel.ready-f10-full-decode-original-execution.v1"&&original.status==="ONE_NEW_FIXED_DATA_DECODE_COMPLETED","original observation schema");
  completed(original.original_initial,"bf6ade");completed(original.original_terminal,"bf6ade");
  eq(original.original_initial,original.original_terminal,"same synchronous original completion");
  need(original.original_terminal.output===""&&original.session===null&&original.new_decoder_invocations===1&&original.failure_marker_absent_after_terminal===true,"original sole decode completed with no failure marker");
  eq(triple(original.source),METHOD,"original decoder source");eq(triple(original.report),PINS.report,"original complete result");
  need(original.launch.status==="SOURCE_ONLY_NOT_RUN"&&typeof original.launch.command==="string","historical prospective recipe remains separate");
  eq(triple(original.launch.method),METHOD,"frozen original method");
  eq(triple(original.frozen_recipe),{bytes:4262,sha256:"27ec1f684c18ecb415d1309786845d77ce5416e672fee55adedae14f836837f8",git_blob:"c921d384030cb498d2106822a10be089ebb90ae7"},"original frozen recipe identity");
  for(const [k,want]of[["source",PINS.source],["object",OBJECT]]){
    const a=original.launch.input_files.filter(x=>x.role===k);need(a.length===1,"unique original input "+k);eq(triple(a[0]),want,"original input "+k);eq(triple(report.inputs[k]),want,"report input "+k);
  }
  eq(id(original.stdout.text),triple(original.stdout),"whole original stdout");
  need(original.stderr.text===""&&original.stderr.bytes===0,"complete original empty stderr");eq(id(""),triple(original.stderr),"empty stderr identity");
  const terminal=json(original.stdout.text);
  need(terminal.schema==="heptakernel.ready-selector-f10-full-data-decode-terminal.v1"&&terminal.status===report.status&&terminal.postreads_equal===true&&terminal.requires_original_exit_zero_and_no_failure_marker===true,"complete stdout terminal semantics");
  eq(triple(terminal.report),PINS.report,"stdout complete result");
  need(terminal.instructions===400&&terminal.bytes===2539&&terminal.CFG_edges===409&&terminal.machine_calls===3,"original full raw inventory");
  eq(terminal.call_offsets,[27047,27404,27530],"original three calls");
  const transport=original.report_transport;
  need(transport.producer_reexecutions===0&&transport.complete_raw_bytes_preserved===true,"original read-only complete transport");
  eq(triple(transport.complete_reassembled_identity),PINS.report,"reassembled report");
  need(transport.complete_slice_reads.length===2,"two exact original report slices");
  const cuts=[[0,800000,"35cd04"],[800000,1528942,"24e709"]];
  for(let i=0;i<cuts.length;i++){
    const [a,b,chunk]=cuts[i],t=transport.complete_slice_reads[i].tool,r=t.lossless_output_representation;
    completed(t,chunk);need(r.kind==="exact_ASCII_report_byte_slice"&&r.start===a&&r.end===b,"original slice interval");
    eq(triple(r.report),PINS.report,"slice complete report pin");eq(id(reportText.slice(a,b)),triple(t.complete_output_identity),"complete original slice bytes");
  }
  const initial=transport.initial_tool_capture,representation=initial.lossless_output_representation;
  completed(initial,"8f58be");
  need(representation.kind==="report_prefix_inserted_notice_and_report_suffix"&&representation.prefix_byte_count===524288&&representation.suffix_byte_count===524288&&representation.inserted_literal==="\n... 480366 bytes omitted ...\n"&&representation.exact_reconstruction_equal===true,"original truncated capture retained as such");
  eq(triple(representation.report),PINS.report,"truncated capture complete input pin");
  eq(id(reportText.slice(0,524288)+representation.inserted_literal+reportText.slice(-524288)),triple(initial.complete_output_identity),"exact truncated transport representation, not authoritative report");
  need(report.schema==="heptakernel.ready-selector-f10-full-data-decode.v1"&&report.status==="FIXED_F10_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS"&&report.complete_postreads_equal===true&&report.requires_successful_original_terminal===true,"complete saved raw observation");
  eq(triple(report.method),METHOD,"saved decoder source");
  need(Object.values(report.scope).every(x=>x===false),"do not adopt prior semantic/hardware qualification");
  need(original.scope.old_producer_replays===0&&original.scope.compiler_calls===0&&original.scope.target_calls===0&&original.scope.guest_calls===0&&original.scope.full_source_value_or_callee_contract_adoption===false,"original data-only scope");

  function functionText(name){
    const marker="\nfn "+name+"(",at=sourceText.indexOf(marker);
    need(at>=0&&sourceText.lastIndexOf(marker)===at,"one complete function "+name);
    const start=at+1,end=sourceText.indexOf("\nend\n",start);need(end>start,"complete function end");
    return {offset:start,text:sourceText.slice(start,end+5)};
  }
  const selectedSource=functionText("f10");
  need(selectedSource.offset===30968&&selectedSource.text.length===2168,"complete f10 source extent");
  eq(id(selectedSource.text),{bytes:2168,sha256:"fd305a95facef16fb32a490579c5e68aceaf12dbfb773c3d823e524a669f0fcf",git_blob:"387f0dac2588676c318e9761d266f2eb48bfa1ca"},"fixed full f10 function");
  eq(id(selectedSource.text),triple(report.source_binding.whole_function_identity),"saved source function identity");
  need(report.source_binding.name==="f10"&&report.source_binding.source_byte_offset===30968&&report.source_binding.saved_frame_allocation===1808,"saved source/frame binding");
  function params(raw){
    return raw===""?[]:raw.split(",").map(t=>{const m=/^([A-Za-z_]\w*):(u64|u32|bool)$/.exec(t);need(m,"typed source parameter");return {name:m[1],type:m[2]};});
  }
  const lines=selectedSource.text.trimEnd().split("\n");
  const declaration=/^fn f10\(([^)]*)\) -> \(u64\) effects\(privilege,atomic,read,write,trap\) entry\(start\)$/.exec(lines[0]);
  need(declaration,"unchanged six-word declaration");
  const formal=params(declaration[1]),variables=[],slots=new Map(),blocks=[],calls=[];let block=null,live=null;
  eq(formal,["slot","before","count","current","selected","reason"].map(name=>({name,type:"u64"})),"full entry formal order");
  function add(v){need(!slots.has(v.name),"unique SSA name");const s={...v,offset:-32-16*variables.length};variables.push(s);slots.set(v.name,s);return s;}
  formal.forEach(add);
  for(const line of lines.slice(1,-1)){
    let m;
    if((m=/^block ([a-z_]+)\(([^)]*)\)$/.exec(line))){
      need(!block||block.term,"previous source terminator");const ps=params(m[2]);
      if(m[1]==="start")eq(ps,formal,"entry parameters are not allocated twice");else ps.forEach(add);
      block={name:m[1],params:ps,operations:[],term:null};blocks.push(block);live=new Map(ps.map(v=>[v.name,v.type]));continue;
    }
    need(block&&!block.term,"complete source body order");
    if((m=/^  ([A-Za-z_]\w*):(u64|u32|bool) = ([a-z0-9_.]+)\(([^)]*)\)(?: (\{.*\}))?$/.exec(line))){
      const args=m[4]?m[4].split(","):[];need(args.every(a=>live.has(a)),"all operands block-local before use");
      need(["const","compare.lt","compare.le","compare.eq","compare.ne","bool.and","bit.and","int.sub.wrap","call"].includes(m[3]),"fixed source operation inventory");
      const result=add({name:m[1],type:m[2]});block.operations.push({name:m[1],operation:m[3],args,raw:line});
      if(m[3]==="call"){
        const a=json(m[5]||"null");need(a&&Object.keys(a).length===1&&/^f[0-9]+$/.test(a.function)&&m[2]==="u64"&&args.every(n=>live.get(n)==="u64"),"typed source CALL");
        calls.push({block:block.name,callee:a.function,result,arguments:args.map(n=>({...slots.get(n)})),source_line:line});
      }else if(m[3]==="const")need(args.length===0&&m[2]==="u64"&&/^\{"value":[0-9]+\}$/.test(m[5]||""),"literal source constant kept as text");
      else need(m[5]===undefined,"no unparsed operation attributes");
      live.set(m[1],m[2]);continue;
    }
    if((m=/^  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line))){
      need(live.get(m[1])==="bool","typed source branch");block.term={kind:"branch",condition:m[1],edges:[{to:m[2],args:m[3]?m[3].split(","):[]},{to:m[4],args:m[5]?m[5].split(","):[]}]};
      for(const e of block.term.edges)e.types=e.args.map(n=>{need(live.has(n),"source branch live argument");return live.get(n);});continue;
    }
    if((m=/^  ret\((\w+)\)$/.exec(line))){need(live.get(m[1])==="u64","full u64 return");block.term={kind:"return",value:m[1]};continue;}
    throw new Error("unparsed complete source line "+line);
  }
  need(lines.at(-1)==="end"&&block&&block.term,"complete function termination");
  eq(blocks.map(b=>b.name),["start","topology","idlemode","runningmode","checkblock","preempt","compensate","blockpath","invalid"],"all nine source blocks");
  for(const b of blocks)for(const e of b.term.edges||[]){const dst=blocks.find(d=>d.name===e.to);need(dst&&dst.params.length===e.args.length,"source branch arity");eq(e.types,dst.params.map(p=>p.type),"typed branch interface");}
  need(variables.length===76&&calls.length===3,"all SSA variables and source calls");
  eq(calls.map(c=>[c.callee,c.result.name,c.arguments.map(a=>a.name)]),report.source_binding.source_calls.map(c=>[c.function,c.result,c.argument_tokens]),"complete saved source CALL inventory");
  for(let i=0;i<3;i++){
    const w=WINDOWS[i],c=calls[i],callee=functionText(w.callee);
    need(c.callee===w.callee&&c.block===w.block&&c.result.name===w.result&&c.result.type==="u64"&&c.result.offset===w.result_slot&&c.arguments.length===w.argc,"derived source call order and result slot");
    const head=/^fn f[0-9]+\(([^)]*)\) -> \(u64\) effects\([^)]*\) entry\(start\)$/.exec(callee.text.split("\n")[0]);need(head,"complete callee declaration");
    const cp=params(head[1]);need(cp.length===w.argc&&cp.every(x=>x.type==="u64"),"internal u64 callee signature");
    c.callee_source={offset:callee.offset,identity:id(callee.text),formal_parameters:cp};
    if(w.return_at!==null)eq(blocks.find(b=>b.name===w.block).term,{kind:"return",value:w.result},"direct source forwarding of whole u64 result");
  }
  const rows=report.instructions;
  need(Array.isArray(rows)&&rows.length===400&&report.instruction_count===400,"complete original 400 rows");
  const index=new Map();let next=25073;
  for(const r of rows){
    small(r.text_offset,"text offset");small(r.next_offset,"next offset");small(r.size,"size");
    need(r.function==="f10"&&r.text_offset===next&&r.next_offset===next+r.size&&r.size>=1&&r.size<=15&&/^(?:[0-9a-f]{2})+$/.test(r.raw_hex)&&r.raw_hex.length===r.size*2,"whole contiguous raw record framing");
    need(!index.has(next),"unique instruction start");index.set(next,r);next=r.next_offset;
  }
  need(next===27612&&report.interval.start===25073&&report.interval.end===27612&&report.interval.bytes===2539,"whole saved f10 machine extent");
  eq(report.source_binding.complete_machine_interval,[25073,27612],"source binding extent");
  need(report.graph.machine_calls===3&&report.graph.callee_effects_and_normal_return_are_not_qualified===true,"saved callee scope");
  const graph=report.graph.edges;
  need(Array.isArray(graph)&&graph.length===409&&report.graph.edge_count===409,"whole raw graph count");
  const expected=[],predecessors=new Map(rows.map(r=>[r.text_offset,[]]));
  for(const r of rows){
    const c=r.control;let targets;
    if(c.kind==="conditional_branch"){small(c.target,"branch target");need(c.fallthrough===r.next_offset,"branch fallthrough");targets=[c.target,r.next_offset];}
    else if(c.kind==="direct_jump"){small(c.target,"jump target");targets=[c.target];}
    else if(c.kind==="direct_call"){small(c.target,"call target");need(c.fallthrough===r.next_offset&&c.call_fallthrough_requires_normal_return===true,"call continuation is conditional");targets=[c.target,r.next_offset];}
    else if(c.kind==="return"){need(c.fallthrough===null,"no return fallthrough");targets=["return_to_caller"];}
    else {need(c.kind==="fallthrough"&&c.fallthrough===r.next_offset,"known full-function graph kind");targets=[r.next_offset];}
    for(const t of targets){expected.push(JSON.stringify([r.text_offset,t]));if(typeof t==="number"&&index.has(t))predecessors.get(t).push(r.text_offset);}
  }
  const saved=graph.map(e=>{small(e.from,"graph source");need(index.has(e.from),"graph source in complete function");if(typeof e.to==="number")small(e.to,"graph target");else need(e.to==="return_to_caller","only saved terminal edge");return JSON.stringify([e.from,e.to]);});
  need(new Set(saved).size===409&&new Set(expected).size===409,"unique complete edges");eq(saved.slice().sort(),expected.slice().sort(),"all 409 edges reconstructed");
  need(Object.keys(report.graph.predecessors).length===400,"all saved predecessor entries");
  for(const [at,p]of predecessors){const old=report.graph.predecessors[String(at)];need(Array.isArray(old)&&old.every(Number.isSafeInteger),"safe saved predecessors");eq(old.slice().sort((a,b)=>a-b),p.slice().sort((a,b)=>a-b),"whole predecessor set");}
  function le32(n){small(n,"signed displacement");need(n>=-2147483648&&n<=2147483647,"signed32 range");let u=n<0?n+4294967296:n;let s="";for(let i=0;i<4;i++){s+=(u%256).toString(16).padStart(2,"0");u=Math.floor(u/256);}return s;}
  function reg(o,name,access){
    need(o&&o.kind==="register"&&o.name===name&&o.parent===name&&o.width===64&&o.bit_offset===0&&o.access===access&&o.write_preserves_parent_bits===null&&o.write_zeroes_parent_bits===null,"exact full qword register "+name);
  }
  function mem(o,base,disp,access,width=64){
    need(o&&o.kind==="memory"&&o.base===base&&o.index===null&&o.scale===1&&o.segment==="default"&&o.address_width===64&&o.displacement===disp&&o.width===width&&o.access===access&&o.rip_next_offset===null&&o.rip_relative_target===null,"exact memory address projection");
  }
  function preservesFlags(r){
    eq(r.flags.read,[],"window has no flags consumer");eq(r.flags.defined,[],"intrinsic flags not defined");eq(r.flags.undefined,[],"intrinsic flags not undefined");eq(r.flags.constant,{},"no intrinsic flags constants");eq(r.flags.preserved,FLAGS,"intrinsic flags preserved");need(r.flags.conditional===null,"no intrinsic flags condition");
  }
  function modrm(r,mnemonic,opcode,byte,disp){
    need(r.mnemonic===mnemonic&&r.size===7&&r.raw_hex==="48"+opcode+byte.toString(16).padStart(2,"0")+le32(disp)&&r.operand_order==="semantic destination/lhs first"&&r.operands.length===2,"whole exact REX.W/ModRM/disp32 encoding");
    const e=r.encoding,m=e.modrm;eq(e.legacy_prefixes,[],"no legacy prefix");need(e.opcode_hex===opcode&&e.rex&&e.rex.byte===72&&e.rex.W===1&&e.rex.R===0&&e.rex.X===0&&e.rex.B===0,"exact REX encoding");
    need(m&&m.byte===byte&&m.mode===2&&m.reg===((byte>>3)&7)&&m.rm===(byte&7)&&m.sib===null&&m.displacement.bytes===4&&m.displacement.signed===disp&&m.displacement.raw_hex===le32(disp),"complete ModRM displacement fields");
    need(r.operand_width===64&&r.implicit_operands.length===0&&r.stack_effect===null,"plain full-width move or address setup");preservesFlags(r);
  }
  function loadRAX(r,disp){modrm(r,"mov","8b",0x85,disp);reg(r.operands[0],"rax","write");mem(r.operands[1],"rbp",disp,"read");}
  function storeRAX(r,base,disp){modrm(r,"mov","89",base==="rbp"?0x85:0x82,disp);mem(r.operands[0],base,disp,"write");reg(r.operands[1],"rax","read");}
  function addressSetup(r,name,disp){modrm(r,"lea","8d",name==="rdi"?0xbd:0xb5,disp);reg(r.operands[0],name,"write");mem(r.operands[1],"rbp",disp,"address",null);}
  function callRow(r,w,edges){
    const delta=w.target-w.next;
    need(r.text_offset===w.call&&r.next_offset===w.next&&r.mnemonic==="call"&&r.size===5&&r.raw_hex==="e8"+le32(delta),"exact E8 and signed target");
    const c=r.control,e=r.encoding;
    need(c.kind==="direct_call"&&c.target===w.target&&c.fallthrough===w.next&&c.call_fallthrough_requires_normal_return===true&&c.trap===null,"conditional normal CALL continuation");
    eq(e.legacy_prefixes,[],"CALL prefixes");need(e.rex===null&&e.modrm===null&&e.opcode_hex==="e8","CALL raw shape");
    need(r.operands.length===1&&r.operands[0].kind==="relative_target"&&r.operands[0].text_offset===w.target,"relative target operand");
    const enc=r.operands[0].encoding;
    need(enc.kind==="immediate"&&enc.encoded_width===32&&enc.operation_width===64&&enc.interpretation==="sign_extend"&&enc.raw_hex===le32(delta)&&enc.signed_value===delta&&enc.unsigned_value===(delta<0?delta+4294967296:delta),"signed32 target fields");
    // enc.effective_value can be a wide u64 for a negative displacement.
    // It is deliberately not read, converted, compared or used.
    need(r.implicit_operands.length===1,"one implicit CALL stack operand");reg(r.implicit_operands[0],"rsp","read_write");
    need(r.stack_effect.rsp_change_at_transfer===-8&&r.stack_effect.callee_effects==="not modeled by the decoder","CALL intrinsic stack step only");
    eq(r.stack_effect.memory,[{access:"write",address:"old_rsp - 8",value:"next_offset",width:64}],"CALL return qword annotation");
    preservesFlags(r); // Intrinsic CALL flags do not summarize the callee.
    const branch=edges.filter(x=>x.from===w.call);
    need(branch.length===2,"one transfer and one conditional normal continuation");
    const target=branch.find(x=>x.to===w.target),cont=branch.find(x=>x.to===w.next);
    need(target&&target.kind==="direct_call"&&target.callee===w.callee&&target.target_decoded_here===false&&target.callee_contract_adopted===false,"callee edge has no adopted theorem");
    need(cont&&cont.kind==="fallthrough"&&cont.requires_callee_returns_normally_to_exact_continuation===true&&cont.callee_contract_adopted===false,"callee normal return is an explicit prerequisite");
  }
  function checkWindow(w,sourceCall,rs,edges,preds){
    need(rs.length===w.count&&rs[0].text_offset===w.start&&rs.at(-1).next_offset===w.end,"whole fixed straight window");
    let cursor=w.start;
    for(let i=0;i<rs.length;i++){
      const r=rs[i];need(r.text_offset===cursor,"no window byte gap");cursor=r.next_offset;
      if(i>0)eq(preds.get(r.text_offset),[rs[i-1].text_offset],"no internal bypass or outside predecessor");
      if(r.text_offset!==w.call&&r.mnemonic!=="ret")need(r.control.kind==="fallthrough"&&r.control.fallthrough===r.next_offset&&r.control.target===null,"straight ordinary step");
    }
    need(preds.get(w.start).length>0&&preds.get(w.start).every(x=>x<w.start||x>=w.end),"window entry only from outside, without proving it reachable");
    let i=0;const argumentCopies=[];
    for(let n=0;n<w.argc;n++){
      const a=sourceCall.arguments[n],at=-1808+16*n;
      need(a.type==="u64"&&small(a.offset,"source slot")%16===0,"source live u64 slot");
      loadRAX(rs[i],a.offset);storeRAX(rs[i+1],"rbp",at);
      argumentCopies.push({source_name:a.name,source_slot:a.offset,load:rs[i].text_offset,store:rs[i+1].text_offset,argument_vector_qword:[at,at+8],stride_bytes:16,bytes_copied:8});
      i+=2;
    }
    addressSetup(rs[i++],"rdi",-1808);addressSetup(rs[i++],"rsi",-1296);
    callRow(rs[i++],w,edges);
    loadRAX(rs[i++],-1296);storeRAX(rs[i++],"rbp",sourceCall.result.offset);
    let forwarding=null;
    if(w.return_at!==null){
      loadRAX(rs[i++],sourceCall.result.offset);
      const output=rs[i++];modrm(output,"mov","8b",0x95,-8);reg(output.operands[0],"rdx","write");mem(output.operands[1],"rbp",-8,"read");
      const write=rs[i++];storeRAX(write,"rdx",0);
      const leave=rs[i++],ret=rs[i++];
      need(leave.mnemonic==="leave"&&leave.raw_hex==="c9"&&leave.size===1&&leave.operands.length===0&&leave.next_offset===ret.text_offset,"normal LEAVE encoding and adjacency");
      need(leave.stack_effect.rsp_after==="old_rbp + 8"&&leave.stack_effect.rbp_after==="qword[old_rbp]","LEAVE annotated control reads");
      eq(leave.stack_effect.memory,[{access:"read",address:"old_rbp",width:64}],"saved BP qword read");
      need(ret.text_offset===w.return_at&&ret.mnemonic==="ret"&&ret.raw_hex==="c3"&&ret.size===1&&ret.operands.length===0&&ret.control.kind==="return"&&ret.control.fallthrough===null,"normal RET boundary");
      need(ret.stack_effect.rsp_change===8&&ret.stack_effect.rip_after==="qword[old_rsp]","RET annotated control read");
      eq(ret.stack_effect.memory,[{access:"read",address:"old_rsp",width:64}],"incoming return qword read");
      preservesFlags(leave);preservesFlags(ret);
      forwarding={saved_output_pointer_slot:-8,output_pointer_load:output.text_offset,whole_qword_output_store:write.text_offset,leave:leave.text_offset,ret:ret.text_offset,bytes_forwarded:8,normal_accesses_and_preserved_parent_controls_required:true,callee_result_value_not_constrained:true};
    }
    need(i===rs.length,"every selected instruction assigned exactly once");
    const cells=[...variables.map(v=>({name:v.name,lo:v.offset,hi:v.offset+8})),{name:"saved_output_pointer",lo:-8,hi:0},{name:"call_result",lo:-1296,hi:-1288},...argumentCopies.map((a,n)=>({name:"argument_"+n,lo:a.argument_vector_qword[0],hi:a.argument_vector_qword[1]}))];
    for(const c of cells)need(c.lo>=-1808&&c.hi<=0&&c.lo%8===0&&c.hi-c.lo===8,"modeled parent qword within frame");
    for(let a=0;a<cells.length;a++)for(let b=a+1;b<cells.length;b++)need(cells[a].hi<=cells[b].lo||cells[b].hi<=cells[a].lo,"source/result/vector/output cells numerically disjoint");
    return {callee:w.callee,source_block:w.block,source_call:sourceCall.source_line,interval:[w.start,w.end],instruction_count:rs.length,bytes:w.end-w.start,
      rows:rs.map(r=>({offset:r.text_offset,end:r.next_offset,size:r.size,mnemonic:r.mnemonic,raw_hex:r.raw_hex})),
      argument_copies:argumentCopies,setup:{RDI_relative_to_P:-1808,RSI_relative_to_P:-1296,preCALL_RBP:"P",preCALL_RSP:"P-1808"},
      call:{offset:w.call,target:w.target,normal_continuation:w.next,normal_return_required:true,callee_semantics_not_adopted:true,all_callee_flags_and_unspecified_registers_unconstrained:true},
      result_reload:{source_qword:[-1296,-1288],destination_source_variable:sourceCall.result.name,destination_qword:[sourceCall.result.offset,sourceCall.result.offset+8],bytes:8,range_not_narrowed:["0","18446744073709551615"]},
      normal_return_forwarding:forwarding,no_internal_bypass:true,source_value_at_window_entry_is_a_required_invariant:true,source_values_before_window_not_proved:true,physical_nonaliasing_not_proved:true};
  }
  const observations=[];
  for(let i=0;i<WINDOWS.length;i++){
    const w=WINDOWS[i],callSaved=report.graph.calls[i],entry=report.source_binding.callee_entry_data[i];
    need(callSaved.callee===w.callee&&callSaved.offset===w.call&&callSaved.target===w.target&&callSaved.normal_continuation===w.next&&callSaved.callee_contract_adopted===false,"saved full CALL inventory");
    need(entry.name===w.callee&&entry.call===w.call&&entry.entry===w.target&&entry.entry_bytes==="554889e5"&&entry.callee_decoded_or_proved_here===false,"saved callee-entry binding is data only");
    const chosen=rows.filter(r=>r.text_offset>=w.start&&r.text_offset<w.end);
    observations.push(checkWindow(w,calls[i],chosen,graph,predecessors));
  }
  need(observations.reduce((n,x)=>n+x.instruction_count,0)===51&&observations.reduce((n,x)=>n+x.bytes,0)===327,"three complete selected windows");
  const refusalControls=[];
  function refuse(name,run,expectedReason){
    let message=null;try{run();}catch(e){message=String(e.message);}
    need(message===expectedReason,"targeted synthetic control must refuse for the expected reason");
    refusalControls.push({name,status:"REFUSED",reason:message,synthetic_metadata_only:true,no_modified_binary_or_original_result_admitted:true});
  }
  const w=WINDOWS[1],normalRows=rows.filter(r=>r.text_offset>=w.start&&r.text_offset<w.end);
  refuse("source_argument_memory_annotation_disagrees_with_raw_and_slot",()=>{
    const altered=JSON.parse(JSON.stringify(normalRows));altered[0].operands[1].displacement+=16;
    checkWindow(w,calls[1],altered,graph,predecessors);
  },"exact memory address projection");
  refuse("normal_return_condition_removed",()=>{
    const altered=JSON.parse(JSON.stringify(graph));altered.find(e=>e.from===w.call&&e.to===w.next).requires_callee_returns_normally_to_exact_continuation=false;
    checkWindow(w,calls[1],normalRows,altered,predecessors);
  },"callee normal return is an explicit prerequisite");
  refuse("additional_predecessor_into_result_reload",()=>{
    const altered=new Map([...predecessors].map(([k,v])=>[k,v.slice()]));altered.get(w.next).push(25073);
    checkWindow(w,calls[1],normalRows,graph,altered);
  },"no internal bypass or outside predecessor");

  const parentSP=-1808,afterCallSP=parentSP-8,childBP=afterCallSP-8;
  const translate=(span)=>span.map(n=>small(childBP+n,"conditional affine span"));
  const geometry={
    coordinate:"offsets relative to live f10 RBP P, conditional on nonwrapping valid addresses",
    parent_complete_activation:[-1808,16],
    normal_CALL_return_qword:[afterCallSP,parentSP],
    callee_entry_SP:afterCallSP,
    callee_BP_after_normal_push_RBP:childBP,
    callee_saved_parent_BP_qword:[childBP,afterCallSP],
    argument_vector_offset_in_child_coordinates:-1808-childBP,
    result_qword_offset_in_child_coordinates:-1296-childBP,
    call_and_saved_BP_two_distinct_control_qwords:true,
    conditional_child_span_translations:[
      {callee:"f11",separate_contract_must_supply_span:[-1712,16],translated_span:translate([-1712,16]),callee_contract_adopted:false},
      {callee:"f12",separate_contract_must_supply_transitive_span:[-4432,16],translated_span:translate([-4432,16]),callee_contract_adopted:false}
    ],
    f38_child_footprint:"Requires its separate complete callee contract; this three-input data join does not supply one.",
    atomic_target_extra_obligation:"The entire physical shared target S=[a,a+8) of an atomic callee must also be disjoint from the complete live parent activation [-1808,16), all enclosing argument/result regions, and code, in addition to each callee's private activation contract. Child-only isolation does not protect the parent's other locals, saved output at -8, saved BP at 0 or return at 8.",
    physical_nonaliasing_or_mapping_established:false,
    stack_budget_or_runtime_qualification_adopted:false
  };
  eq(geometry.normal_CALL_return_qword,[-1816,-1808],"CALL control geometry");
  eq(geometry.callee_saved_parent_BP_qword,[-1824,-1816],"callee saved BP geometry");
  need(geometry.argument_vector_offset_in_child_coordinates===16&&geometry.result_qword_offset_in_child_coordinates===528,"internal vector/result translation");
  eq(geometry.conditional_child_span_translations[0].translated_span,[-3536,-1808],"conditional f11 footprint translation");
  eq(geometry.conditional_child_span_translations[1].translated_span,[-6256,-1808],"conditional f12 transitive footprint translation");
  for(const [role,raw]of Object.entries(texts))eq(id(raw),PINS[role],"immutable input string identity recheck "+role);
  const premises=[
    "A complete future caller relation must establish that the chosen setup-window start is reached normally, with RBP=P, RSP=P-1808 and every named live source SSA value in its derived frame qword. This checker does not prove the upstream f10 calculations or guards.",
    "The exact code, immutable uniform load bias, internal argument/result convention and x86-64 long mode with CET shadow-stack behavior excluded must be separately established. All address additions must avoid wrap and satisfy canonical-address, permissions and lifetime requirements.",
    "Each shown argument load/store, address setup, result load/store and optional forwarding/control read must complete normally. The static predecessor relation disallows an internal bypass in this saved graph; it does not prove a concrete path is reached.",
    "A separate callee theorem must supply its result, write footprint and normal return to the exact shown continuation. RBP=P and RSP=P-1808 must be restored. The parent's saved output pointer, saved BP, incoming return and other still-live source cells must remain valid and preserved. No callee is presumed correct here.",
    "The callee result is an arbitrary complete u64 qword written at [P-1296,P-1288). No inferred upper-bit zeroing or narrower value interval is used. The f11/f12 tails forward exactly that qword only under the normal-return and memory premises.",
    "All private cells and regions relied on by caller and callee must be physically isolated, with stable backing/mappings and no asynchronous interference, signals, interrupts, concurrent private mutation, reentrancy or entry into an instruction interior. Mere distinct virtual offsets are insufficient.",
    geometry.atomic_target_extra_obligation,
    "Any atomic memory, permissions, normal completion, memory ordering or fence contract is separate. Nothing here establishes a shared target value at the time f10 returns, or a scheduler/SMP/rollback guarantee.",
    "The f11/f12 span arithmetic is conditional on independent contracts supplying exactly the stated complete activation spans. It is not adoption of a saved stack bound, runtime stack test, whole-function semantics or kernel qualification."
  ];
  return {
    schema:"heptakernel.ready-f10-three-call-data-interface.v1",
    status:"FIXED_SOURCE_AND_SAVED_CALL_INTERFACE_DATA_JOIN_PASS",
    inputs:PINS,original_decoder:{source:METHOD,terminal:"bf6ade",exit_code:0,result:PINS.report,whole_original_stdio_and_transport_joined:true},
    source_function:{name:"f10",byte_offset:selectedSource.offset,identity:id(selectedSource.text),parameters:formal,source_blocks:blocks.map(b=>b.name),SSA_variable_count:variables.length,SSA_slot_rule:"-32 - 16*i",derived_slots:variables},
    complete_saved_raw_inventory:{instructions:400,bytes:2539,CFG_edges:409,call_edges:3,normal_call_continuations:3,returns:3},
    selected_windows:observations,selected_instructions:51,selected_bytes:327,
    geometry,premises,synthetic_refusal_controls:refusalControls,
    immutable_input_strings_rehashed:true,
    numeric_scope:"Only safe small offsets, widths, counts and raw hex are consumed. Non-safe JSON integers and all metadata decimals remain exact opaque tokens. Encoded wide immediate effective_value fields are never used.",
    evidence_boundary:"The object bytes are not a fourth input. Current raw windows are tied to the fixed complete decoder report and its original whole-byte custody. This checker does not newly read the object, rerun that decoder, or claim a second raw-to-machine proof.",
    conclusion:"Complete fixed source CALL names/arity/SSA slots match the saved full-width setup/result-transfer windows and their conditional normal-call graph edges. Future callee composition still needs every stated source-value, normal-return and physical-isolation premise.",
    scope:{new_instruction_execution_or_CPU_emulation:0,old_decoder_or_proof_calls:0,input_source_imports:0,compiler_calls:0,target_calls:0,object_loads:0,atomic_or_fence_execution:0,guest_calls:0,refs_written:0,upstream_f10_value_semantics_proved:false,callee_correctness_adopted:false,actual_mapping_or_physical_aliasing_verified:false,hardware_atomicity_or_ordering_verified:false,SMP_or_scheduler_qualified:false,whole_kernel_qualified:false}
  };
}
