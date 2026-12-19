// SPDX-License-Identifier: MIT
// New independent data review; no author decoder or target invocation.
(function makeFixedDecoderPeer() {
  const parseExact = function parseExactIntegerJSON(text) {
  let p=0; const fail=message=>{throw Error(message+" at "+p);};
  const ws=()=>{while(p<text.length && /[\t\r\n ]/.test(text[p])) p++;};
  function value() {
    ws(); const c=text[p];
    if(c==='"') { const begin=p++; while(p<text.length) {if(text[p]==="\\"){p+=2;continue;}if(text[p++]==='"') return JSON.parse(text.slice(begin,p));}fail("unterminated string"); }
    if(c==="{") {p++;ws();const result={};if(text[p]==="}"){p++;return result;}while(true){ws();if(text[p]!=='"')fail("object key");const k=value();if(Object.hasOwn(result,k))fail("duplicate key");ws();if(text[p++]!==":")fail("colon");Object.defineProperty(result,k,{value:value(),enumerable:true,writable:true,configurable:true});ws();const sep=text[p++];if(sep==="}")return result;if(sep!==",")fail("object comma");}}
    if(c==="[") {p++;ws();const result=[];if(text[p]==="]"){p++;return result;}while(true){result.push(value());ws();const sep=text[p++];if(sep==="]")return result;if(sep!==",")fail("array comma");}}
    for(const [word,v] of [["true",true],["false",false],["null",null]])if(text.slice(p,p+word.length)===word){p+=word.length;return v;}
    const m=/^-?(?:0|[1-9][0-9]*)/.exec(text.slice(p));if(!m)fail("integer");p+=m[0].length;if(/[.eE]/.test(text[p]||" "))fail("non-integer number");const n=BigInt(m[0]);return n>=-9007199254740991n&&n<=9007199254740991n?Number(n):n;
  }
  const result=value();ws();if(p!==text.length)fail("trailing input");return result;
};
  const review = function reviewFixedDecoderRecords(input, H, parseExact) {
  const fail=m=>{throw Error(m);};
  const check=(v,m)=>{if(!v)fail(m);};
  const canon=v=>{
    if(typeof v==="bigint")return {"integer":v.toString()};
    if(typeof v==="number"){check(Number.isSafeInteger(v),"unsafe Number");return {"integer":String(v)};}
    if(Array.isArray(v))return v.map(canon);
    if(v&&typeof v==="object")return Object.fromEntries(Object.keys(v).sort().map(k=>[k,canon(v[k])]));
    return v;
  };
  const same=(a,b,m)=>check(JSON.stringify(canon(a))===JSON.stringify(canon(b)),m);
  const id=s=>H.identityData(H.utf8Data(s));
  same(id(input.method),{bytes:40262,sha256:"9ad307d15c7ffe539bda6a2df765dc05da86ffbcd143a3c152b41a71525d423c",git_blob:"69b9caa12ccec206af3151a5be086e4911b900a8"},"method pin");
  same(id(input.report),{bytes:788972,sha256:"4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",git_blob:"fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"},"report pin");
  same(id(input.hia),{bytes:85613,sha256:"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",git_blob:"d4de068775008199b30699cd89f756220d5b8f6a"},"HIA pin");
  same(id(input.prior_execution),{bytes:21946,sha256:"7636c9953c1b6a225e3ff44de7379c92e2bc40b80dbef553c75b48d3d996aa0c",git_blob:"9b624ab9652ec125fc14ff89a834ee471d84b859"},"prior viewer identity");
  const r=parseExact(input.report), prior=JSON.parse(input.prior_execution);
  check(prior.actual_tool_terminal.exit_code===0&&prior.actual_tool_terminal.chunk_id==="b34ddc","prior viewer original terminal");
  const priorLines=prior.actual_tool_terminal.output.trimEnd().split("\n"),priorHeader=parseExact(priorLines.shift());
  same(priorHeader.new_object,r.inputs.object,"prior whole object pin");
  same(priorHeader.old_disassembly,r.inputs.disassembly,"prior listing pin");
  check(priorHeader.instructions===328&&priorHeader.target_calls===0&&priorHeader.new_disassembler_calls===0,"prior viewer scope");
  const priorRows=priorLines.map(line=>{
    const m=/^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.+)$/.exec(line);check(m,"prior row syntax");
    return {address:parseInt(m[1],16),raw_hex:m[2].trim().replace(/ /g,""),assembly:m[3]};
  });
  check(priorRows.length===328,"whole prior rows");
  const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
  const fromHex=s=>{check(/^(?:[0-9a-f]{2})+$/.test(s),"canonical hex");return Uint8Array.from(s.match(/../g),x=>parseInt(x,16));};
  const unsigned=b=>{let n=0n;for(let i=b.length-1;i>=0;i--)n=n*256n+BigInt(b[i]);return n;};
  const signed=b=>{const n=unsigned(b);return b[b.length-1]&128?n-(1n<<BigInt(b.length*8)):n;};
  const R64=["rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"], R32=["eax","ecx","edx","ebx","esp","ebp","esi","edi"];
  const flags=["CF","PF","AF","ZF","SF","OF"], conditions={
    b:{flags_read:["CF"],predicate:"CF == 1"},
    be:{flags_read:["CF","ZF"],predicate:"CF == 1 or ZF == 1"},
    e:{flags_read:["ZF"],predicate:"ZF == 1"},
    ne:{flags_read:["ZF"],predicate:"ZF == 0"}
  };
  const reg=(n,w,access,rex=false)=>{
    let name,parent=n,bit=0;
    if(w===64)name=R64[n];else if(w===32)name=R32[n];
    else {name=(rex?["al","cl","dl","bl","spl","bpl","sil","dil"]:["al","cl","dl","bl","ah","ch","dh","bh"])[n];if(!rex&&n>=4){parent-=4;bit=8;}}
    const write=["write","read_write","conditional_read_write"].includes(access);
    return {kind:"register",name,parent:R64[parent],width:w,bit_offset:bit,access,
      write_zeroes_parent_bits:write&&w===32?[32,64]:null,
      write_preserves_parent_bits:write&&w===8?(bit===0?[8,64]:[[0,8],[16,64]]):null};
  };
  const flagRecord=m=>{
    const f={read:[],defined:[],constant:{},undefined:[],preserved:flags,conditional:null};
    if(["cmp","sub","add"].includes(m)){f.defined=flags;f.preserved=[];}
    if(["and","test"].includes(m)){f.defined=["PF","ZF","SF"];f.constant={CF:0,OF:0};f.undefined=["AF"];f.preserved=[];}
    if(["shr","shl"].includes(m)){f.preserved=[];f.conditional={
      effective_count:"CL & 63",count_zero:{preserved:flags},
      count_nonzero:{defined:["CF","PF","ZF","SF"],undefined:["AF"]},
      count_one:{OF:m==="shr"?"MSB(original_operand)":"MSB(result) xor CF"},
      count_gt_one:{undefined:["OF"]}};}
    if(m.startsWith("set"))f.read=conditions[m.slice(3)].flags_read;
    if(m==="je"||m==="jb")f.read=conditions[m.slice(1)].flags_read;
    return f;
  };
  const auditInstruction=row=>{
    const bytes=fromHex(row.raw_hex);let cursor=0;
    const take=n=>{check(cursor+n<=bytes.length,"raw field exceeds instruction");const out=bytes.slice(cursor,cursor+n);cursor+=n;return out;};
    const byte=()=>take(1)[0];let op=byte(),rex=false;
    if(op===0x48){rex=true;op=byte();}
    check(op<0x40||op>0x4f,"additional REX");let opcode=[op],enc=null,w=rex?64:32,m,ops=[],imp=[],stack=null,condition=null,flow="fallthrough",relative=null;
    const immediate=(size,sext)=>{const raw=take(size);return {kind:"immediate",access:"read",encoded_width:size*8,raw_hex:hex(raw),
      unsigned_value:unsigned(raw),signed_value:signed(raw),interpretation:sext?"sign_extend":"bit_pattern",
      operation_width:64,effective_value:BigInt.asUintN(64,sext?signed(raw):unsigned(raw))};};
    const rm=(width,access)=>{
      const b=byte(),mode=b>>>6,r=(b>>>3)&7,n=b&7;
      enc={byte:b,mode,reg:r,rm:n,sib:null,displacement:{bytes:0,raw_hex:"",signed:0}};
      if(mode===3)return [reg(n,width,access,rex),r];
      let base,index=null,scale=1,ds=0;
      if(n===4){const sib=byte(),i=(sib>>>3)&7,ba=sib&7;scale=2**(sib>>>6);index=i===4?null:R64[i];base=mode===0&&ba===5?null:R64[ba];if(base===null)ds=4;enc.sib={byte:sib,scale_bits:sib>>>6,index_bits:i,base_bits:ba};}
      else if(mode===0&&n===5){base="rip";ds=4;}else base=R64[n];
      if(mode===1)ds=1;if(mode===2)ds=4;const displacement=take(ds),d=ds?Number(signed(displacement)):0;
      enc.displacement={bytes:ds,raw_hex:hex(displacement),signed:d};
      return [{kind:"memory",address_width:64,width,access,base,index,scale,displacement:d,
        rip_next_offset:null,rip_relative_target:null,segment:"default",address_arithmetic:"modulo_2^64; validity is not proved"},r];
    };
    if([0x89,0x8b,0x39,0x21,0x85,0x01,0x29,0x8d].includes(op)){
      check(rex||op===0x89,"integer REX profile");let operand,n;
      if(op===0x89){[operand,n]=rm(w,"write");m="mov";ops=[operand,reg(n,w,"read",rex)];}
      if(op===0x8b){[operand,n]=rm(w,"read");m="mov";ops=[reg(n,w,"write",rex),operand];}
      if(op===0x8d){[operand,n]=rm(null,"address");check(operand.kind==="memory","LEA memory form");m="lea";ops=[reg(n,w,"write",rex),operand];}
      if([0x39,0x21,0x85,0x01,0x29].includes(op)){m=({57:"cmp",33:"and",133:"test",1:"add",41:"sub"})[op];[operand,n]=rm(w,["cmp","test"].includes(m)?"read":"read_write");ops=[operand,reg(n,w,"read",rex)];}
    }else if(op===0x81||op===0x83){
      check(rex,"group REX");let operand,ext;[operand,ext]=rm(64,"read_write");m=({4:"and",5:"sub",7:"cmp"})[ext];check(m,"group extension");if(m==="cmp")operand.access="read";ops=[operand,immediate(op===0x81?4:1,true)];
    }else if(op>=0xb8&&op<=0xbf){check(rex,"MOVABS REX");m="movabs";ops=[reg(op-0xb8,64,"write",true),immediate(8,false)];}
    else if(op===0xd3){check(rex,"shift REX");let operand,ext;[operand,ext]=rm(64,"conditional_read_write");check(ext===4||ext===5,"shift extension");m=ext===4?"shl":"shr";ops=[operand,reg(1,8,"read")];}
    else if(op===0x0f){
      check(!rex,"two-byte profile");const second=byte();opcode.push(second);
      if([0x92,0x96,0x94,0x95].includes(second)){let operand,ext;[operand,ext]=rm(8,"write");check(ext===0,"fixed SETcc extension");m=({146:"setb",150:"setbe",148:"sete",149:"setne"})[second];w=8;ops=[operand];condition=conditions[m.slice(3)];}
      else if(second===0xb6){const [operand,n]=rm(8,"read");m="movzbl";w=32;ops=[reg(n,32,"write"),operand];}
      else if(second===0x84){m="je";w=null;flow="conditional_branch";relative=immediate(4,true);condition=conditions.e;}
      else if(second===0x0b){m="ud2";w=null;flow="trap";}
      else fail("unsupported actual second opcode");
    }else if([0xe8,0xe9,0x72].includes(op)){
      check(!rex,"transfer REX");m=({232:"call",233:"jmp",114:"jb"})[op];w=null;
      flow=({call:"direct_call",jmp:"direct_jump",jb:"conditional_branch"})[m];relative=immediate(op===0x72?1:4,true);
      if(m==="jb")condition=conditions.b;
      if(m==="call"){imp=[reg(4,64,"read_write")];stack={rsp_change_at_transfer:-8,memory:[{access:"write",width:64,address:"old_rsp - 8",value:"next_offset"}],callee_effects:"not modeled by the decoder"};}
    }else if(op===0x55){check(!rex,"push REX");m="push";w=64;ops=[reg(5,64,"read")];imp=[reg(4,64,"read_write")];stack={rsp_change:-8,memory:[{access:"write",width:64,address:"old_rsp - 8"}]};}
    else if(op===0xc9){check(!rex,"leave REX");m="leave";w=64;imp=[reg(5,64,"read_write"),reg(4,64,"write")];stack={rsp_after:"old_rbp + 8",rbp_after:"qword[old_rbp]",memory:[{access:"read",width:64,address:"old_rbp"}]};}
    else if(op===0xc3){check(!rex,"ret REX");m="ret";w=64;flow="return";imp=[reg(4,64,"read_write")];stack={rsp_change:8,rip_after:"qword[old_rsp]",memory:[{access:"read",width:64,address:"old_rsp"}],platform_shadow_stack_effects:"outside stated execution model"};}
    else fail("unsupported actual opcode");
    check(cursor===bytes.length&&cursor<=15,"raw complete instruction length");
    const next=row.text_offset+cursor,target=relative?next+Number(relative.signed_value):null;
    if(relative)ops=[{kind:"relative_target",access:"control",text_offset:target,encoding:relative}];
    for(const o of ops)if(o.kind==="memory"&&o.base==="rip"){o.rip_next_offset=next;o.rip_relative_target=next+o.displacement;}
    const expected={text_offset:row.text_offset,next_offset:next,size:cursor,raw_hex:hex(bytes),mnemonic:m,operand_width:w,
      encoding:{legacy_prefixes:[],rex:rex?{byte:72,W:1,R:0,X:0,B:0}:null,opcode_hex:hex(opcode),modrm:enc},
      operands:ops,operand_order:"semantic destination/lhs first",implicit_operands:imp,flags:flagRecord(m),condition,stack_effect:stack,
      control:{kind:flow,target,fallthrough:["fallthrough","conditional_branch","direct_call"].includes(flow)?next:null,
        call_fallthrough_requires_normal_return:flow==="direct_call",trap:flow==="trap"?"#UD":null}};
    same(row,expected,"complete record mismatch at "+row.text_offset);
    return bytes;
  };
  check(r.status==="FIXED_BYTE_DECODE_AND_LISTING_JOIN_PASS"&&r.requires_successful_original_terminal===true,"status scope");
  same(r.method,id(input.method),"report method");
  same(r.inputs.source,id(input.hia),"report source");
  check(Object.values(r.scope).every(x=>x===false),"scope remains false");
  check(r.complete_postreads_equal===true,"author postreads claim");
  check(r.instructions.length===328&&r.independent_saved_listing_join.length===328,"whole row counts");
  const all=[],mnemonics={},widths={},memoryEffects={},targets=[],special=[];
  let cursor=70373;
  for(let i=0;i<r.instructions.length;i++){
    const row=r.instructions[i];check(row.text_offset===cursor,"continuous starts");const raw=auditInstruction(row);all.push(...raw);cursor=row.next_offset;
    mnemonics[row.mnemonic]=(mnemonics[row.mnemonic]||0)+1;widths[String(row.operand_width)]=(widths[String(row.operand_width)]||0)+1;
    for(const o of row.operands)if(o.kind==="memory")memoryEffects[o.access]=(memoryEffects[o.access]||0)+1;
    if(row.control.target!==null)targets.push({from:row.text_offset,to:row.control.target,kind:row.control.kind});
    if(["call","ret","leave","ud2","shl","shr"].includes(row.mnemonic)||row.raw_hex==="89c0")special.push({offset:row.text_offset,raw_hex:row.raw_hex,mnemonic:row.mnemonic});
    const join=r.independent_saved_listing_join[i];
    check(join.text_offset===row.text_offset&&join.equal_to_independent_decode===true,"listing row relation");
    const lm=/^\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.+)$/.exec(join.original_line);check(lm,"listing syntax");
    check(parseInt(lm[1],16)===row.text_offset&&lm[2].trim().replace(/ /g,"")===row.raw_hex,"listing raw relation");
    const projection={mnemonic:row.mnemonic,operands:row.operands.map(o=>{
      if(o.kind==="register")return {kind:o.kind,name:o.name,width:o.width};
      if(o.kind==="memory")return {kind:o.kind,width:o.width,base:o.base,index:o.index,scale:o.scale,displacement:o.displacement};
      if(o.kind==="immediate")return {kind:o.kind,width:o.operation_width,effective_value:o.effective_value};
      return {kind:o.kind,text_offset:o.text_offset};
    })};
    same(join.normalized,projection,"whole normalized listing row");
    const old=priorRows[i];check(old.address===row.text_offset&&old.raw_hex===row.raw_hex&&old.assembly===lm[3],"prior independent whole-byte viewer relation");
  }
  check(cursor===72371,"exact final interval");
  const whole=H.identityData(Uint8Array.from(all));same(whole,{bytes:1998,sha256:"a1249f61b79a4ce9dff8d6b18aa165ec79a014d0f0354d2187e52361679f6bd1",git_blob:"9dd92c21f4cf0c11ec2b83274b4789dd39b533d6"},"whole raw interval");
  const starts=new Set(r.instructions.map(x=>x.text_offset));for(const t of targets){check(starts.has(t.to),"branch target boundary");check(t.kind==="direct_call"?(t.from===71764&&t.to===71924):(t.from<71924)===(t.to<71924),"function transfer boundary");}
  same(r.graph.direct_calls,[{at:71764,target:71924}],"single call");
  same(r.graph.trap_sites,r.instructions.filter(x=>x.control.kind==="trap").map(x=>x.text_offset),"trap sites");
  same(r.graph.return_sites,r.instructions.filter(x=>x.control.kind==="return").map(x=>x.text_offset),"return sites");
  check(r.graph.all_numeric_targets_on_instruction_boundaries===true&&r.graph.all_noncall_branches_within_original_function===true&&r.graph.reachability_and_trap_unreachability_proved===false,"graph qualification");
  for(const f of r.graph.functions){
    const body=r.instructions.filter(x=>x.text_offset>=f.start&&x.text_offset<f.end),hist={};
    for(const row of body)hist[row.mnemonic]=(hist[row.mnemonic]||0)+1;
    same(f.mnemonics,hist,"function histogram");
    same(f.control_edges,targets.filter(x=>x.from>=f.start&&x.from<f.end),"full function edges");
    same(f.bytes,f.end-f.start,"function bytes");
  }
  same(r.source_bindings.map(x=>x.name),["f38","f39"],"source binding list");
  same(r.graph.functions.map(f=>({name:f.name,start:f.start,end:f.end,instructions:f.instructions})),[{name:"f38",start:70373,end:71924,instructions:255},{name:"f39",start:71924,end:72371,instructions:73}],"function framing");
  for(const binding of r.source_bindings){const start=input.hia.indexOf("fn "+binding.name+"("),end=input.hia.indexOf("\nend\n",start)+5;check(start>=0&&end>start,"source slice");same(binding.identity,id(input.hia.slice(start,end)),"source slice identity");same(start,binding.source_byte_offset,"source offset");}
  const controls=r.data_controls;check(controls.byte_controls.length===27&&controls.byte_controls.filter(x=>x.status==="ACCEPTED_DATA").length===13&&controls.byte_controls.filter(x=>x.status==="REJECTED_DATA").length===14,"saved byte controls");
  same(controls.byte_controls.find(x=>x.name==="imm8_sign_extension").expected.immediate,18446744073709551615n,"u64 lossless data");
  same(controls.byte_controls.find(x=>x.name==="imm32_sign_extension").expected.immediate,18446744071562067968n,"signed imm32 lossless data");
  same(controls.byte_controls.find(x=>x.name==="rexb8_imm64_bit_pattern").expected.immediate,18446744073709551615n,"MOVABS lossless data");
  check(controls.actual_instruction_last_byte_truncations_rejected===328&&controls.listing_mixed_width_rejected&&controls.listing_target_mutation_detected&&controls.listing_register_width_mutation_detected,"saved negative-control scope");
  return {schema:"heptakernel.ready-helper-decoder-independent-data-peer.v1",status:"COMPLETE_FIXED_RECORDS_CHECKED",
    inputs:{method:id(input.method),report:id(input.report),source:id(input.hia),prior_viewer_execution:id(input.prior_execution)},
    exact_integer_json:true,complete_instruction_records:328,complete_listing_records:328,range:whole,
    mnemonics,operand_widths:widths,explicit_memory_operand_effects:memoryEffects,direct_transfers:targets,special_instructions:special,
    original_controls_read:{accepts:13,rejects:14,truncations:328,listing:3,reexecuted:false},
    semantic_scope:"Record bitfields/effects were independently reconstructed as data and compared; no HIA refinement, target execution, or actual memory/CET admission.",
    executions:{author_decoder_calls:0,object_loads:0,target_calls:0,compiler_calls:0,disassembler_calls:0,old_method_calls:0}};
};
  return (input,H) => review(input,H,parseExact);
})
