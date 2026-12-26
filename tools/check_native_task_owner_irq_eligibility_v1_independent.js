function reviewOwnerIrqBridgeIndependent(T,I){
"use strict";
const PINS={"source":{"bytes":19773,"sha256":"020f59f95880142b5439a9d756b16c81af2a7f5b86247636162c998c504a83fb","git_blob":"1355fe8e4ce8daeb8a868452f459ee4cbcfa2799","mode":420},"old_source":{"bytes":19764,"sha256":"dcd84c3296777988519e2fc3c1d71f406e7eae93a6f3e4128e4109effb64d0f6","git_blob":"bf0d0a6036edb936f15cb60706c82e17c5f041fe","mode":420},"abi":{"bytes":17734,"sha256":"1a605cad1bd7bf0d896c4a6db1028f36c942ee20451020751ec8068c97c69a02","git_blob":"53973c3f81b8c61092c85332a93b22db11d782b8","mode":420},"old_abi":{"bytes":17734,"sha256":"8e78798637020cbef26942dc507fb961f2c231493f34950e21508a9b5831f3c4","git_blob":"d23a9f48f158794853336bb46d8785a61c9ea3e9","mode":420},"inverse":{"bytes":42593,"sha256":"57cc87e92bbdf4472041a8ad1c414d8b7665748de6f3291b975ee62db2dc5794","git_blob":"35f2afcbe23b06405ed3094795eaee7dd8113b3a","mode":420},"generator":{"bytes":9411,"sha256":"b7dec9c72a23de1ade02b291c127d077346cb9c6638656e30397389dc2534198","git_blob":"afcf5e78d42c4bdcf91d176ff2706a835d000c52","mode":420},"old_generator":{"bytes":9402,"sha256":"c98dca0ed96190d444eb9ffa2b1fb6fe0103c7fab3ca7bdb51ab5def4fbaed7d","git_blob":"e85defde24794a2bc305970b72ca7ea761fafe92","mode":420},"profile_revision":{"bytes":3331,"sha256":"10cfbe94a9cfdcb29a770fd6551da1a99d26d4ca72d3d0057cce5758fca0a0b0","git_blob":"9cd47e4829da4677f8a1bdfe42be0e84dc90ae1a","mode":420},"parent_iret":{"bytes":2750,"sha256":"ac5fea3962f518de9cfdab8bcd813cbfef9c4d074e9f50a8131b01cb5ed890c0","git_blob":"c6cb50f1b0a463e1e00b1865c562a5aa4aad40fe","mode":420},"owner_source":{"bytes":129820,"sha256":"79e76a22eed19a51afc67d8ee67410c0f78aad9a910a8296151df681d2c3bf7d","git_blob":"6f56daa113db592d98b91c9c7f231cd2f74d6fdb","mode":420},"owner_abi":{"bytes":16191,"sha256":"0d09ad3a93dbc91e50a920508ed1326a9ac65512319e2d026037a2eeceb28cc6","git_blob":"777e2ebde728dbf5ac8c202004c4c65090555d00","mode":420},"parent_cases":{"bytes":1375202,"sha256":"28e27ff6c2d278d8b0efb0d3b319dacba5f7d34443b9b1ebf23100580a042e47","git_blob":"ce01b45adefa8fa152535238cdde83d8309fc822","mode":420},"cases":{"bytes":1694725,"sha256":"0390106b172f895d0fc9b6565d9d2386855c50641c336f3187a4449eb78ea1cd","git_blob":"310f65d3c0f751e471224b1440feeddb324141e2","mode":420},"irq_abi":{"bytes":7002,"sha256":"aab6c22aad3d029c6438af1bac54eecb2d87d8c1ea7452b886ddf9c5510fcb99","git_blob":"633054e9fafea0ea6bc1c56e60c117e7200d4236","mode":420},"irq_terminal":{"bytes":184,"sha256":"7b643caf8db85491773acf4a8023adab895618575b6817addd8bddb1e616579e","git_blob":"be4b7cc9600b47f117828ea18ace2f08344a1ea2","mode":420},"irq_lock":{"bytes":3705,"sha256":"d6fc6a2bf6b8acb6120202a8e3a8553162275586ce061617a73fc31c32f33bc2","git_blob":"b25320f8cab8f23d00b14a49016ddbc1aff70e1f","mode":420},"irq_base_overlay":{"bytes":12815,"sha256":"2ffba268ee0429e48d438128645913f3567e0c06abfe57335af97587ac11a92a","git_blob":"461ddc30226afd08753f73498848dd21d21fb1d2","mode":420},"irq_selected_overlay":{"bytes":3852,"sha256":"2db8be39ffc445e082d2b955d89172eeff02be8306ae48b6d0b5d97d305d025d","git_blob":"5501d2d17a50982e2f356b3c807baa48e52829e2","mode":420},"vm":{"bytes":41198,"sha256":"c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6","git_blob":"7704818d957f205892305e6d6560899382b31ce8","mode":420},"unchanged_reference":{"bytes":3485,"sha256":"ad740a951b9e45f29ffcac7fcad3955040eb1a50f2d9ae429189d54da524c770","git_blob":"be479daaa222ab3b3658e54022a2b67ced651ad5","mode":420}};

const counts={},labels=[],evidence={};
function ok(value,group,name){if(!value)throw Error(group+": "+name);counts[group]=(counts[group]||0)+1;labels.push(group+"/"+name);}
const eq=(a,b)=>I.canonical(a)===I.canonical(b);
const decode=h=>{if(typeof h!=="string"||h.length%2||!/^[0-9a-f]*$/.test(h))throw Error("complete hex");return Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16));};
const encode=a=>Array.from(a,x=>x.toString(16).padStart(2,"0")).join("");
const same=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const get=(a,p)=>new DataView(a.buffer,a.byteOffset,a.byteLength).getBigUint64(p,true);
function put(a,p,n){new DataView(a.buffer,a.byteOffset,a.byteLength).setBigUint64(p,n,true);}
function sourceFunctions(source){
 const functions={};
 for(const m of source.matchAll(/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(start\)\n([\s\S]*?)^end\n/gm)){
  const blocks={},parts=[...m[5].matchAll(/^block (\w+)\(([^)]*)\)\n/gm)];
  for(let i=0;i<parts.length;i++){const p=parts[i];blocks[p[1]]={parameters:p[2]?p[2].split(","):[],lines:m[5].slice(p.index+p[0].length,i+1<parts.length?parts[i+1].index:m[5].length).trimEnd().split("\n")};}
  functions[m[1]]={text:m[0],body:m[0].trimEnd(),parameters:m[2]?m[2].split(","):[],result:m[3],effects:m[4].split(","),blocks,calls:[...m[5].matchAll(/\{"function":"([^"]+)"\}/g)].map(x=>x[1])};
 }return functions;
}
function countIR(fn){return Object.values(fn.blocks).reduce((n,b)=>n+b.lines.length,0);}
function forward(text,e){ok(e.count===1&&Number.isInteger(e.position)&&e.position>=0&&text.slice(e.position,e.position+e.old.length)===e.old,"inverse",e.label+" exact forward");return text.slice(0,e.position)+e.new+text.slice(e.position+e.old.length);}
function reverse(text,e){ok(text.slice(e.position,e.position+e.new.length)===e.new,"inverse",e.label+" exact reverse");return text.slice(0,e.position)+e.old+text.slice(e.position+e.new.length);}
ok(eq(Object.keys(T).sort(),Object.keys(PINS).sort()),"inputs","complete20 role set");
for(const[role,pin]of Object.entries(PINS))ok(typeof T[role]==="string"&&eq(I.identity(T[role]),pin),"inputs",role+" full identity");
const A=JSON.parse(T.abi),OA=JSON.parse(T.old_abi),R=JSON.parse(T.profile_revision),F=JSON.parse(T.cases),PF=JSON.parse(T.parent_cases),IRQ=JSON.parse(T.irq_abi),LOCK=JSON.parse(T.irq_lock),OABI=JSON.parse(T.owner_abi),INV=JSON.parse(T.inverse);
const H=sourceFunctions(T.source),OH=sourceFunctions(T.old_source),OWNER=sourceFunctions(T.owner_source),PARENT=sourceFunctions(T.parent_iret);
const ENTRY="native_task_owner_irq_eligibility_v1";
ok(T.old_source.split("\n")[0]==="hia-asm.v1 hepta.hia.program.v8 selfhost_elf","profile","original incompatible profile retained");
const required='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf';
ok(T.source.split("\n")[0]===required&&T.vm.includes('"'+required+'"'),"profile","new header matches unchanged actual SOURCE VM");
ok(T.vm.includes('tuple(lines[:2]) == (')&&T.vm.includes('"exact public profile"'),"profile","explicit signatures do not relax VM header");
ok(eq(R.VM_unchanged,PINS.vm)&&eq(R.old.source,PINS.old_source)&&eq(R.new_source,PINS.source),"profile","actual correction endpoints and unchanged VM");
const se={label:"profile-only source revision",...R.source_edit};
ok(forward(T.old_source,se)===T.source&&reverse(T.source,se)===T.old_source,"profile","single header span exact inverse");
const ge={label:"profile-only generator revision",...R.generator_edit};
ok(forward(T.old_generator,ge)===T.generator&&reverse(T.generator,ge)===T.old_generator,"profile","single generator span exact inverse");
ok(eq(R.cases_unchanged,PINS.cases)&&eq(R.reference_unchanged,PINS.unchanged_reference),"profile","all cases and reference unchanged");
ok(T.source.slice(T.source.indexOf("\n"))===T.old_source.slice(T.old_source.indexOf("\n")),"profile","all seven function bytes and export unchanged");
const ab=JSON.parse(T.abi);ab.baseline.full_inverse=OA.baseline.full_inverse;ab.bounds.bytes=OA.bounds.bytes;ab.source_identity=OA.source_identity;
ok(eq(ab,OA),"profile","only derived identities and byte bound changed in ABI");
ok(eq(INV.parent,PINS.parent_iret)&&eq(INV.child,PINS.source)&&INV.edits.length===3,"inverse","complete scalar parent and new source");
let text=T.parent_iret;const states=[];
for(const e of INV.edits){const before=I.identity(text);text=forward(text,e);states.push({label:e.label,offset:e.position,before,after:I.identity(text)});}
ok(text===T.source,"inverse","whole new source restored forward");
for(const e of [...INV.edits].reverse())text=reverse(text,e);
ok(text===T.parent_iret,"inverse","whole2750-byte parent restored backward");
let saved=PARENT.iret_user_admit.body;const semanticStates=[];
ok(INV.semantic_edits.length===8,"inverse","eight explicit saved-word changes");
for(const e of INV.semantic_edits){const before=I.identity(saved);saved=forward(saved,e);semanticStates.push({label:e.label,before,after:I.identity(saved)});}
ok(saved===H.irq_saved_words_admit.body,"inverse","whole IRQ-specific saved-word function");
for(const e of [...INV.semantic_edits].reverse())saved=reverse(saved,e);
ok(saved===PARENT.iret_user_admit.body,"inverse","whole original scalar function recoverable");
for(const name of ["gao_read","asr_frame_equal","osp_window","osp_geometry"]){
 ok(H[name].text===OWNER[name].text,"preserved",name+" complete owner source bytes");
 const pin=INV.retained.find(x=>x.name===name);
 ok(pin.text===H[name].body&&eq(pin.identity,I.identity(pin.text)),"preserved",name+" full inverse body");
}
ok(eq(INV.retained_from_owner_plan,PINS.owner_source),"preserved","frozen owner parent exact identity");
ok(INV.request_equal_derivation.parent_text===H.asr_frame_equal.body&&INV.request_equal_derivation.child_text===H.oir_request_equal.body,"inverse","complete comparator derivation bodies");
const generated=eval(T.generator)(T.parent_iret,T.owner_source,I);
ok(generated.source===T.source&&eq(generated.identity,PINS.source),"generation","pure literal builder exactly reproduces complete source");
ok(I.canonical(generated.inverse)===T.inverse,"generation","pure literal builder exactly reproduces complete inverse");
evidence.whole_inverse_states=states;evidence.saved_word_change_states=semanticStates;
const names=Object.keys(H);
ok(eq(names,["gao_read","asr_frame_equal","osp_window","osp_geometry","irq_saved_words_admit","oir_request_equal",ENTRY]),"shape","exact seven functions");
ok(T.source.split("\n")[1]==="exports("+ENTRY+")","shape","single dedicated data entry");
ok(eq(H[ENTRY].parameters,["sb:readbuf","sq:readbuf","sr:readbuf"])&&H[ENTRY].result==="u32"&&eq(H[ENTRY].effects,["read","trap"]),"shape","three readonly roots/u32/effect10/six words");
const shape={bytes:PINS.source.bytes,lines:T.source.trimEnd().split("\n").length,functions:names.length,blocks:0,instructions:0,max_block:0,max_physical_parameters:0};
for(const[name,fn]of Object.entries(H)){
 ok(fn.effects.every(e=>["read","trap"].includes(e))&&!/mutbuf|buffer\.(store|fill_range|copy_range)|\b(privilege|atomic)\b/.test(fn.text),"shape",name+" no write or privileged ability");
 const seen=new Set(),weights=p=>p.reduce((n,x)=>n+(/:(readbuf|mutbuf)$/.test(x)?2:1),0);
 ok(fn.parameters.length<=16&&weights(fn.parameters)<=16,"shape",name+" fixed compiler parameter caps");
 for(const[block,b]of Object.entries(fn.blocks)){
  shape.blocks++;shape.instructions+=b.lines.length;shape.max_block=Math.max(shape.max_block,b.lines.length);shape.max_physical_parameters=Math.max(shape.max_physical_parameters,weights(b.parameters));
  ok(b.lines.length<=64&&b.parameters.length<=16&&weights(b.parameters)<=16,"shape",name+":"+block+" unchanged local bounds");
  ok(b.lines.every(l=>l.startsWith("  ")),"shape",name+":"+block+" complete instruction lines");
 }
 ok(Object.keys(fn.blocks).length<=96,"shape",name+" block cap");
}
ok(eq(shape,{bytes:19773,lines:517,functions:7,blocks:49,instructions:452,max_block:53,max_physical_parameters:6}),"shape","independent complete shape");
ok(shape.bytes<=131072&&shape.lines<=4096&&shape.functions<=32,"shape","original component caps");
ok(eq(A.bounds.limits,{active_frames:4,block_fuel:8192,block_instructions:64,blocks_per_function:96,functions:32,instruction_fuel:65536,physical_parameters:16,public_physical_parameters:6,source_bytes:131072,source_lines:4096}),"bounds","unchanged full source contract");
function depth(name,stack=[]){if(stack.includes(name))throw Error("recursive new call graph");return Math.max(stack.length+1,...[...new Set(H[name].calls)].map(c=>depth(c,[...stack,name])));}
ok(depth(ENTRY)===3,"bounds","new entry exactly three frames");
ok(!T.source.includes('{"function":"native_task_owner_selected_plan_v1"}')&&!T.source.includes('{"function":"native_task_aggregate_selected_frame_v1"}'),"bounds","does not nest frozen four-frame plan or gate");
const per=Object.fromEntries(Object.entries(H).map(([name,f])=>[name,{ir:countIR(f),blocks:Object.fromEntries(Object.entries(f.blocks).map(([n,b])=>[n,b.lines.length])),calls:f.calls.reduce((o,c)=>(o[c]=(o[c]||0)+1,o),{})}]));
function loopCost(fn,n){return{instructions:fn.blocks.start.lines.length+(n+1)*fn.blocks.loop.lines.length+n*fn.blocks.byte.lines.length+fn.blocks.yes.lines.length,blocks:2*n+3,loads:2*n};}
const request=loopCost(H.oir_request_equal,304),frame=loopCost(H.asr_frame_equal,160);
for(const[name,n]of [["oir_request_equal",304],["asr_frame_equal",160]]){
 const f=H[name],success=loopCost(f,n);
 for(let k=1;k<=n;k++){
  const ir=f.blocks.start.lines.length+k*f.blocks.loop.lines.length+k*f.blocks.byte.lines.length+f.blocks.no.lines.length;
  ok(ir<=success.instructions&&2*k+2<=success.blocks,"loop_bounds",name+" all finite first-mismatch prefixes "+k);
 }
}
const acyclic=[ENTRY,"osp_geometry","irq_saved_words_admit"],directIR=acyclic.reduce((n,k)=>n+countIR(H[k]),0)+2*countIR(H.osp_window),directBlocks=acyclic.reduce((n,k)=>n+Object.keys(H[k].blocks).length,0)+2;
const reads=acyclic.reduce((n,k)=>n+H[k].calls.filter(x=>x==="gao_read").length,0);
const cost={direct_IR:directIR,direct_blocks:directBlocks,read_calls:reads,read_IR:countIR(H.gao_read),request_equal:request,frame_equal:frame,instructions:directIR+reads*countIR(H.gao_read)+request.instructions+frame.instructions,blocks:directBlocks+reads+request.blocks+frame.blocks,loads:reads*8+request.loads+frame.loads,stores:0,active_frames:depth(ENTRY)};
ok(cost.instructions===8160&&cost.blocks===1020&&cost.loads===1304&&cost.stores===0&&directIR===390&&directBlocks===39&&reads===47,"cost","complete transitive independent bound");
for(const key of ["instructions","blocks","loads","stores","active_frames","direct_IR","direct_blocks","read_calls","read_IR"])ok(cost[key]===A.bounds.conservative_per_call[key],"cost","ABI bound "+key);
ok(cost.instructions<=65536&&cost.blocks<=8192&&cost.active_frames<=4,"cost","original budgets retained");
evidence.shape=shape;evidence.per_function_static_counts=per;evidence.transitive_cost=cost;

function includes(text,needle,name){ok(text.includes(needle),"source_contract",name);}
const E=H[ENTRY],start=E.blocks.start.lines.join("\n");
ok(!/\bcall\(|buffer\.load\(/.test(start)&&start.includes("buffer.len(sb)")&&start.includes("buffer.len(sq)")&&start.includes("buffer.len(sr)"),"source_contract","all exact extents before any byte load");
includes(start,'const() {"value":464}',"B464");includes(start,'const() {"value":304}',"Q304");includes(start,'const() {"value":160}',"raw160");
includes(start,"branch irqe11 binding_header(sb,sq,sr) bad_shape()","wrong extent exits before helpers");
for(const[name,status]of [["bad_shape",1],["bad_binding_header",2],["bad_ticket",3],["bad_geometry",4],["bad_request_header",5],["bad_request_image",6],["bad_raw_image",7],["eligible",0]])
 ok(E.blocks[name].lines.length===2&&E.blocks[name].lines[0].includes('u32 = const() {"value":'+status+'}'),"source_contract",name+" dedicated u32 status");
const entryChecks=[
 ["binding_header",'const() {"value":3552848952062857032}',"exact B magic"],
 ["binding_header",'const() {"value":152}',"both B reserved words checked"],
 ["ticket","compare.eq(irqe32,irqe34)","full64 expected/observed generation"],
 ["ticket","compare.eq(irqe36,irqe38)","full64 binding epoch equality"],
 ["ticket","compare.gt(irqe36,irqe41)","nonzero independent epoch"],
 ["room",'const() {"value":18446744073709551613}',"old generation max U64MAX-2"],
 ["successor","int.add.wrap(irqe50,irqe53)","successor only after bounded generation"],
 ["successor","compare.eq(irqe52,irqe54)","exact planned successor"],
 ["geometry",'call(gb) {"function":"osp_geometry"}',"preserved complete owner geometry"],
 ["mapping","bit.and(irqe58,irqe59)","old generation parity"],
 ["mapping",'const() {"value":80}',"even maps slot1 logical offset80"],
 ["mapping",'const() {"value":72}',"odd maps slot0 logical offset72"],
 ["mapping",'const() {"value":96}',"even maps slot1 frame offset96"],
 ["mapping",'const() {"value":88}',"odd maps slot0 frame offset88"],
 ["mapping",'const() {"value":15}',"additional selected physical alignment16"],
 ["mapping","compare.eq(irqe66,irqe74)","full64 selected Q slot matches explicit map"],
 ["request_header",'const() {"value":3544425563450458440}',"exact Q magic"],
 ["request_header",'const() {"value":128}',"Q CPU zero"],
 ["request_header",'const() {"value":136}',"Q reserved zero"],
 ["request_bytes",'call(xb,xq) {"function":"oir_request_equal"}',"full304 before raw160"],
 ["frame_bytes",'call(fr,fq,irqe98) {"function":"asr_frame_equal"}',"raw root first and Q frame second"],
 ["frame_bytes",'const() {"value":0}',"raw begins at logical offset0"],
 ["saved_words",'{"function":"irq_saved_words_admit"}',"actual IRQ-specific scalar predicate"],
 ["saved_refusal",'const() {"value":7}',"scalar1..4 mapped to8..11"]
];
for(const[block,needle,label]of entryChecks)includes(E.blocks[block].lines.join("\n"),needle,label);
const savedBlock=E.blocks.saved_words.lines,literalMap={};
for(const line of savedBlock){const m=/^\s+(\w+):u64 = const\(\) \{"value":(\d+)\}$/.exec(line);if(m)literalMap[m[1]]=m[2];}
const loaded=[];
for(const line of savedBlock){const m=/^\s+(\w+):u64 = call\(raw,(\w+)\) \{"function":"gao_read"\}$/.exec(line);if(m)loaded.push([m[1],Number(literalMap[m[2]])]);}
ok(eq(loaded.map(x=>x[1]),[120,144,136,128,152]),"source_contract","exact RIP RSP flags CS SS offset order");
ok(savedBlock.find(x=>x.includes('"irq_saved_words_admit"')).includes("call("+loaded.map(x=>x[0]).join(",")+")"),"source_contract","all five complete words forwarded without truncation");
includes(H.oir_request_equal.text,'const() {"value":304}',"complete Q comparison length");
includes(H.oir_request_equal.text,'const() {"value":160}',"complete B embedded request offset");
includes(H.asr_frame_equal.text,'const() {"value":160}',"complete frame comparison length");
includes(H.asr_frame_equal.text,'const() {"value":144}',"complete Q embedded frame offset");
ok(!/buffer\.(store|fill_range|copy_range)|\bborrow\.|\bloan\.end/.test(T.source),"source_contract","entire component has no writes or hidden loans");
const SAVED=H.irq_saved_words_admit;
includes(SAVED.text,'minrip:u64 = const() {"value":1}',"IRQ RIP minimum1");
includes(SAVED.text,'minstack:u64 = const() {"value":1}',"IRQ RSP minimum1");
includes(SAVED.text,'cscode:u64 = const() {"value":67}',"IRQ full64 CS67");
includes(SAVED.text,'sscode:u64 = const() {"value":59}',"IRQ full64 SS59");
includes(SAVED.text,'required:u64 = const() {"value":514}',"IRQ required flags0x202");
includes(SAVED.text,'forbidden:u64 = const() {"value":18446744073707122728}',"full64 complement of IRQ allowed mask");
ok(!/stackaligned|page_mask|bad_overlap|block disjoint/.test(SAVED.text),"source_contract","legacy stack alignment/page-disjointness entirely removed");
ok((((1n<<64n)-1n)^18446744073707122728n)===2428887n,"terminal","full64 forbidden flags complement");
ok(eq(IRQ.raw_frame.layout,A.captured_raw.layout)&&IRQ.raw_frame.bytes===160&&IRQ.raw_frame.alignment===16,"terminal","exact actual160-byte IRQ layout and alignment");
ok(IRQ.admission.saved_cs===67&&IRQ.admission.saved_ss===59&&IRQ.admission.allowed_rflags===2428887&&IRQ.admission.required_rflags===514,"terminal","actual IRQ selectors/flags");
ok(LOCK.abi_sha256===PINS.irq_abi.sha256&&LOCK.entry_source_sha256===PINS.irq_terminal.sha256&&LOCK.overlay_sha256===PINS.irq_selected_overlay.sha256,"terminal","exact actual lock and terminal bodies");
includes(T.irq_base_overlay,"irq_user_imm(o, w, 0x81, 7, 2, 0x43, 4)","actual full64 selector lowering");
includes(T.irq_base_overlay,"irq_user_imm(o, w, 0xf7, 0, 2, 0xffdaf028, 4)","actual sign-extended forbidden immediate");
includes(T.irq_base_overlay,"irq_user_imm(o, w, 0x81, 7, 2, required, 4)","actual complete required mask");
const oldReturn=T.irq_selected_overlay.match(/_SAME_FRAME_RETURN = """([\s\S]*?)"""/)[1],newReturn=T.irq_selected_overlay.match(/_SELECTED_FRAME_RETURN = """([\s\S]*?)"""/)[1],lowering=T.irq_base_overlay.match(/LOWERING = r'''([\s\S]*?)'''/)[1];
ok(lowering.split(oldReturn).length-1===1,"terminal","whole existing return span uniquely located");
const reconstructed=lowering.replace(oldReturn,newReturn).replaceAll("irq_user_","irq_switch_");
ok(newReturn.indexOf("irq_user_frame_check(o, w)")<newReturn.indexOf("irq_user_reg(o, w, 0x89, 0, 4)"),"terminal","post-callback real checks precede RSP change");
evidence.terminal_lowering_reconstruction={identity:I.identity(reconstructed),scope:"Pure literal existing-overlay transformation, not emitted machine bytes or executed compiler."};
const bits=[0,1,2,4,6,7,8,9,10,11,16,18,21];let mask=0n;for(const bit of bits)mask|=1n<<BigInt(bit);
ok(mask===2428887n,"terminal","all explicitly permitted flag bits");
ok(A.export.physical_words===6&&A.export.result_type==="u32"&&A.export.returns_frame_pointer===false,"boundary","status is never a callback frame return");
ok(A.geometry.saved_rsp_alignment_required===false&&A.request.prior_plan_and_gate_success_required===true,"boundary","RSP no artificial alignment and prior qualification external");
ok(A.external_obligations.some(x=>x.includes("Capture raw160 from precisely"))&&A.external_obligations.some(x=>x.includes("No existing default-runtime producer")),"boundary","capture origin and missing physical integration explicit");
ok(A.external_obligations.some(x=>x.includes("live IF0/CS24/SS0"))&&A.external_obligations.some(x=>x.includes("old-generation selector")),"boundary","real caller state and old-generation ordering explicit");
ok(A.qualification.physical_return_ready===false&&A.qualification.VM===0&&A.qualification.HIA===0,"boundary","new subject has no execution qualification");

function independentIrqEligibilityData(B,Q,R){
 const rejected=s=>({status_u32:s,stores:0,all_roots_unchanged:true,physical_origin_proved:false,real_irq_return_ready:false});
 if(!(B instanceof Uint8Array)||!(Q instanceof Uint8Array)||!(R instanceof Uint8Array))throw Error("three readonly finite byte images");
 if(B.length!==464||Q.length!==304||R.length!==160)return rejected(1);
 const v=a=>new DataView(a.buffer,a.byteOffset,a.byteLength),bv=v(B),qv=v(Q),rv=v(R);
 const b=p=>bv.getBigUint64(p,true),q=p=>qv.getBigUint64(p,true),r=p=>rv.getBigUint64(p,true);
 if(b(0)!==3552848952062857032n||b(8)!==1n||b(144)!==0n||b(152)!==0n)return rejected(2);
 const generation=b(16),epoch=b(32);
 if(generation!==b(24)||epoch===0n||epoch!==b(40)||generation>18446744073709551613n||b(136)!==generation+1n)return rejected(3);
 const ceiling=1073741824n,physical=[b(88),b(96)],tops=[b(104),b(112)],cells=[b(48),b(56),b(64)],mapping=[b(72),b(80)];
 const windows=[];
 for(let i=0;i<2;i++){
  if(tops[i]<=16376n||tops[i]>ceiling||tops[i]%8n!==0n||physical[i]===0n||physical[i]%8n!==0n)return rejected(4);
  const low=tops[i]-16376n,high=tops[i];
  if(physical[i]<low||physical[i]>high-160n)return rejected(4);
  windows.push({low,high});
 }
 const intersects=(a,b)=>a.low<b.high&&b.low<a.high;
 if(intersects(windows[0],windows[1]))return rejected(4);
 for(let i=0;i<3;i++){
  const c=cells[i];
  if(c===0n||c%8n!==0n||c>ceiling-8n||cells.slice(0,i).includes(c))return rejected(4);
  if(windows.some(w=>intersects({low:c,high:c+8n},w)))return rejected(4);
 }
 if(!((mapping[0]===0n&&mapping[1]===1n)||(mapping[0]===1n&&mapping[1]===0n)))return rejected(4);
 const active=generation%2n===0n?0:1,target=1-active,observed=[b(120),b(128)];
 if(observed[active]!==0n||observed[target]!==physical[target])return rejected(4);
 if(q(32)!==mapping[target]||physical[target]%16n!==0n)return rejected(4);
 if(q(0)!==3544425563450458440n||q(8)!==1n||q(128)!==0n||q(136)!==0n)return rejected(5);
 if(!Q.every((byte,i)=>byte===B[160+i]))return rejected(6);
 if(!R.every((byte,i)=>byte===Q[144+i]))return rejected(7);
 const top=140737488355328n;
 if(r(120)===0n||r(120)>=top)return rejected(8);
 if(r(144)===0n||r(144)>=top)return rejected(9);
 if(r(128)!==67n||r(152)!==59n)return rejected(10);
 const flags=r(136);
 if((flags|2428887n)!==2428887n||(flags&514n)!==514n)return rejected(11);
 return{...rejected(0),derived:{old_generation:String(generation),next_generation:String(generation+1n),binding_epoch:String(epoch),target_physical_slot:target,target_logical_slot:String(mapping[target]),slot_cell_u64:String(cells[target+1]),physical_frame_u64:String(physical[target]),physical_stack_top_u64:String(tops[target])}};
}
function irqFrameDataAdmission(raw,physical){
 if(!(raw instanceof Uint8Array)||raw.length!==160)return "raw-extent";
 if(typeof physical!=="bigint"||physical<=0n||physical>=(1n<<64n))return "physical-type-or-zero";
 if((physical&15n)!==0n)return "frame-align16";
 if(physical>=(1n<<47n)||physical+159n>=(1n<<47n))return "frame-complete-lower-canonical";
 const u64=p=>{let n=0n;for(let i=7;i>=0;i--)n=n*256n+BigInt(raw[p+i]);return n;};
 if(u64(128)!==67n)return "saved-cs-full64";
 if(u64(152)!==59n)return "saved-ss-full64";
 const rip=u64(120),rsp=u64(144),flags=u64(136);
 if(rip===0n||rip>=(1n<<47n))return "saved-rip";
 if(rsp===0n||rsp>=(1n<<47n))return "saved-rsp";
 if((flags&~0x250fd7n)!==0n)return "saved-flags-outside-mask";
 if((flags&0x202n)!==0x202n)return "saved-flags-required";
 return "data-fields-admitted";
}

ok(F.schema==="heptakernel.owner-irq-eligibility-cases.v1"&&F.status==="FINITE_REFERENCE_DATA_ONLY_SUBJECT_UNEXECUTED","fixture","exact finite-only fixture state");
ok(F.cases.length===782&&Object.keys(F.images).length===1082,"fixture","complete782 cases and1082 images");
ok(eq(F.parent_fixture,PINS.parent_cases),"fixture","actual complete parent338 fixture");
const images={},used=new Set(),ids=new Set(),rows=[],byStatus={},aliases=[];
for(const[key,img]of Object.entries(F.images)){
 ok(eq(I.identity(img.hex),img.hex_text_identity)&&img.hex_text_identity.git_blob===key,"images",key+" complete hex text identity");
 const value=decode(img.hex);ok(value.length===img.raw_bytes&&value.length<=512,"images",key+" exact decoded extent");images[key]=value;
}
for(let ordinal=0;ordinal<F.cases.length;ordinal++){
 const row=F.cases[ordinal];ok(typeof row.id==="string"&&!ids.has(row.id),"fixture",ordinal+" unique original label");ids.add(row.id);
 const b=images[row.input.binding_image],q=images[row.input.request_image],r=images[row.input.raw_image];
 for(const ref of [row.input.binding_image,row.input.request_image,row.input.raw_image]){ok(ref in images,"fixture",ordinal+" complete input "+ref);used.add(ref);}
 const prior=[encode(b),encode(q),encode(r)],value=independentIrqEligibilityData(b,q,r),expected={...row.expected};delete expected.reason;
 ok(eq(value,expected),"finite_semantics",ordinal+"/"+row.id+" exact status/derived tuple/readonly boundary");
 ok(encode(b)===prior[0]&&encode(q)===prior[1]&&encode(r)===prior[2],"finite_semantics",ordinal+" independent data model preserved every input byte");
 ok(typeof row.expected.reason==="string"&&row.expected.reason.length>0,"fixture",ordinal+" original diagnostic label retained");
 byStatus[value.status_u32]=(byStatus[value.status_u32]||0)+1;
 rows.push({ordinal,id:row.id,status:value.status_u32,derived:value.derived||null});
 const layout=row.input.layout;
 if(layout){
  ok(layout.kind==="one-backing-readonly-subviews"&&layout.guards_preserved===true&&layout.physical_pointer_origin===false,"alias",ordinal+" readonly alias scope");
  used.add(layout.backing_image);const backing=images[layout.backing_image];ok(!!backing,"alias",ordinal+" complete backing");
  const subviews=[];
  for(const[name,input]of [["binding",b],["request",q],["raw",r]]){
   const view=layout.views[name];ok(Number.isInteger(view.offset)&&view.offset>=0&&view.offset+view.length<=backing.length&&view.length===input.length,"alias",ordinal+"/"+name+" exact extent");
   const sub=backing.subarray(view.offset,view.offset+view.length);ok(same(sub,input),"alias",ordinal+"/"+name+" actual coherent backing bytes");subviews.push(sub);
  }
  const before=encode(backing),got=independentIrqEligibilityData(...subviews);
  ok(eq(got,value)&&encode(backing)===before,"alias",ordinal+" actual overlapping readonly subviews preserve entire backing");
  aliases.push({ordinal,id:row.id,views:layout.views,backing_bytes:backing.length,status:value.status_u32});
 }
}
ok(used.size===1082&&Object.keys(images).every(k=>used.has(k)),"fixture","no omitted or unused image");
ok(eq(byStatus,{"0":162,"1":13,"2":5,"3":7,"4":46,"5":5,"6":305,"7":161,"8":4,"9":4,"10":16,"11":54}),"fixture","independently derived status census");
ok(eq(F.counts,{by_status:byStatus,cases:782,images:1082,planned_stores:0})&&eq(A.finite_data.counts,F.counts),"fixture","exact author census independently checked");
ok(aliases.length===7,"alias","all seven coherent alias offsets");
const parentReady=PF.cases.filter(c=>c.expected.kind==="OWNER_HANDOFF_PLAN"),retained=F.cases.filter(c=>c.origin.kind==="frozen-owner-plan-success");
ok(parentReady.length===71&&retained.length===71,"retention","all original71 successes present");
const alignmentRejects=[];
for(let i=0;i<71;i++){
 const p=parentReady[i],n=retained[i],B=images[n.input.binding_image],Q=images[n.input.request_image],raw=images[n.input.raw_image];
 ok(n.origin.parent_id===p.id&&n.id==="retained/"+p.id,"retention",i+" complete order and origin");
 ok(encode(B)===PF.images[p.input.binding_image].hex&&encode(Q)===p.expected.output_hex&&same(raw,Q.slice(144)),"retention",i+" full464/304/160 bytes preserved");
 const physical=BigInt(p.expected.return_u64),expected=physical%16n===0n?0:4;
 ok(n.expected.status_u32===expected,"retention",i+" original success narrowed only by IRQ alignment");
 const terminal=irqFrameDataAdmission(raw,physical);
 ok((expected===0&&terminal==="data-fields-admitted")||(expected===4&&terminal==="frame-align16"),"retention",i+" actual terminal field predicate");
 if(expected)alignmentRejects.push({id:p.id,physical:p.expected.return_u64});
}
ok(alignmentRejects.length===3,"retention","three original data successes are not IRQ16 eligible");
const seed=retained.find(c=>c.expected.status_u32===0);
const base={B:images[seed.input.binding_image],Q:images[seed.input.request_image],raw:images[seed.input.raw_image]};
for(let i=0;i<304;i++){
 const row=F.cases.find(c=>c.id==="full-binding304/byte-"+i);ok(!!row,"byte_coverage","request byte"+i+" present");
 const b=images[row.input.binding_image],q=images[row.input.request_image],r=images[row.input.raw_image];
 ok(b.length===464&&b.every((x,j)=>x===(j===160+i?(base.B[j]^1):base.B[j]))&&same(q,base.Q)&&same(r,base.raw),"byte_coverage","only embedded request byte"+i+" differs");
 ok(row.expected.status_u32===6,"byte_coverage","request byte"+i+" refusal");
}
for(let i=0;i<160;i++){
 const row=F.cases.find(c=>c.id==="full-raw160/byte-"+i);ok(!!row,"byte_coverage","raw byte"+i+" present");
 const r=images[row.input.raw_image];ok(same(images[row.input.binding_image],base.B)&&same(images[row.input.request_image],base.Q)&&r.every((x,j)=>x===(j===i?(base.raw[j]^1):base.raw[j])),"byte_coverage","only raw byte"+i+" differs");
 ok(row.expected.status_u32===7,"byte_coverage","raw byte"+i+" refusal");
}
const terminalTests=[];
function terminalProbe(name,offset,value,wanted){
 const raw=base.raw.slice();if(offset!==null)put(raw,offset,value);
 const result=irqFrameDataAdmission(raw,offset===null?value:1048416n);
 ok(result===wanted,"terminal_data",name);terminalTests.push({name,result});
}
for(let bit=0;bit<64;bit++){const flag=1n<<BigInt(bit);terminalProbe("full64 flags bit"+bit,136,514n|flag,(flag&2428887n)!==0n?"data-fields-admitted":"saved-flags-outside-mask");}
terminalProbe("fixed flag bit absent",136,512n,"saved-flags-required");terminalProbe("IF flag absent",136,2n,"saved-flags-required");
for(const[p,n]of [[128,67n],[152,59n]])terminalProbe("same low32 selector high32 "+p,p,n+(1n<<32n),p===128?"saved-cs-full64":"saved-ss-full64");
for(const p of [120,144]){
 terminalProbe("zero user address "+p,p,0n,p===120?"saved-rip":"saved-rsp");
 terminalProbe("first nonlower address "+p,p,1n<<47n,p===120?"saved-rip":"saved-rsp");
 terminalProbe("last lower address "+p,p,(1n<<47n)-1n,"data-fields-admitted");
 terminalProbe("unaligned first user byte "+p,p,1n,"data-fields-admitted");
}
for(const[name,n,status]of [["zero",0n,"physical-type-or-zero"],["only8",8n,"frame-align16"],["first16",16n,"data-fields-admitted"],["last160",(1n<<47n)-160n,"data-fields-admitted"],["partial160",(1n<<47n)-144n,"frame-complete-lower-canonical"],["wrap",(1n<<64n)-16n,"frame-complete-lower-canonical"]])terminalProbe("physical frame "+name,null,n,status);
ok(terminalTests.length===82,"terminal_data","exact independent82 terminal boundary vectors");
const extra=[];
function extraProbe(name,mutate,status){
 const x={B:base.B.slice(),Q:base.Q.slice(),raw:base.raw.slice()};mutate(x);const value=independentIrqEligibilityData(x.B,x.Q,x.raw);
 ok(value.status_u32===status,"additional_data",name);extra.push({name,status:value.status_u32,derived:value.derived||null});return{x,value};
}
const sync=x=>{x.Q.set(x.raw,144);x.B.set(x.Q,160);};
const generation=(x,n)=>{put(x.B,16,n);put(x.B,24,n);put(x.B,136,(n+1n)&((1n<<64n)-1n));const active=Number(n%2n),target=1-active;put(x.B,120+8*active,0n);put(x.B,120+8*target,get(x.B,88+8*target));put(x.Q,32,get(x.B,72+8*target));x.B.set(x.Q,160);};
for(const n of [0n,2n,(1n<<32n)+1n,(1n<<53n)+1n,(1n<<64n)-3n])extraProbe("consumable generation "+n,x=>generation(x,n),0);
for(const n of [(1n<<64n)-2n,(1n<<64n)-1n])extraProbe("exhausted generation "+n,x=>generation(x,n),3);
extraProbe("epochMAX is compared not incremented",x=>{put(x.B,32,(1n<<64n)-1n);put(x.B,40,(1n<<64n)-1n);},0);
extraProbe("observed generation same-low32 stale",x=>put(x.B,24,get(x.B,16)^(1n<<32n)),3);
extraProbe("observed epoch same-low32 stale",x=>put(x.B,40,get(x.B,32)^(1n<<32n)),3);
extraProbe("Q selected slot same-low32 mismatch",x=>{put(x.Q,32,get(x.Q,32)+(1n<<32n));x.B.set(x.Q,160);},4);
extraProbe("frame8inside valid window",x=>{const p=get(x.B,88)-8n;put(x.B,88,p);put(x.B,120,p);},4);
extraProbe("frame16inside valid window",x=>{const p=get(x.B,88)-16n;put(x.B,88,p);put(x.B,120,p);},0);
extraProbe("legacy user selector51 forbidden",x=>{put(x.raw,128,51n);sync(x);},10);
extraProbe("privileged selectors24/16 forbidden",x=>{put(x.raw,128,24n);put(x.raw,152,16n);sync(x);},10);
extraProbe("same page RIP/RSP now allowed by IRQ contract",x=>{put(x.raw,120,1n);put(x.raw,144,3n);sync(x);},0);
for(const bit of [8n,10n,16n])extraProbe("allowed TF DF RF "+bit,x=>{put(x.raw,136,514n|(1n<<bit));sync(x);},0);
extraProbe("all IRQ flags admitted",x=>{put(x.raw,136,2428887n);sync(x);},0);
extraProbe("full64 excluded high flag",x=>{put(x.raw,136,514n|(1n<<63n));sync(x);},11);
const witness=extraProbe("coherent altered PID does not authenticate prior aggregate",x=>{put(x.Q,40,get(x.Q,40)^(1n<<32n));x.B.set(x.Q,160);},0);
ok(!same(witness.x.Q,base.Q)&&same(witness.x.raw,base.raw),"boundary","coherent tuple witness changes prior frozen request but not raw image");
evidence.same_plan_external_witness={changed_request_offset:40,old_PID:get(base.Q,40).toString(),changed_PID:get(witness.x.Q,40).toString(),bridge_data_status:0,prior_frozen_request_still_equal:false,meaning:"The bridge has no aggregate A input. Matching B/Q/raw does not authenticate the required prior successful plan/gate; this explicit caller obligation is essential, not discharged by status0."};
evidence.finite_cases={cases:782,images:1082,by_status:byStatus,planned_stores:0,all_original71_retained:true,alignment_rejections:alignmentRejects,readonly_aliases:aliases};
evidence.complete_independent_rows={identity:I.identity(I.canonical(rows)),materialization:"COMPUTED_ONLY; full782 normalized semantic rows reproduced by this checker. Frozen reason text is retained but is not an independent semantic assertion."};
evidence.terminal_data_tests=terminalTests;evidence.additional_data_tests=extra;
return{
 schema:"heptakernel.owner-irq-eligibility.independent-peer.v1",
 status:"STATIC_FINITE_PASS_AFTER_PROFILE_CORRECTION",
 entry:"reviewOwnerIrqBridgeIndependent(T,I)",inputs:PINS,
 checks:Object.values(counts).reduce((a,b)=>a+b,0),checks_by_group:counts,
 full_check_labels:{identity:I.identity(I.canonical(labels)),materialization:"COMPUTED_ONLY; exactly reproducible."},
 evidence,
 old_profile_failure:{source:PINS.old_source,required_profile:required,actual_profile:T.old_source.split("\n")[0],diagnosis:"Static exact consumer mismatch, never an executed parse failure.",preserved:true,repair:R.source_edit},
 boundaries:[
  "No Python, project parser, HIA, SOURCE VM, compiler, native, guest, H, process or main execution.",
  "The literal JavaScript generator was replayed only to reconstruct source/inverse text; the semantic model is independently implemented finite byte/interval data code, not an HIA interpreter.",
  "The old bf0d source remains unexecuted HOLD. Only the new1355 profile agrees with the unchanged770481 consumer.",
  "Status0 is a u32 data eligibility result, never the physical callback return or proof of physical origin.",
  "Authentic same-plan/gate binding, raw capture from the selected physical address, lifetime/stability, actual owner serialization and all live IRQ CR3/TSS/GS/IF/selector conditions remain external.",
  "No future SOURCE driver or actual execution request is supplied or qualified by this core peer."
 ],
 candidate_modified:false,actual_subject_execution:null
};
}
