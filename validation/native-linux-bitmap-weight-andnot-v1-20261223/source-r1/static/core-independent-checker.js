(function reviewWeightAndNot68Independent(bundleText,manifestText,finalText,I){
"use strict";
function checkWeightAndNotIdentityAndLinux(B,M,F,I,check) {
 const files=B.files,prefix="tests/fixtures/linux_bitmap_weight_andnot_v1/",linux="tests/linux_reference/bitmap_weight_andnot_locked/",get=p=>files[p].content;
 const eq=(a,b)=>I.canonical(a)===I.canonical(b),sid=(s,id)=>{const x=I.identity(s,id.mode??420);return ["bytes","git_blob","sha256"].every(k=>x[k]===id[k])&&(id.mode===undefined||x.mode===id.mode);};
 const paths=Object.keys(files).sort();
 check(paths.length===68&&B.source_count===68&&M.source_count===68&&M.files.length===68,"68 complete bodies and manifest");
 for(const path of paths){const row=files[path],mr=M.files.find(x=>x.path===path);check(sid(row.content,row),"whole file "+path);check(mr&&["bytes","sha256","git_blob","mode"].every(k=>mr[k]===row[k]),"manifest "+path);}
 const lock=JSON.parse(get("compatibility/native-linux-bitmap-weight-andnot-v1-linux-source-lock.json")),D={};
 check(lock.repository==="gregkh/linux"&&lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","pinned repository and commit");
 check(lock.files.length===36&&lock.definitions.length===16,"36 complete Linux files / 16 definition spans");
 for(const r of lock.files)check(r.local_path===linux+r.upstream_path&&r.commit===lock.commit&&r.repository===lock.repository&&sid(get(r.local_path),r),"complete upstream "+r.upstream_path);
 for(const d of lock.definitions){const span=get(linux+d.upstream_path).split("\n").slice(d.start_line-1,d.end_line).join("\n");check(span===d.text&&sid(span,d),"exact upstream definition "+d.name);D[d.name]=span;}
 check(I.identity(get(linux+"lib/bitmap.c")).git_blob==="ed685127a1073b175f8a15352b59749b790dd8d4"&&I.identity(get(linux+"include/linux/bitmap.h")).git_blob==="7df1573a409c3c4959d119c337672965e27d5102","fixed full bitmap.c / bitmap.h");
 check(D.__bitmap_weight_andnot.includes("BITMAP_WEIGHT(bitmap1[idx] & ~bitmap2[idx], bits)"),"generic right complement before conjunction");
 check(D.BITMAP_WEIGHT.includes("__bits / BITS_PER_LONG")&&D.BITMAP_WEIGHT.includes("__bits % BITS_PER_LONG")&&D.BITMAP_WEIGHT.includes("(FETCH) & BITMAP_LAST_WORD_MASK(__bits)"),"generic full words and masked residual");
 check(D.bitmap_weight_andnot.includes("*src1 & ~(*src2) & BITMAP_LAST_WORD_MASK(nbits)")&&D.bitmap_weight_andnot.includes("return __bitmap_weight_andnot(src1, src2, nbits);"),"inline and generic same logical-bit domain");
 check(D.small_const_nbits.includes("(nbits) > 0")&&D.small_const_nbits.includes("(nbits) <= BITS_PER_LONG"),"zero never takes dereferencing inline branch");
 check(D.BITMAP_LAST_WORD_MASK.includes("~0UL >> (-(nbits) & (BITS_PER_LONG - 1))"),"exact-multiple last-word mask");
 function whole(proof,parent,candidate,count){
  const q=JSON.parse(get(prefix+proof)),old=get(prefix+parent),now=get(candidate);let s=old;
  check(q.edits.length===count&&sid(old,q.parent_identity)&&sid(now,q.candidate_identity),"inverse endpoints "+proof);
  for(let i=0;i<count;i++){const e=q.edits[i];check(eq(Object.keys(e).sort(),["byte_position","label","new","old","position","state_after","state_before"].sort()),"inverse exact schema "+proof+"/"+i);check(sid(s,e.state_before)&&Number.isSafeInteger(e.position)&&e.position>=0&&I.utf8(s.slice(0,e.position)).length===e.byte_position&&s.slice(e.position,e.position+e.old.length)===e.old,"inverse forward span "+proof+"/"+i);s=s.slice(0,e.position)+e.new+s.slice(e.position+e.old.length);check(sid(s,e.state_after),"inverse forward whole "+proof+"/"+i);}
  check(s===now,"complete forward equality "+proof);
  for(let i=count-1;i>=0;i--){const e=q.edits[i];check(sid(s,e.state_after)&&s.slice(e.position,e.position+e.new.length)===e.new,"inverse reverse span "+proof+"/"+i);s=s.slice(0,e.position)+e.old+s.slice(e.position+e.new.length);check(sid(s,e.state_before),"inverse reverse whole "+proof+"/"+i);}check(s===old,"complete reverse equality "+proof);
 }
 whole("hia-whole-inverse.json","parent-predicates.hepta.txt","src/linux_bitmap_weight_andnot_v1.hepta",13);
 whole("typed-vm-whole-inverse.json","parent-typed-vm.py.txt","tests/linux_bitmap_weight_andnot_v1_typed_vm.py",7);
 const A=JSON.parse(get("compatibility/native-linux-bitmap-weight-andnot-v1-abi.json")),VM=get("tests/linux_bitmap_weight_andnot_v1_typed_vm.py"),H=get("src/linux_bitmap_weight_andnot_v1.hepta");
 check(sid(H,A.source_identity)&&A.export_count===2&&A.expected_metadata_bytes===672,"exact ABI source / 2 exports / 672 bytes");
 for(const e of A.exports)check(eq(e.parameter_codes,[6,1,1])&&e.scalar_register_words===4&&e.effect_mask===10&&eq(e.effects,["read","trap"])&&e.output_argument_index===null&&e.unsigned_int_bits===32,"readonly scalar ABI "+e.name);
 check(A.input.capture_max_bytes===8192&&A.input.logical_bitmap_max_bytes===4096&&A.input.max_nbits===32768&&A.input.right_source_slice_may_overlap_left===true,"complete paired domain / readonly overlap");
 check(A.output.mutable_roots===0&&A.output.input_entire_root_unchanged_on_all_paths&&A.output.count_is_not_a_boolean,"full readonly root / scalar count");
 check(A.source_interpreter_bounds.instruction_fuel===65536&&A.source_interpreter_bounds.block_fuel===8192&&A.source_interpreter_bounds.physical_parameters_per_block===16,"unchanged budget / compiler limit");
 check(VM.includes('LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}')&&VM.includes('value = (~operands[0]) & LIMITS[typ]')&&VM.includes('typ in ("u64", "u8") and types == (typ,)'),"actual width-masked u8 complement typing/evaluation");
 check(VM.includes('INSTRUCTION_FUEL = {name: 65536 for name in EXPORTS}')&&VM.includes('BLOCK_FUEL = {name: 8192 for name in EXPORTS}'),"VM original fuel constants");
 check(A.qualification.state==="UNEXECUTED_H0_CANDIDATE"&&A.qualification.source_interpreter_executions===0&&A.qualification.native_calls===0&&A.qualification.compiler_invocations===0&&A.qualification.parent_qualification_not_inherited,"new component unexecuted");
 check(A.parent_constraints.weight_and_execution_qualification_inherited===false&&A.parent_constraints.static_only_weight_and_donor==="036f864cdab1583a20dc0907764779a711ac2af1","WeightAnd donor unexecuted / no inherited qualification");
 check(F.status==="UNEXECUTED_H0_CANDIDATE_WITH_ACTUAL_GIT_OBJECTS"&&A.full_linux_acceptance==="HOLD"&&!A.default_runtime_integrated,"static-only / no default-runtime or full-Linux qualification");
 const methods=[...get("tests/linux_bitmap_weight_andnot_v1_controls.py").matchAll(/    def (test_[^(]+)\(/g)].map(x=>x[1]),plan=JSON.parse(get(prefix+"control-plan.json"));
 check(methods.length===20&&new Set(methods).size===20&&plan.method_count===20&&plan.status==="UNEXECUTED","20 complete future control methods present");
 check(plan.planned_counters.calls===2444&&plan.planned_counters.returns===2438&&plan.planned_counters.nonreturns===6&&plan.planned_counters.parses===12,"control numbers remain plans");
 return {source_bytes:paths.reduce((s,p)=>s+files[p].bytes,0),linux_files:36,definitions:16,whole_inverse_edits:{HIA:13,VM:7},control_methods:methods,scope:"full bodies, upstream semantics, exact lineage and ABI; no controls/VM executed"};
}
function inspectWeightAndNotHIA(source) {
 const need=(v,m)=>{if(!v)throw new Error(m);},same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
 const lines=source.trimEnd().split("\n");need(source.endsWith("\n")&&source.length<=65536&&lines.length<=1024,"source bounds");
 need(lines[0]==="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf","header");
 const params=s=>s?s.split(",").map(x=>{const m=/^(\w+):(readbuf|u64|usize|u8|bool)$/.exec(x);need(m,"parameter");return{name:m[1],type:m[2]};}):[];
 const functions=[];let f=null,b=null;
 for(const line of lines.slice(2)){
  let m=/^fn (\w+)\(([^)]*)\) -> \(u64\) effects\(read,trap\) entry\(start\)$/.exec(line);
  if(m){need(!f,"closed function");f={name:m[1],params:params(m[2]),blocks:[],names:new Set()};functions.push(f);b=null;continue;}
  if(line==="end"){need(f&&b,"end");f=null;b=null;continue;}
  if((m=/^block (\w+)\(([^)]*)\)$/.exec(line))){need(f,"block owner");b={name:m[1],params:params(m[2]),lines:[],ops:[]};f.blocks.push(b);continue;}
  need(f&&b&&/^  \S/.test(line),"instruction");b.lines.push(line.trim());
 }
 need(!f&&functions.length===2,"two closed functions");
 let maxTyped=0,maxPhysical=0,maxInstructions=0,instructions=0,edges=0;
 for(const fn of functions){
  need(same(fn.params.map(x=>x.type),["readbuf","u64","u64"]),"public signature");
  need(fn.blocks[0].name==="start"&&fn.blocks.length<=32&&new Set(fn.blocks.map(x=>x.name)).size===fn.blocks.length,"unique bounded blocks");
  for(const bl of fn.blocks){
   const physical=bl.params.reduce((v,p)=>v+(p.type==="readbuf"?2:1),0);
   maxTyped=Math.max(maxTyped,bl.params.length);maxPhysical=Math.max(maxPhysical,physical);maxInstructions=Math.max(maxInstructions,bl.lines.length);instructions+=bl.lines.length;
   need(bl.params.length<=16&&physical<=16&&bl.lines.length<=16,"block capacities");
   const types={};for(const p of bl.params){need(!fn.names.has(p.name),"SSA parameter unique");fn.names.add(p.name);types[p.name]=p.type;}
   const edge=(name,argText)=>{const target=fn.blocks.find(x=>x.name===name),args=argText?argText.split(","):[];need(target&&args.length===target.params.length,"edge arity");args.forEach((x,i)=>need(types[x]===target.params[i].type,"edge type"));edges++;};
   let terminal=false;
   for(const line of bl.lines){
    need(!terminal,"terminator last");let m=/^(\w+):(u64|usize|u8|bool) = ([\w.]+)\(([^)]*)\)(?: (.*))?$/.exec(line);
    if(m){
     const[,name,type,op,argText,ann]=m,args=argText?argText.split(","):[],ts=args.map(x=>types[x]);need(ts.every(Boolean)&&!fn.names.has(name),"SSA operands");fn.names.add(name);
     const sig=(rt,ps)=>rt===type&&same(ts,ps);
     if(op==="const"){need(!args.length&&/^\{"value":[0-9]+\}$/.test(ann||""),"constant");const v=BigInt(ann.slice(9,-1)),max={u64:(1n<<64n)-1n,usize:(1n<<64n)-1n,u8:255n,bool:1n}[type];need(v<=max,"constant range");}
     else if(op==="buffer.len")need(sig("usize",["readbuf"])&&!ann,"len signature");
     else if(op==="buffer.load")need(sig("u8",["readbuf","usize"])&&!ann,"load signature");
     else if(op==="int.cast")need(args.length===1&&["u8","u64","usize"].includes(ts[0])&&["u64","usize"].includes(type)&&ann==='{"mode":"wrap"}',"cast signature");
     else if(["int.add.wrap","int.sub.wrap"].includes(op))need(["u64","usize"].includes(type)&&same(ts,[type,type])&&!ann,"wrap signature");
     else if(["int.shl.checked","int.shr.checked"].includes(op))need(sig("u64",["u64","u64"])&&!ann,"shift signature");
     else if(["bit.and","bit.or"].includes(op))need(["u8","u64"].includes(type)&&same(ts,[type,type])&&!ann,"bit signature");
     else if(op==="bit.not")need(["u8","u64"].includes(type)&&same(ts,[type])&&!ann,"NOT signature");
     else if(["compare.eq","compare.le"].includes(op))need(type==="bool"&&ts.length===2&&ts[0]===ts[1]&&["u64","usize"].includes(ts[0])&&!ann,"compare signature");
     else throw new Error("unsupported operation "+op);
     types[name]=type;bl.ops.push({name,type,op,args,ann:ann??null});continue;
    }
    if((m=/^jump (\w+)\(([^)]*)\)$/.exec(line))){edge(m[1],m[2]);terminal=true;}
    else if((m=/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/.exec(line))){need(types[m[1]]==="bool","branch bool");edge(m[2],m[3]);edge(m[4],m[5]);terminal=true;}
    else if((m=/^ret\((\w+)\)$/.exec(line))){need(types[m[1]]==="u64","return u64");terminal=true;}
    else throw new Error("unparsed "+line);
   }need(terminal,"complete block terminator");
  }delete fn.names;
 }
 return{functions,edges,maxTyped,maxPhysical,maxInstructions,instructions};
}
function checkWeightAndNotShapeAndCost(H,inspect,check) {
 const need=(v,m)=>{if(!v)throw new Error(m);};
 function analyze(source){
  const S=inspect(source),profiles=[];
  for(const f of S.functions){
   const width=f.name.includes("andnot32")?32:64,b=Object.fromEntries(f.blocks.map(x=>[x.name,x]));
   const has=(name,line)=>need(b[name].lines.includes(line),name+" expression "+line);
   const ci=(name,v)=>{const op=b[name].ops.find(x=>x.name===v);need(op&&op.op==="const","constant "+v);return BigInt(op.ann.slice(9,-1));};
   const constants=[["start","st_cap",8192],["normalize","no_mask",4294967295],["normalize","no_zero",0],["bound","bo_limit",32768],["extent","ex_padding",width-1],["extent","ex_log_word",width===32?5:6],["extent","ex_log_bytes",width===32?2:3],["initialize","in_one",1],["initialize","in_log_word",5],["initialize","in_log_bytes",2],["initialize","in_bits_mask",31],["initialize","in_at",0],["initialize","in_acc",0],["constants","co_m1",1431655765],["constants","co_m2",858993459],["constants","co_m4",252645135],["constants","co_s1",1],["constants","co_s2",2],["constants","co_s4",4],["constants","co_s8",8],["constants","co_s16",16],["accumulate","ac_mf",255],["accumulate","ac_step",4],["accumulate_last","al_mf",255],["return_zero","r0_value",0]];
   constants.forEach(([blk,v,x])=>need(ci(blk,v)===BigInt(x),"semantic constant "+v));
   need(ci("invalid","iv_errno")===18446744073709551594n,"u64 EINVAL");
   const expressions={
    start:["st_length:usize = buffer.len(data)","st_valid:bool = compare.le(st_length,st_cap)","branch st_valid normalize(data,raw_nbits,raw_right_offset,st_length) invalid()"],
    normalize:["no_count:u64 = bit.and(no_raw_count,no_mask)","no_empty:bool = compare.eq(no_count,no_zero)","branch no_empty return_zero() bound(no_data,no_count,no_right,no_length)"],
    bound:["bo_valid:bool = compare.le(bo_count,bo_limit)","branch bo_valid extent(bo_data,bo_count,bo_right,bo_length) invalid()"],
    extent:["ex_rounded:u64 = int.add.wrap(ex_count,ex_padding)","ex_words:u64 = int.shr.checked(ex_rounded,ex_log_word)","ex_required:u64 = int.shl.checked(ex_words,ex_log_bytes)",'ex_length64:u64 = int.cast(ex_length) {"mode":"wrap"}',"ex_enough:bool = compare.le(ex_required,ex_length64)","branch ex_enough right_offset(ex_data,ex_count,ex_right,ex_required,ex_length64) invalid()"],
    right_offset:["ro_valid:bool = compare.le(ro_right,ro_length64)","branch ro_valid right_extent(ro_data,ro_count,ro_right,ro_required,ro_length64) invalid()"],
    right_extent:["re_remaining:u64 = int.sub.wrap(re_length64,re_right)","re_enough:bool = compare.le(re_required,re_remaining)","branch re_enough initialize(re_data,re_count,re_right) invalid()"],
    initialize:["in_last:u64 = int.sub.wrap(in_count,in_one)","in_last_word:u64 = int.shr.checked(in_last,in_log_word)","in_last64:u64 = int.shl.checked(in_last_word,in_log_bytes)",'in_last_at:usize = int.cast(in_last64) {"mode":"wrap"}',"in_remainder:u64 = bit.and(in_last,in_bits_mask)","in_last_bits:u64 = int.add.wrap(in_remainder,in_one)","in_upper:u64 = int.shl.checked(in_one,in_last_bits)","in_last_mask:u64 = int.sub.wrap(in_upper,in_one)",'in_right_at:usize = int.cast(in_right) {"mode":"wrap"}',"jump constants(in_data,in_at,in_last_at,in_last_mask,in_acc,in_right_at)"],
    mask_last:["ma_masked:u64 = bit.and(ma_value,ma_last_mask)"],
    accumulate:["ac_weight:u64 = bit.and(ac_value,ac_mf)","ac_sum:u64 = int.add.wrap(ac_acc,ac_weight)","ac_next:usize = int.add.wrap(ac_at,ac_step)"],
    accumulate_last:["al_weight:u64 = bit.and(al_value,al_mf)","al_sum:u64 = int.add.wrap(al_acc,al_weight)","ret(al_sum)"],
    return_zero:["ret(r0_value)"],invalid:["ret(iv_errno)"]
   };
   Object.entries(expressions).forEach(([blk,ls])=>ls.forEach(x=>has(blk,x)));
   const carried=["data","at","last_at","last_mask","acc","right","m1","m2","m4","s1","s2","s4","s8","s16"];
   const args=(p,extra=[])=>carried.map(x=>p+"_"+x).concat(extra).join(",");
   has("constants","jump load0("+args("co")+")");
   for(let j=0;j<4;j++){
    const name="load"+j,p="l"+j,leftAt=j?p+"_left_at":p+"_at";
    has(name,`${p}_left:u8 = buffer.load(${p}_data,${leftAt})`);
    has(name,`${p}_right_at:usize = int.add.wrap(${leftAt},${p}_right)`);
    has(name,`${p}_right8:u8 = buffer.load(${p}_data,${p}_right_at)`);
    has(name,`${p}_inverse:u8 = bit.not(${p}_right8)`);
    has(name,`${p}_${j?"both8":"both"}:u8 = bit.and(${p}_left,${p}_inverse)`);
    has(name,`${p}_${j?"both":"word"}:u64 = int.cast(${p}_${j?"both8":"both"}) {"mode":"wrap"}`);
    if(j){need(ci(name,p+"_offset")===BigInt(j),"byte offset");has(name,`${p}_left_at:usize = int.add.wrap(${p}_at,${p}_offset)`);has(name,`${p}_shifted:u64 = int.shl.checked(${p}_both,${p}_${j===1?"s8":j===2?"s16":"shift"})`);has(name,`${p}_word:u64 = bit.or(${p}_value,${p}_shifted)`);}
    if(j<3)has(name,"jump load"+(j+1)+"("+args(p,[p+"_word"])+")");
   }
   need(ci("load3","l3_shift")===24n,"fourth byte LE shift");
   has("load3","l3_last:bool = compare.eq(l3_at,l3_last_at)");
   has("load3","branch l3_last mask_last("+args("l3",["l3_word"])+") popcount("+args("l3",["l3_word"])+")");
   has("mask_last","jump popcount_last("+args("ma",["ma_masked"])+")");
   for(const[blk,p]of[["popcount","pc"],["popcount_last","pl"]]){
    const operations=[["a","int.shr.checked","value,s1"],["am","bit.and","a,m1"],["v1","int.sub.wrap","value,am"],["lo","bit.and","v1,m2"],["hi","int.shr.checked","v1,s2"],["hi_masked","bit.and","hi,m2"],["v2","int.add.wrap","lo,hi_masked"],["shift4","int.shr.checked","v2,s4"],["sum4","int.add.wrap","v2,shift4"],["v3","bit.and","sum4,m4"],["shift8","int.shr.checked","v3,s8"],["v4","int.add.wrap","v3,shift8"],["shift16","int.shr.checked","v4,s16"],["v5","int.add.wrap","v4,shift16"]];
    operations.forEach(([v,op,as])=>has(blk,`${p}_${v}:u64 = ${op}(${as.split(",").map(x=>p+"_"+x).join(",")})`));
   }
   has("popcount","jump accumulate("+args("pc",["pc_v5"])+")");
   has("popcount_last","jump accumulate_last(pl_acc,pl_v5)");
   has("accumulate","jump load0("+carried.map(x=>x==="at"?"ac_next":x==="acc"?"ac_sum":"ac_"+x).join(",")+")");
   const prefix=["start","normalize","bound","extent","right_offset","right_extent","initialize","constants"],cycle=["load0","load1","load2","load3","popcount","accumulate"],last=["load0","load1","load2","load3","mask_last","popcount_last","accumulate_last"];
   const cost=names=>names.reduce((s,x)=>s+b[x].lines.length,0),pc=cost(prefix),cc=cost(cycle),lc=cost(last);
   need(pc===51&&cc===63&&lc===63,"exact independently counted cost");
   const ops=f.blocks.flatMap(x=>x.ops);need(ops.filter(x=>x.op==="buffer.load").length===8&&prefix.every(x=>b[x].ops.every(y=>y.op!=="buffer.load")),"8 byte loads, none before admission");
   need(ops.every(x=>!x.op.includes("store")&&!x.op.includes("call")),"no stores/internal calls");
   let maxI=0,maxB=0,maxL=0;
   for(let count=1;count<=32768;count++){const k=Math.ceil(count/32),required=Math.ceil(count/width)*(width/8),tail=(count-1)%32+1,i=pc+(k-1)*cc+lc,blocks=prefix.length+(k-1)*cycle.length+last.length;need(4*k<=required&&required<=4096&&tail>=1&&tail<=32,"all-count memory/shift proof");need(i<=65536&&blocks<=8192,"all-count fixed budgets");maxI=Math.max(maxI,i);maxB=Math.max(maxB,blocks);maxL=Math.max(maxL,8*k);}
   const earlyNames={capture_cap:["start","invalid"],zero:["start","normalize","return_zero"],count_cap:["start","normalize","bound","invalid"],left_extent:["start","normalize","bound","extent","invalid"],right_offset:["start","normalize","bound","extent","right_offset","invalid"],right_extent:["start","normalize","bound","extent","right_offset","right_extent","invalid"]};
   profiles.push({entry:f.name,word_bits:width,positive_count_values:32768,formula:{instructions:"51+63*ceil(n/32)",blocks:"9+6*ceil(n/32)",loads:"8*ceil(n/32)"},maximum:{instructions:maxI,blocks:maxB,loads:maxL,stores:0,calls:0},early:Object.fromEntries(Object.entries(earlyNames).map(([k,x])=>[k,{instructions:cost(x),blocks:x.length,loads:0}]))});
  }return{shape:{functions:2,blocks:S.functions.reduce((s,f)=>s+f.blocks.length,0),instructions:S.instructions,edges:S.edges,maxTyped:S.maxTyped,maxPhysical:S.maxPhysical,maxInstructions:S.maxInstructions},profiles};
 }
 const out=analyze(H);
 check(out.shape.blocks===38&&out.shape.instructions===278&&out.shape.maxTyped===15&&out.shape.maxPhysical===16&&out.shape.maxInstructions===16,"complete independently parsed shape / SSA / typed edges");
 check(out.profiles.every(p=>p.maximum.instructions===64563&&p.maximum.blocks===6153&&p.maximum.loads===8192),"full-domain attained resource maxima");
 const start64=H.indexOf("fn native_linux_bitmap_weight_andnot64_v1"),f32=H.slice(H.indexOf("fn native_linux_bitmap_weight_andnot32_v1"),start64),f64=H.slice(start64);
 check(f64.replace("weight_andnot64","weight_andnot32").replace('ex_padding:u64 = const() {"value":63}','ex_padding:u64 = const() {"value":31}').replace('ex_log_word:u64 = const() {"value":6}','ex_log_word:u64 = const() {"value":5}').replace('ex_log_bytes:u64 = const() {"value":3}','ex_log_bytes:u64 = const() {"value":2}')===f32,"whole 32/64 body differs only name and extent constants");
 const changes=[["NOT wrong side","l0_inverse:u8 = bit.not(l0_right8)","l0_inverse:u8 = bit.not(l0_left)"],["tail OR","ma_masked:u64 = bit.and(ma_value,ma_last_mask)","ma_masked:u64 = bit.or(ma_value,ma_last_mask)"],["64 extent short",'ex_padding:u64 = const() {"value":63}','ex_padding:u64 = const() {"value":31}'],["low32 normalization","no_count:u64 = bit.and(no_raw_count,no_mask)","no_count:u64 = bit.or(no_raw_count,no_mask)"],["full right bound","ro_valid:bool = compare.le(ro_right,ro_length64)","ro_valid:bool = compare.le(ro_required,ro_length64)"],["extra cycle instruction","  pc_a:u64 = int.shr.checked(pc_value,pc_s1)","  pc_extra:u64 = const() {\"value\":0}\n  pc_a:u64 = int.shr.checked(pc_value,pc_s1)"],["typed edge","jump accumulate_last(pl_acc,pl_v5)","jump accumulate_last(pl_at,pl_v5)"]];
 out.negative_probes=[];
 for(const[name,old,replacement]of changes){need(H.includes(old),"negative span");let failure=null;try{analyze(H.replace(old,replacement));}catch(e){failure=String(e.message);}check(failure!==null,"semantic/shape rejection without identity pin: "+name);out.negative_probes.push({name,old,replacement,failure});}
 out.extra_instruction_case={nonlast_chunks:1023,original:64563,one_extra_per_nonlast:65586,limit:65536,excess:50};
 return out;
}
function checkWeightAndNotIndependentMath(B,I,check) {
 const need=(v,m)=>{if(!v)throw new Error(m);},MASK64=(1n<<64n)-1n,EINVAL=MASK64-21n;
 const pop=x=>{let n=0;for(let v=x;v;v>>=1n)n+=Number(v&1n);return n;};
 const swar=x=>{const a=x-((x>>1n)&0x55555555n),b=(a&0x33333333n)+((a>>2n)&0x33333333n),c=(b+(b>>4n))&0x0f0f0f0fn,d=c+(c>>8n),e=d+(d>>16n);return[a,b,c,d,e,e&255n];};
 let truth=0,lanes=0,folds=0;
 for(let bit=0;bit<8;bit++)for(let a=0;a<2;a++)for(let b=0;b<2;b++){need((((a<<bit)&(~(b<<bit)&255))>>bit)===(a&&!b?1:0),"u8 right-complement truth");truth++;}
 for(let x=0;x<4;x++)need(x-((x>>1)&1)===(x&1)+((x>>1)&1),"pair subtract no borrow");
 for(let a=0;a<=2;a++)for(let b=0;b<=2;b++)need(a+b<=4,"nibble carry bound");
 for(let a=0;a<=4;a++)for(let b=0;b<=4;b++)need(a+b<=8,"byte carry bound");
 for(let v=0;v<256;v++)for(let lane=0;lane<4;lane++){const x=BigInt(v)<<(8n*BigInt(lane)),s=swar(x);need(s[2]===(BigInt(pop(BigInt(v)))<<(8n*BigInt(lane)))&&s[5]===BigInt(pop(x))&&s.every(y=>y>=0n&&y<=MASK64),"all byte lane values");lanes++;}
 for(let a=0;a<=8;a++)for(let b=0;b<=8;b++)for(let c=0;c<=8;c++)for(let d=0;d<=8;d++){const v=BigInt(a)+(BigInt(b)<<8n)+(BigInt(c)<<16n)+(BigInt(d)<<24n),v4=v+(v>>8n),v5=v4+(v4>>16n);need((v5&255n)===BigInt(a+b+c+d)&&v5<=MASK64,"complete lane population fold");folds++;}
 check(truth===32&&lanes===1024&&folds===6561,"independent SWAR pair/nibble/byte/fold decomposition",{truth,lanes,folds,pair_cases:4,nibble_pairs:9,byte_pairs:25});
 const raw=x=>{need(typeof x==="string"&&/^(0|[1-9][0-9]*)$/.test(x),"exact u64 decimal");const v=BigInt(x);need(v<=MASK64,"u64 bound");return v;};
 const bytes=s=>{need(typeof s==="string"&&/^(?:[0-9a-f]{2})*$/.test(s),"full hex");return Array.from({length:s.length/2},(_,i)=>parseInt(s.slice(2*i,2*i+2),16));};
 function admit(w,data,c,r){
  const count=Number(raw(c)&0xffffffffn),right=raw(r);
  if(data.length>8192)return{ok:false,why:"capture"};
  if(!count)return{ok:true,count:0,extent:0,right:null,why:"zero"};
  if(count>32768)return{ok:false,why:"count"};
  const extent=Math.ceil(count/w)*(w/8);
  if(extent>data.length)return{ok:false,why:"left"};
  if(right>BigInt(data.length))return{ok:false,why:"right"};
  if(BigInt(extent)>BigInt(data.length)-right)return{ok:false,why:"remaining"};
  return{ok:true,count,extent,right:Number(right),why:"admitted"};
 }
 function bitModel(w,data,c,r){const a=admit(w,data,c,r);if(!a.ok)return EINVAL;if(!a.count)return 0n;let sum=0n;for(let i=0;i<a.count;i++){const j=Math.floor(i/8),s=i%8;if((data[j]>>s&1)&&!(data[a.right+j]>>s&1))sum++;}return sum;}
 function cWordModel(w,data,c,r){const a=admit(w,data,c,r);if(!a.ok)return EINVAL;if(!a.count)return 0n;let sum=0n;const size=w/8,wm=(1n<<BigInt(w))-1n;for(let at=0;at<a.extent;at+=size){let l=0n,rr=0n;for(let j=0;j<size;j++){l|=BigInt(data[at+j])<<(8n*BigInt(j));rr|=BigInt(data[a.right+at+j])<<(8n*BigInt(j));}const valid=Math.min(w,a.count-at*8),mask=(1n<<BigInt(valid))-1n;sum+=BigInt(pop((l&(~rr&wm))&mask));}return sum;}
 function chunks(w,data,c,r){const a=admit(w,data,c,r);if(!a.ok)return EINVAL;if(!a.count)return 0n;let sum=0n;for(let at=0;at<4*Math.ceil(a.count/32);at+=4){let v=0n;for(let j=0;j<4;j++)v|=BigInt(data[at+j]&(~data[a.right+at+j]&255))<<(8n*BigInt(j));v&=(1n<<BigInt(Math.min(32,a.count-at*8)))-1n;sum+=swar(v)[5];}return sum;}
 const corpus=JSON.parse(B.files["tests/fixtures/linux_bitmap_weight_andnot_v1/semantic-corpus.json"].content),rows=[];
 check(corpus.rows.length===220&&corpus.literal_ids.length===44,"220 full original rows / 44 manual literals");
 for(const row of corpus.rows){
  check(I.canonical(Object.keys(row).sort())===I.canonical(["data_hex","entry","expected_return","id","label","raw_nbits","raw_right_offset"].sort()),"exact original literal fields "+row.id);
  const w=row.entry==="native_linux_bitmap_weight_andnot32_v1"?32:row.entry==="native_linux_bitmap_weight_andnot64_v1"?64:0;need(w,"entry");
  const data=bytes(row.data_hex),before=data.join(","),a=bitModel(w,data,row.raw_nbits,row.raw_right_offset),b=cWordModel(w,data,row.raw_nbits,row.raw_right_offset),c=chunks(w,data,row.raw_nbits,row.raw_right_offset);
  check(a===BigInt(row.expected_return)&&a===b&&a===c&&data.join(",")===before,"full original row / 3 independent arithmetic views "+row.id);
  rows.push({id:row.id,width:w,bytes:data.length,raw_nbits:row.raw_nbits,raw_right_offset:row.raw_right_offset,result:a.toString(),admission:admit(w,data,row.raw_nbits,row.raw_right_offset).why,input_sha256:I.sha256(data)});
 }
 const witnesses=[];
 function witness(label,w,data,c,r,expect){const before=data.join(","),cc=String(c),rr=String(r),a=bitModel(w,data,cc,rr),b=cWordModel(w,data,cc,rr),d=chunks(w,data,cc,rr);check(a===BigInt(expect)&&a===b&&a===d&&data.join(",")===before,"new complete witness "+label+"/"+w);witnesses.push({label,width:w,bytes:data.length,sha256:I.sha256(data),raw_nbits:cc,raw_right_offset:rr,expected:a.toString(),admission:admit(w,data,cc,rr).why});}
 for(const w of[32,64]){
  witness("wide_zero_empty_max_right",w,[],4294967296n,MASK64,0);
  witness("capture_cap_before_zero",w,Array(8193).fill(0),0,0,EINVAL);
  const op=Array(16).fill(0);op[0]=0xb3;op[8]=0x55;witness("ANDNOT_orientation",w,op,8,8,3);
  const high=Array(16).fill(0);high[0]=1;witness("high_raw_count_low32",w,high,(1n<<63n)+1n,8,1);witness("full_right_u64",w,high,1,(1n<<32n)+8n,EINVAL);
  for(const count of[1,7,8,31,32,33,63,64,65,127,128,129,32767,32768]){const ext=Math.ceil(count/w)*(w/8),data=Array(2*ext).fill(0);data.fill(255,0,ext);witness("all_bits_"+count,w,data,count,ext,count);if(count<32768){const p=Array(2*ext).fill(0);for(let bit=count;bit<ext*8;bit++)p[Math.floor(bit/8)]|=1<<(bit%8);witness("only_padding_"+count,w,p,count,ext,0);}}
  for(const right of[0,1,3,4,7,8]){const data=Array.from({length:32},(_,i)=>(i*73+19)&255),expect=bitModel(w,data,"65",String(right));witness("readonly_overlap_"+right,w,data,65,right,expect);}
 }
 witness("32_extent_accept",32,[1,0,0,0,0,0,0,0],1,4,1);witness("64_extent_refusal",64,[1,0,0,0,0,0,0,0],1,4,EINVAL);
 witness("32_65bit_extent12",32,Array(24).fill(255),65,12,0);witness("64_65bit_extent16",64,Array(24).fill(255),65,12,EINVAL);
 const left=0xb3n,right=0x55n,correct=pop(left&(~right&255n)),wrong={AND:pop(left&right),OR:pop(left|right),XOR:pop(left^right),NOT_LEFT:pop((~left&255n)&right)};
 check(correct===3&&Object.values(wrong).every(x=>x!==correct),"complete byte independently separates four wrong operators",{left:"b3",right:"55",correct,wrong});
 return{swar:{truth,byte_lane_values:lanes,population_combinations:folds,pair_cases:4,nibble_pairs:9,byte_pairs:25,no_uint64_overflow:true},original_rows:rows,new_witnesses:witnesses,operator_witness:{left:"b3",right:"55",correct,wrong},domain_notes:["Readonly view alias and partial overlap never write the arena.","64-bit profiles preflight ceil(n/64)*8 but may omit upper 32 padded bits when counting; equality is denotational for stable captured bytes.","C pointer alignment and actual machine execution are not established by these pure mathematical byte-view facts."]};
}
const B=JSON.parse(bundleText),M=JSON.parse(manifestText),F=JSON.parse(finalText),checks=[];
const check=(pass,label,detail)=>{if(!pass)throw new Error(label+(detail===undefined?"":": "+JSON.stringify(detail)));checks.push({label,pass:true,...(detail===undefined?{}:{detail})});};
const source=checkWeightAndNotIdentityAndLinux(B,M,F,I,check);
const structure=checkWeightAndNotShapeAndCost(B.files["src/linux_bitmap_weight_andnot_v1.hepta"].content,inspectWeightAndNotHIA,check);
const math=checkWeightAndNotIndependentMath(B,I,check);
return {schema:"heptakernel.weight-andnot68-independent-core-peer.v1",status:"STATIC_NO_CONCRETE_BLOCKER_IN_REVIEWED_SCOPE",input_identities:{bundle:I.identity(bundleText),manifest:I.identity(manifestText),final:I.identity(finalText)},check_count:checks.length,checks,source,structure,math,execution:{H_calls:0,staging_writes:0,producer_starts:0,main_writes:0,HIA:0,typed_VM:0,Python:0,compiler:0,native:0},scope:"Complete immutable core bodies, pinned upstream, HIA/VM whole inverses, typed CFG, bounded memory and resource proof, independent SWAR decomposition, literal and adversarial arithmetic. No execution of the subject or giant author replayer.",pending:["SOURCE20 actual execution","future outer review","adapter/native qualification","publication"]};
})
