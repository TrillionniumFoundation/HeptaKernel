(function buildAggregateOwnerV1(P,I) {
 "use strict";
 const MAGIC="3544419043639771464", MAX="18446744073709551615", SIZE=1960, REQ=304;
 const U=x=>["const","u64",String(x)], W=(p,o)=>["word",p,o], op=(n,...a)=>[n,...a];
 const eq=(a,b)=>op("compare.eq",a,b), ne=(a,b)=>op("compare.ne",a,b), lt=(a,b)=>op("compare.lt",a,b), le=(a,b)=>op("compare.le",a,b), gt=(a,b)=>op("compare.gt",a,b), ge=(a,b)=>op("compare.ge",a,b);
 const and=(...a)=>a.reduce((x,y)=>op("bool.and",x,y)), or=(...a)=>a.reduce((x,y)=>op("bool.or",x,y));
 const add=(a,b)=>op("int.add.wrap",a,b), band=(a,b)=>op("bit.and",a,b), choose=(c,t,f)=>op("select",c,t,f);
 const q=(o)=>W("a",o), r=(o)=>W("r",o), e=(o,v)=>eq(q(o),U(v)), same=(a,b)=>eq(q(a),q(b));
 const guardSets={}, functions=[];
 let instructionSerial=0;
 function emitExpr(x,lines,cache){
  const key=JSON.stringify(x); if(cache.has(key))return cache.get(key);
  let typ="u64",rhs;
  if(x[0]==="const"){typ=x[1];rhs=`const() ${JSON.stringify({value:typ==="bool"?x[2]:undefined}).replace('{"value":undefined}',"{}")}`;rhs=`const() {"value":${typ==="bool"?String(x[2]):x[2]}}`;}
  else if(x[0]==="word"){const at=emitExpr(U(x[2]),lines,cache);rhs=`call(${x[1]},${at}) {"function":"gao_read"}`;}
  else {const args=x.slice(1).map(y=>emitExpr(y,lines,cache));typ=x[0].startsWith("compare.")||x[0].startsWith("bool.")?"bool":"u64";rhs=`${x[0]}(${args.join(",")})`;}
  const name="g"+(++instructionSerial);lines.push(`  ${name}:${typ} = ${rhs}`);cache.set(key,name);return name;
 }
 function check(name,params,guards){
  guardSets[name]=guards.map(([label,expression])=>({label,expression}));
  const groups=[];let lines=[],cache=new Map(),acc=null;
  for(const [label,expression]of guards){
   const savedSerial=instructionSerial, trial=lines.slice(), trialCache=new Map(cache);
   const v=emitExpr(expression,trial,trialCache);
   let next=v;
   if(acc){next="g"+(++instructionSerial);trial.push("  "+next+":bool = bool.and("+acc+","+v+")");}
   if(trial.length>60&&lines.length){groups.push({lines,acc});lines=[];cache=new Map();acc=null;instructionSerial=savedSerial;
    const v2=emitExpr(expression,lines,cache);acc=v2;
   }else{lines=trial;cache=trialCache;acc=next;}
   if(lines.length>60)throw Error("guard too large "+name+"/"+label);
  }
  if(lines.length)groups.push({lines,acc});
  let t="fn "+name+"("+params.map(x=>x+":readbuf").join(",")+") -> (bool) effects(read,trap) entry(start)\n";
  groups.forEach((g,i)=>{
   const b=i===0?"start":"b"+i;
   t+="block "+b+"("+params.map(x=>x+":readbuf").join(",")+")\n"+g.lines.join("\n")+"\n  branch "+g.acc+" "+(i+1<groups.length?"b"+(i+1)+"("+params.join(",")+")":"yes()")+" no()\n";
  });
  t+="block yes()\n  yes_value:bool = const() {\"value\":true}\n  ret(yes_value)\nblock no()\n  no_value:bool = const() {\"value\":false}\n  ret(no_value)\nend\n";functions.push(t);
 }
 const header=[["magic",e(0,MAGIC)],["version",e(8,1)],["nonzero_capture_serial",gt(q(16),U(0))]];
 const dup=[[192,80],[200,88],[208,80],[240,112],[256,96],[264,104],[272,96],[280,80],[288,88],[304,120],
 [664,80],[672,88],[680,80],[688,96],[696,104],[704,80],[712,88],[752,96]];
 for(const [x,y]of dup)header.push(["identity_"+x+"_"+y,same(x,y)]);
 for(const [x,v]of [[216,0],[224,0],[248,320],[312,480]])header.push(["task_fixed_"+x,e(x,v)]);
 header.push(["occupied_ledger",and(ge(q(720),U(1)),le(q(720),U(3)))],
 ["live_task_state",or(ne(q(720),U(1)),or(e(296,1),e(296,2),e(296,7)))],
 ["waitable_task_state",or(ne(q(720),U(2)),e(296,4))],
 ["consumed_task_state",or(ne(q(720),U(3)),e(296,5))]);
 const pm=choose(or(e(232,1),e(232,2)),U(1),U(0)),cm=choose(or(e(296,1),e(296,2)),U(2),U(0));
 header.push(["runnable_mask",eq(q(32),op("bit.or",pm,cm))]);
 check("gao_header",["a"],header);
 const cfg=[];
 for(const[x,v]of[[64,"3544410161413375048"],[72,1],[128,1073754112],[136,1073754112],[160,1073758208],[168,1073758464],[176,1073741824],[184,1073745920]])cfg.push(["config_"+x,e(x,v)]);
 for(const o of [80,96])cfg.push(["pid_"+o,and(gt(q(o),U(0)),le(q(o),U(2147483647)))]);
 cfg.push(["distinct_pid",ne(q(80),q(96))],["parent_incarnation",gt(q(88),U(0))],["child_incarnation",gt(q(104),U(0))],["distinct_cr3",ne(q(112),q(120))]);
 for(const o of [112,120])cfg.push(["cr3_"+o,and(ge(q(o),U(4096)),lt(q(o),U(67108864)),eq(band(q(o),U(4095)),U(0)))]);
 for(const o of [144,152])cfg.push(["entry_"+o,and(ge(q(o),q(176)),lt(q(o),q(184)))]);
 check("gao_config",["a"],cfg);
 function frame(name,buffer,at,topExpression,entryExpression){
  const v=o=>W(buffer,at+o), z=[];
  z.push(["cs",eq(v(128),U(67))],["ss",eq(v(152),U(59))],["rip",and(ge(v(120),U(1073741824)),lt(v(120),U(1073745920)))],
  ["rsp",and(ge(v(144),op("int.sub.wrap",topExpression,U(4096))),le(v(144),topExpression))],
  ["flags_required",eq(band(v(136),U(514)),U(514))],["flags_allowed",eq(band(v(136),U(2428887)),v(136))]);
  if(entryExpression)z.push(["fresh_entry",eq(v(120),entryExpression)]);
  check(name,buffer==="a"?["a"]:["a","r"],z);
 }
 frame("gao_parent_frame","a",320,q(128));frame("gao_child_frame","a",480,q(136));frame("gao_new_frame","r",144,q(136),r(112));
 const waitClear=and(e(40,0),e(48,0));
 const waitValid=and(e(40,1),or(e(48,0),e(48,1073758464)),eq(q(48),q(400)));
 const parentOrdinary=or(and(or(e(232,1),e(232,2)),waitClear),and(e(232,3),waitValid));
 const parentBackground=or(and(e(232,2),waitClear),and(e(232,3),waitValid));
 const selectedRunning=or(and(e(24,0),e(232,1),ne(q(296),U(1))),and(e(24,1),e(296,1),ne(q(232),U(1))));
 const phaseA=[["parent",parentOrdinary],["child",or(e(296,1),e(296,2),e(296,4),e(296,5))],["selected",selectedRunning],["action",or(eq(q(56),q(24)),and(ge(q(16),U(2)),or(e(56,6),e(56,8))))]];
 check("gao_phase_normal",["a"],phaseA);
 check("gao_phase_child_exit",["a"],[["serial",ge(q(16),U(2))],["action",e(56,3)],["selected",e(24,1)],["child",e(296,7)],["parent",parentBackground]]);
 check("gao_phase_parent_exit",["a"],[["serial",ge(q(16),U(2))],["action",e(56,3)],["selected",e(24,0)],["parent",e(232,7)],["child",e(296,5)],["wait",waitClear]]);
 check("gao_phase_published",["a"],[["serial",ge(q(16),U(2))],["action",e(56,4)],["selected",e(24,1)],["child",e(296,4)],["parent",parentBackground]]);
 check("gao_phase_halt",["a"],[["serial",ge(q(16),U(2))],["action",e(56,2)],["selected",e(24,2)],["parent",e(232,6)],["child",e(296,5)],["wait",waitClear]]);
 let phase=`fn gao_phase(a:readbuf) -> (bool) effects(read,trap) entry(start)\nblock start(a:readbuf)\n`;
 const phaseNames=["normal","child_exit","parent_exit","published","halt"];
 phaseNames.forEach((n,i)=>phase+=`  p${i}:bool = call(a) {"function":"gao_phase_${n}"}\n`);
 for(let i=1;i<5;i++)phase+=`  p_or${i}:bool = bool.or(${i===1?"p0":"p_or"+(i-1)},p${i})\n`;
 phase+="  ret(p_or4)\nend\n";functions.push(phase);
 const regions=[[0,SIZE],[8,122880],[16,122880],[24,32],[32,262144],[48,262144],[64,16384],[80,104],[96,4096]];
 const resource=[["tr",e(1744+88,32)],["binding_version",e(1744+112,1)],["binding_reserved",e(1744+120,0)]];
 for(const [lo,hi,len]of[[32,40,262144],[48,56,262144],[64,72,16384]])resource.push(["stack_length_"+lo,eq(q(1744+hi),add(q(1744+lo),U(len)))]);
 for(const off of[8,16,96,104])resource.push(["page_alignment_"+off,eq(band(q(1744+off),U(4095)),U(0))]);
 resource.push(["physical_status_page",and(ge(q(1848),U(4096)),le(q(1848),U(67104768)))]);
 regions.forEach(([off,size],i)=>resource.push(["region_"+i,and(ge(q(1744+off),U(4096)),le(q(1744+off),U(67108864-size)),eq(band(q(1744+off),U(15)),U(0)))]));
 for(let i=0;i<regions.length;i++)for(let j=i+1;j<regions.length;j++){
  const[oi,si]=regions[i],[oj,sj]=regions[j];
  resource.push(["disjoint_"+i+"_"+j,or(le(add(q(1744+oi),U(si)),q(1744+oj)),le(add(q(1744+oj),U(sj)),q(1744+oi)))]);
 }
 check("gao_resources",["a"],resource);
 for(const[name,b,o,id,inc]of[["parent",976,1040,80,88],["child",1360,1424,96,104]]){
  const z=[];
  for(const[off,v]of[[b,1],[b+24,0],[b+56,0],[o,1],[o+32,0],[o+80,0],[o+88,0],[o+304,0],[o+312,0]])z.push([name+"_fixed_"+off,e(off,v)]);
  for(const[x,y]of[[b+8,id],[b+16,inc],[o+16,id],[o+24,inc],[b+32,o+40],[b+40,o+48],[b+48,o+56],[b+48,1768]])z.push([name+"_identity_"+x,same(x,y)]);
  z.push([name+"_ownership_epoch",gt(q(b+32),U(0))],[name+"_phase_generation",or(and(e(o+8,0),e(o+48,0)),and(e(o+8,2),gt(q(o+48),U(0))))],
   [name+"_fs",lt(q(o+64),U(140737488351232))],[name+"_gs",lt(q(o+72),U(140737488351232))]);
  for(let at=96;at<304;at+=8)z.push([name+"_fresh_receipt_zero_"+at,or(ne(q(o+8),U(0)),e(o+at,0))]);
  check("gao_"+name+"_owner",["a"],z);
 }
 const account=[];
 for(const b of[768,1872])account.push(["raw_version_"+b,e(b,1)],["page_shift_"+b,and(ge(q(b+8),U(10)),le(q(b+8),U(63)))]);
 account.push(["page_shift_history",same(776,1880)]);
 const live=e(720,1),notLive=ne(q(720),U(1)),consumed=e(720,3),notConsumed=ne(q(720),U(3));
 for(let off=0;off<120;off+=8)account.push(["live_child_invalid_"+off,or(notLive,e(856+off,0))]);
 for(const[off,right]of[[856,U(1)],[864,q(688)],[872,q(696)],[880,q(736)],[888,U(1)],[896,q(776)]])account.push(["event_binding_"+off,or(live,eq(q(off),right))]);
 for(let off=0;off<88;off+=8){
  const expected=off<16?q(1872+off):off===32?choose(gt(q(1872+off),q(888+off)),q(1872+off),q(888+off)):add(q(1872+off),q(888+off));
  account.push(["before_consumed_"+off,or(consumed,eq(q(768+off),q(1872+off)))],
   ["merged_consumed_"+off,or(notConsumed,eq(q(768+off),expected))]);
 }
 check("gao_accounting",["a"],account);
 const request=[
 ["expected_serial",eq(r(64),q(16))],["expected_parent_epoch",eq(r(72),q(1008))],["expected_child_epoch",eq(r(80),q(1392))],
 ["expected_parent_tls_generation",eq(r(88),q(1016))],["expected_child_tls_generation",eq(r(96),q(1400))],
 ["new_cr3",and(ge(r(104),U(4096)),lt(r(104),U(67108864)),eq(band(r(104),U(4095)),U(0)),ne(r(104),q(112)))],
 ["new_entry",and(ge(r(112),q(176)),lt(r(112),q(184)))],["new_fs",lt(r(120),U(140737488351232))],["new_gs",lt(r(128),U(140737488351232))],["reserved",eq(r(136),U(0))],
 ["serial_room",lt(q(16),U(MAX))],["ownership_room",lt(q(1392),U(MAX))],
 ["selected_parent",e(24,0)],["parent_running",e(232,1)],["settled_action",e(56,0)],["no_pending_wait",waitClear]];
 check("gao_request_tail",["a","r"],request);
 let read="fn gao_read(b:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)\nblock start(b:readbuf,at:u64)\n";
 read+='  rd_at:usize = int.cast(at) {"mode":"wrap"}\n  rd_byte0:u8 = buffer.load(b,rd_at)\n  rd_v0:u64 = int.cast(rd_byte0) {"mode":"wrap"}\n';
 for(let i=1;i<8;i++)read+=`  rd_i${i}:usize = const() {"value":${i}}\n  rd_at${i}:usize = int.add.wrap(rd_at,rd_i${i})\n  rd_byte${i}:u8 = buffer.load(b,rd_at${i})\n  rd_cast${i}:u64 = int.cast(rd_byte${i}) {"mode":"wrap"}\n  rd_shift${i}:u64 = const() {"value":${i*8}}\n  rd_part${i}:u64 = int.shl.checked(rd_cast${i},rd_shift${i})\n  rd_v${i}:u64 = bit.or(rd_v${i-1},rd_part${i})\n`;
 read+="  ret(rd_v7)\nend\n"; functions.push(read);
 const checks=["header","config","parent_frame","child_frame","phase","resources","parent_owner","child_owner","accounting"];
 const writes=[
 [16,add(q(16),U(1))],[24,U(0)],[32,U(3)],[40,U(0)],[48,U(0)],[56,U(0)],
 [96,r(48)],[104,add(q(104),U(1))],[120,r(104)],[152,r(112)],
 [256,r(48)],[264,add(q(104),U(1))],[272,r(48)],[280,q(80)],[288,q(88)],[296,U(2)],[304,r(104)],[312,U(480)],
 [688,r(48)],[696,add(q(104),U(1))],[704,q(80)],[712,q(88)],[720,U(1)],[728,U(0)],[736,U(0)],[744,U(0)],[752,r(48)],[760,U(0)],[656,add(q(656),U(1))],
 [1360,U(1)],[1368,r(48)],[1376,add(q(104),U(1))],[1384,U(0)],[1392,add(q(1392),U(1))],[1400,U(0)],[1408,q(1768)],[1416,U(0)],
 [1424,U(1)],[1432,U(0)],[1440,r(48)],[1448,add(q(104),U(1))],[1456,U(0)],[1464,add(q(1392),U(1))],[1472,U(0)],[1480,q(1768)],[1488,r(120)],[1496,r(128)]
 ];
 function entry(planner){
  const name=planner?"native_task_aggregate_rearm_plan_v1":"native_task_aggregate_owner_check_v1",params=planner?[["a","readbuf"],["r","readbuf"],["out","mutbuf"]]:[["a","readbuf"]];
  const decl=params.map(x=>x.join(":")).join(","),args=params.map(x=>x[0]).join(",");
  let t=`fn ${name}(${decl}) -> (u64) effects(${planner?"read,write,trap":"read,trap"}) entry(start)\nblock start(${decl})\n  size_a:usize = buffer.len(a)\n  want_a:usize = const() {"value":${SIZE}}\n  shape_a:bool = compare.eq(size_a,want_a)\n`;
  let shape="shape_a";
  if(planner){t+=`  size_r:usize = buffer.len(r)\n  want_r:usize = const() {"value":${REQ}}\n  shape_r:bool = compare.eq(size_r,want_r)\n  size_out:usize = buffer.len(out)\n  shape_out:bool = compare.eq(size_out,want_a)\n  shape_ar:bool = bool.and(shape_a,shape_r)\n  shape_all:bool = bool.and(shape_ar,shape_out)\n`;shape="shape_all";}
  t+=`  branch ${shape} c0(${args}) shape()\n`;
  checks.forEach((n,i)=>{t+=`block c${i}(${decl})\n  check_${i}:bool = call(a) {"function":"gao_${n}"}\n  branch check_${i} ${i+1<checks.length?"c"+(i+1):"ledger"}(${args}) invalid()\n`;});
  t+=`block ledger(${decl})\n  ledger_at:usize = const() {"value":640}\n  ledger_size:usize = const() {"value":128}\n  ledger_view:readbuf = borrow.read_range(a,ledger_at,ledger_size)\n  ledger_valid:bool = call(ledger_view) {"function":"tw_ledger_valid"}\n  _ = loan.end(ledger_view)\n  branch ledger_valid ${planner?"rearm_check("+args+")":"okay()"} invalid()\n`;
  if(planner){
   t+=`block rearm_check(${decl})\n  rearm_at:usize = const() {"value":640}\n  rearm_size:usize = const() {"value":128}\n  rearm_ledger:readbuf = borrow.read_range(a,rearm_at,rearm_size)\n  rearm_status:u64 = call(r,rearm_ledger) {"function":"tr_rearm_check"}\n  _ = loan.end(rearm_ledger)\n  rearm_zero:u64 = const() {"value":0}\n  rearm_ok:bool = compare.eq(rearm_status,rearm_zero)\n  branch rearm_ok tail(${args}) refused(rearm_status)\n`;
   t+=`block tail(${decl})\n  tail_ok:bool = call(a,r) {"function":"gao_request_tail"}\n  branch tail_ok fresh_frame(${args}) stale_tail()\nblock fresh_frame(${decl})\n  frame_ok:bool = call(a,r) {"function":"gao_new_frame"}\n  branch frame_ok copy(${args}) shape()\n`;
   t+=`block copy(${decl})\n  zero_offset:u64 = const() {"value":0}\n  zero_value:u64 = const() {"value":0}\n  invalidated:u32 = call(out,zero_offset,zero_value) {"function":"tw_write"}\n  copy_at:usize = const() {"value":8}\n  copy_size:usize = const() {"value":1952}\n  _ = buffer.copy_range(out,a,copy_at,copy_at,copy_size)\n  clear_at:usize = const() {"value":856}\n  clear_size:usize = const() {"value":120}\n  clear_byte:u8 = const() {"value":0}\n  _ = buffer.fill_range(out,clear_at,clear_size,clear_byte)\n  owner_at:usize = const() {"value":1360}\n  owner_size:usize = const() {"value":384}\n  _ = buffer.fill_range(out,owner_at,owner_size,clear_byte)\n  frame_dst:usize = const() {"value":480}\n  frame_src:usize = const() {"value":144}\n  frame_size:usize = const() {"value":160}\n  _ = buffer.copy_range(out,r,frame_dst,frame_src,frame_size)\n  before_dst:usize = const() {"value":1872}\n  before_src:usize = const() {"value":768}\n  before_size:usize = const() {"value":88}\n  _ = buffer.copy_range(out,a,before_dst,before_src,before_size)\n  jump w0(${args})\n`;
   writes.forEach(([offset,value],i)=>{
    const ls=[],cache=new Map(),v=emitExpr(value,ls,cache),at=emitExpr(U(offset),ls,cache);
    t+=`block w${i}(${decl})\n`+ls.join("\n")+`\n  write_${i}:u32 = call(out,${at},${v}) {"function":"tw_write"}\n  jump ${i+1<writes.length?"w"+(i+1)+"("+args+")":"ready(out)"}\n`;
   });
   t+=`block ready(out:mutbuf)\n  ready_at:u64 = const() {"value":0}\n  ready_magic:u64 = const() {"value":${MAGIC}}\n  ready_written:u32 = call(out,ready_at,ready_magic) {"function":"tw_write"}\n  ready_zero:u64 = const() {"value":0}\n  ret(ready_zero)\nblock refused(status:u64)\n  ret(status)\nblock stale_tail()\n  stale_status:u64 = const() {"value":18446744073709551605}\n  ret(stale_status)\n`;
  }
  t+=(planner?"":`block okay()\n  okay_status:u64 = const() {"value":0}\n  ret(okay_status)\n`)+`block invalid()\n  invalid_status:u64 = const() {"value":18446744073709551611}\n  ret(invalid_status)\nblock shape()\n  shape_status:u64 = const() {"value":18446744073709551594}\n  ret(shape_status)\nend\n`;return t;
 }
 const helperNames=["tr_rearm_check","tw_ledger_valid","tw_zero","tw_read","tw_write"];
 function get(t,n){const at=t.indexOf("fn "+n+"(");if(at<0)throw Error(n);const end=t.indexOf("\nend\n",at)+5;if(end<5)throw Error(n);return t.slice(at,end);}
 const retained=helperNames.map(n=>({name:n,text:get(P.rearm,n)}));
 const norm=t=>t.replace(/^block ([A-Za-z_][A-Za-z_0-9]*)\(([^)]*)\)\n([\s\S]*?)(?=^block |^end$)/gm,(whole,label,ps,body)=>{
  if(label==="start")return whole;
  const names=ps?ps.split(",").map(p=>p.split(":")[0]):[],map=Object.fromEntries(names.map(n=>[n,label+"_"+n]));
  const replace=x=>x.replace(/\b[A-Za-z_][A-Za-z_0-9]*\b/g,n=>map[n]||n);
  return "block "+label+"("+replace(ps)+")\n"+replace(body);
 });
 const text="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_task_aggregate_owner_check_v1,native_task_aggregate_rearm_plan_v1)\n"+norm(entry(false))+norm(entry(true))+functions.map(norm).join("")+retained.map(x=>x.text).join("");
 return {schema:"heptakernel.task-aggregate-owner-v1-generated.v1",source:text,identity:I.identity(text),guards:guardSets,write_words:writes,retained_helpers:retained.map(x=>({name:x.name,identity:I.identity(x.text)})),sizes:{authority:SIZE,request:REQ,plan:SIZE},magic:MAGIC,source_execution:"UNEXECUTED",instruction_fuel:65536,block_fuel:8192,max_call_frames:4,physical_parameter_limit:16};
})
