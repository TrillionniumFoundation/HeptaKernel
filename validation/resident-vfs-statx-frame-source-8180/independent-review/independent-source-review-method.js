function reviewFrameStatxSource(parent,unit,candidate,derivation,sha) {
 function need(v,s){if(!v)throw Error(s);}
 function one(s,a,b){need(s.split(a).length===2,"exact one edit");return s.replace(a,b);}
 function whole(s){return {bytes:s.length,sha256:sha(s)};}
 function funcs(s){
  const rows=[...s.matchAll(/^fn ([A-Za-z_][A-Za-z_0-9]*)\(/gm)],map={};
  need(rows.length>0,"complete functions");
  for(let i=0;i<rows.length;i++){
   const body=s.slice(rows[i].index,i+1<rows.length?rows[i+1].index:s.length);
   need(/^fn /.test(body)&&body.endsWith("end\n")||body.endsWith("end\n\n"),"whole body end");
   need(!Object.hasOwn(map,rows[i][1]),"unique names");map[rows[i][1]]=body;
  }
  return {prefix:s.slice(0,rows[0].index),order:rows.map(x=>x[1]),map};
 }
 need(parent.length===154519&&unit.length===51942&&candidate.length===207199,"whole extents");
 need(sha(parent)==="3e0c611cdab56650e32be10057f87fa53d790e419a4952299675e36f8f6b5778","parent SHA");
 need(sha(unit)==="968ffbd3aae6ccb38bb61249e8da96d8de898e779300c5fec6f0414c8e613fab","unit SHA");
 need(sha(candidate)==="17a9451198631a2ce74373a47a802583154a91401b76430258daabf8eab365fc","candidate SHA");
 const p=funcs(parent),u=funcs(unit),c=funcs(candidate),append=unit.slice(unit.indexOf("fn "));
 need(p.order.length===72&&u.order.length===26&&c.order.length===98,"complete function count");
 need(c.prefix===p.prefix,"all profile/import/export prefix bytes unchanged");
 need(c.order.join(",")===[...p.order,...u.order].join(","),"complete order");
 need(c.prefix.includes("hepta.hia.program.disjoint.v1")&&u.prefix.includes("hepta.hia.program.link-views.v1"),"profile difference explicitly pending");
 const edit=[
 ["  path_selected:bool = bool.or(path_existing,path_is_newfstatat)\n","  path_preexisting:bool = bool.or(path_existing,path_is_newfstatat)\n  path_statx:u64 = const() {\"value\":332}\n  path_is_statx:bool = compare.eq(path_number,path_statx)\n  path_selected:bool = bool.or(path_preexisting,path_is_statx)\n"],
 ["  branch select_is_newfstatat at(select_start_q,select_start_user,select_start_state) path(select_start_q,select_start_user,select_start_state)\n","  branch select_is_newfstatat at(select_start_q,select_start_user,select_start_state) extended(select_start_q,select_start_user,select_start_state,select_number)\n"],
 ["block path(select_path_q:readbuf,select_path_user:mutbuf,select_path_state:readbuf)\n","block extended(select_extended_q:readbuf,select_extended_user:mutbuf,select_extended_state:readbuf,select_extended_number:u64)\n  select_statx:u64 = const() {\"value\":332}\n  select_is_statx:bool = compare.eq(select_extended_number,select_statx)\n  branch select_is_statx statx(select_extended_q,select_extended_user,select_extended_state) path(select_extended_q,select_extended_user,select_extended_state)\nblock statx(select_statx_q:readbuf,select_statx_user:mutbuf,select_statx_state:readbuf)\n  select_statx_result:u64 = call(select_statx_q,select_statx_user,select_statx_state) {\"function\":\"native_vfs_statx\"}\n  ret(select_statx_result)\nblock path(select_path_q:readbuf,select_path_user:mutbuf,select_path_state:readbuf)\n"]];
 need(JSON.stringify(edit)===JSON.stringify(derivation.exact_edits.map(x=>[x.before,x.after])),"independent three-span relation");
 let forward=parent;for(const[a,b]of edit)forward=one(forward,a,b);
 need(candidate===forward+"\n"+append,"whole forward");
 let inverse=candidate.slice(0,-append.length);need(inverse.endsWith("\n\n"),"one append separator");inverse=inverse.slice(0,-1);
 for(const[a,b]of [...edit].reverse())inverse=one(inverse,b,a);
 need(inverse===parent,"whole inverse");
 const changed=[],same=[];
 for(const n of p.order){
  const a=p.map[n],b=c.map[n],candidateBody=n===p.order.at(-1)?b.slice(0,-1):b;
  if(a!==candidateBody)changed.push(n);else same.push({name:n,...whole(a)});
 }
 need(changed.join(",")==="native_vfs_frame_bridge,frame_path_metadata_select","only two old functions changed");
 need(same.length===70,"all seventy others exact");
 const embedded=[];
 for(const n of u.order){need(c.map[n]===u.map[n],"whole embedded "+n);embedded.push({name:n,...whole(u.map[n])});}
 const imports=[...p.prefix.matchAll(/^import ([A-Za-z_][A-Za-z_0-9]*)\(/gm)].map(x=>x[1]),defined=new Set([...c.order,...imports]),calls=[];
 for(const n of c.order)for(const m of c.map[n].matchAll(/\{"function":"([A-Za-z_][A-Za-z_0-9]*)"\}/g)){need(defined.has(m[1]),"closed callee "+m[1]);calls.push({caller:n,callee:m[1]});}
 const oldOuter=p.map.native_vfs_frame_bridge,newOuter=c.map.native_vfs_frame_bridge;
 for(const op of ["borrow.read_range","borrow.mut_range","loan.end"]){
  const lines=s=>s.split("\n").filter(x=>x.includes(op));
  need(JSON.stringify(lines(oldOuter))===JSON.stringify(lines(newOuter)),"all existing "+op+" lines");
 }
 const selector=c.map.frame_path_metadata_select;
 need(selector.includes('select_low32_mask:u64 = const() {"value":4294967295}')&&newOuter.includes('number_mask:u64 = const() {"value":4294967295}'),"both selection levels use low32");
 need(selector.includes('select_statx_result:u64 = call(select_statx_q,select_statx_user,select_statx_state) {"function":"native_vfs_statx"}\n  ret(select_statx_result)'),"full64 result path");
 const regions={namespace:[0,96],packet:[96,320],arena:[320,4512],canonical:[4512,13536],saved:[13536,13664],adapter:[13664,13680],process:[13680,13712]};
 const sequence=Object.values(regions);for(let i=1;i<sequence.length;i++)need(sequence[i-1][1]===sequence[i][0],"nonoverlap contiguous regions");
 need(regions.packet[1]-regions.packet[0]===224&&regions.canonical[1]-regions.canonical[0]===9024&&regions.saved[1]-regions.saved[0]===128,"exact component views");
 return {schema:"heptakernel.statx-frame-independent-source-review.v1",status:"FIXED_SOURCE_RELATION_REVIEW_PASS_RUNTIME_UNQUALIFIED",parent:whole(parent),unit:whole(unit),candidate:whole(candidate),whole_forward_inverse:true,changed_old_functions:changed,unchanged_old_functions:same,complete_embedded_functions:embedded,imports,calls,regions,
 unchanged_borrow_and_loan_end_lines:true,whole_context_unchanged_on_errno:false,context_packet_and_adapter_writes_preserve_original_policy:true,
 premises:["Existing raw/user/context roots remain accessible and physically disjoint for the complete call.","Packet/namespace/saved loans all end before metadata read loans; actual ownership, mapping and synchronization remain caller obligations.","The new private component retains immutable packet and canonical state; the frame still writes its request and result staging areas even for metadata errors.","Profile/compiler/typed object graph and original runtime/owner behavior are unobserved for this candidate."],
 source_only:true,source_checker_or_frame_or_old_methods_called:0,HIA_compiler_or_target_or_guest_calls:0,blockers:[]};
}