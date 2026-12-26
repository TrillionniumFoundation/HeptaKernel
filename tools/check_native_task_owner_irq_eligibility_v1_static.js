(function reviewOwnerIrqEligibility(T,I){
"use strict";
const checks=[];function ck(n,v){if(!v)throw Error(n);checks.push(n);}
const pins={iret_admit:"c6cb50f1b0a463e1e00b1865c562a5aa4aad40fe",owner_hia:"6f56daa113db592d98b91c9c7f231cd2f74d6fdb",owner_abi:"777e2ebde728dbf5ac8c202004c4c65090555d00",owner_cases:"ce01b45adefa8fa152535238cdde83d8309fc822",owner_shape_reader:"845e89f24324e2e9e5dd8af522ea85824ac9dd11",vm:"7704818d957f205892305e6d6560899382b31ce8",irq_abi:"633054e9fafea0ea6bc1c56e60c117e7200d4236",irq_source:"be4b7cc9600b47f117828ea18ace2f08344a1ea2",irq_lock:"b25320f8cab8f23d00b14a49016ddbc1aff70e1f",irq_overlay:"5501d2d17a50982e2f356b3c807baa48e52829e2",irq_user_overlay:"461ddc30226afd08753f73498848dd21d21fb1d2"};
for(const[r,p]of Object.entries(pins))ck("actual parent "+r,I.identity(T[r]).git_blob===p);
const extract=(s,n)=>{const m=s.match(new RegExp("^fn "+n+"\\([\\s\\S]*?^end(?=\\n|$)","m"));if(!m)throw Error("whole function "+n);return m[0];};
const abi=JSON.parse(T.abi),inv=JSON.parse(T.source_inverse),data=JSON.parse(T.cases),owner=JSON.parse(T.owner_cases),irq=JSON.parse(T.irq_abi),lock=JSON.parse(T.irq_lock);
const built=eval(T.generator)(T.iret_admit,T.owner_hia,I);
ck("whole generator source",built.source===T.source);ck("whole generator inverse",I.canonical(built.inverse)===T.source_inverse);
function invert(parent,child,edits,label){
 let s=parent;for(const[i,e]of edits.entries()){ck(label+" exact-position forward "+i,Number.isSafeInteger(e.position)&&e.position>=0&&e.count===1&&s.slice(e.position,e.position+e.old.length)===e.old);s=s.slice(0,e.position)+e.new+s.slice(e.position+e.old.length);}
 ck(label+" whole forward",s===child);
 for(const[i,e]of [...edits].reverse().entries()){ck(label+" reverse "+i,s.slice(e.position,e.position+e.new.length)===e.new);s=s.slice(0,e.position)+e.old+s.slice(e.position+e.new.length);}ck(label+" whole reverse",s===parent);
}
invert(T.iret_admit,T.source,inv.edits,"scalar source3");
invert(extract(T.iret_admit,"iret_user_admit"),extract(T.source,"irq_saved_words_admit"),inv.semantic_edits,"IRQ predicate8");
ck("3whole8semantic edits",inv.edits.length===3&&inv.semantic_edits.length===8);
for(const n of["gao_read","asr_frame_equal","osp_window","osp_geometry"])ck("retained complete helper "+n,extract(T.source,n)===extract(T.owner_hia,n));
const shape=eval(T.shape_reader)(T.source,I),si=JSON.parse(T.shape_inverse);invert(T.owner_shape_reader,T.shape_reader,si.edits,"shape consumer");
ck("complete shape result",I.canonical(shape)===T.shape_result);
ck("3frames6physical",shape.shape.depths.native_task_owner_irq_eligibility_v1===3&&shape.shape.max_physical_parameters===6);
ck("source bounds and shape",shape.shape.bytes<=131072&&shape.shape.lines<=4097&&shape.shape.max_block_instructions<=64&&shape.shape.functions===7&&shape.shape.blocks===49&&shape.shape.instructions===452);
ck("full conservative accounting",shape.cost.instructions===8160&&shape.cost.blocks===1020&&shape.cost.loads===1304&&shape.cost.stores===0);
ck("original budgets",abi.bounds.limits.instruction_fuel===65536&&abi.bounds.limits.block_fuel===8192&&abi.bounds.limits.active_frames===4&&abi.bounds.limits.physical_parameters===16);
ck("ABI source identity",I.canonical(abi.source_identity)===I.canonical(I.identity(T.source)));
ck("readonly status contract",abi.export.result_type==="u32"&&abi.export.physical_words===6&&abi.export.effect_mask===10&&abi.export.parameters.every(x=>x.type==="readbuf")&&!abi.export.returns_frame_pointer);
ck("prior plan and real owner duties",abi.request.prior_plan_and_gate_success_required&&abi.external_obligations.length===7&&!abi.qualification.physical_return_ready&&!abi.qualification.default_integration);
ck("actual VM accepted profile",T.source.split("\n")[0]==="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"&&T.vm.includes('"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",'));
ck("existing explicit parser interface",T.vm.includes("def parse(source, signatures=None, exports=None):")&&T.vm.includes('"physical_parameters": 16')&&T.vm.includes('"public_physical_parameters": 6')&&T.vm.includes('"active_frames": 4'));
ck("new public not preregistered",!T.vm.includes("native_task_owner_irq_eligibility_v1"));
for(const op of["select","buffer.load","int.cast","bool.and","bool.or","bit.and","bit.or","int.add.wrap","int.sub.wrap","int.shl.checked"])ck("existing opcode "+op,T.vm.includes('"'+op+'"'));
ck("no mutable or physical operations",!/\b(?:buffer\.store|buffer\.copy_range|buffer\.fill_range|borrow\.|loan\.|atomic\.|x86\.)/.test(T.source));
ck("no nested frozen plan/gate",!T.source.includes('"function":"native_task_owner_selected_plan_v1"')&&!T.source.includes('"function":"native_task_aggregate_selected_frame_v1"'));
ck("IRQ16016 selectors flags",irq.raw_frame.bytes===160&&irq.raw_frame.alignment===16&&irq.admission.saved_cs===67&&irq.admission.saved_ss===59&&irq.admission.required_rflags===514&&irq.admission.allowed_rflags===2428887);
ck("complete20 raw words",I.canonical(abi.captured_raw.layout)===I.canonical(irq.raw_frame.layout)&&irq.raw_frame.layout.length===20);
ck("locked terminal and overlay",I.identity(T.irq_source).sha256===lock.entry_source_sha256&&I.identity(T.irq_overlay).sha256===lock.overlay_sha256);
ck("actual callback status forbidden",irq.callback.status_only_callback_accepted===false&&irq.callback.returns.includes("selected owned 160-byte frame pointer"));
ck("actual postcheck before RSP",T.irq_overlay.includes("irq_user_frame_check(o, w)\n    irq_user_reg(o, w, 0x89, 0, 4)"));
ck("actual full selectors",T.irq_user_overlay.includes("irq_user_imm(o, w, 0x81, 7, 2, 0x43, 4)")&&T.irq_user_overlay.includes("irq_user_imm(o, w, 0x81, 7, 2, 0x3b, 4)"));
ck("actual saved address shifts",T.irq_user_overlay.includes("offset = 120")&&T.irq_user_overlay.includes("offset = offset + 24")&&T.irq_user_overlay.includes("irq_user_imm(o, w, 0xc1, 5, 2, 47, 1)"));
ck("actual full flag complement",T.irq_user_overlay.includes("irq_user_imm(o, w, 0xf7, 0, 2, 0xffdaf028, 4)")&&BigInt("18446744073707122728")===(((1n<<64n)-1n)^2428887n));
ck("old scalar not silently reused",T.iret_admit.includes('"value":51')&&extract(T.source,"irq_saved_words_admit").includes('"value":67')&&!extract(T.source,"irq_saved_words_admit").includes("block disjoint("));
const Ref=eval(T.reference),R=Ref(),rebuilt=eval(T.case_builder)(T.owner_cases,Ref,I);
ck("complete782 fixture rebuild",I.canonical(rebuilt)===T.cases);
ck("782 unique cases",data.cases.length===782&&new Set(data.cases.map(x=>x.id)).size===782);
for(const[h,img]of Object.entries(data.images))ck("whole input image "+h,I.identity(img.hex).git_blob===h&&I.canonical(I.identity(img.hex))===I.canonical(img.hex_text_identity)&&img.hex.length===2*img.raw_bytes&&/^[0-9a-f]*$/.test(img.hex));
const rawFor=h=>R.raw(data.images[h].hex);
function byteLeaf(raw){
 const address=o=>raw.slice(o,o+8).some(Boolean)&&raw[o+6]===0&&raw[o+7]===0&&(raw[o+5]&128)===0;
 const selector=(o,n)=>raw[o]===n&&raw.slice(o+1,o+8).every(x=>x===0);
 if(!address(120))return 8;if(!address(144))return 9;if(!selector(128,67)||!selector(152,59))return 10;
 const masks=[0xd7,0x0f,0x25,0,0,0,0,0];
 if((raw[136]&2)!==2||(raw[137]&2)!==2||masks.some((m,i)=>(raw[136+i]&(255^m))!==0))return 11;return 0;
}
const observations=[],counts={};let aliases=0,retained=0;const oldReady=new Map(owner.cases.filter(x=>x.expected.kind==="OWNER_HANDOFF_PLAN").map(x=>[x.id,x]));
for(const row of data.cases){
 const B=rawFor(row.input.binding_image),Q=rawFor(row.input.request_image),raw=rawFor(row.input.raw_image),before=[R.hex(B),R.hex(Q),R.hex(raw)];
 const result=R.run(B,Q,raw);ck(row.id+" reference",I.canonical(result)===I.canonical(row.expected));ck(row.id+" complete roots unchanged",before[0]===R.hex(B)&&before[1]===R.hex(Q)&&before[2]===R.hex(raw));
 if(result.status_u32===0||result.status_u32>=8)ck(row.id+" separate direct-byte IRQ predicate",byteLeaf(raw)===result.status_u32);
 if(row.origin.kind==="frozen-owner-plan-success"){
  retained++;const p=oldReady.get(row.origin.parent_id);
  ck(row.id+" original input retained",!!p&&R.hex(B)===owner.images[p.input.binding_image].hex&&R.hex(Q)===p.expected.output_hex);
  ck(row.id+" original frame extra alignment",result.status_u32===(BigInt(p.expected.return_u64)%16n===0n?0:4));
  if(result.status_u32===0)ck(row.id+" derived tuple equal",result.derived.physical_frame_u64===p.expected.return_u64&&result.derived.target_logical_slot===p.expected.selected_logical_slot&&result.derived.slot_cell_u64===p.expected.slot_cell_u64);
 }
 if(row.input.layout){
  aliases++;const l=row.input.layout,back=rawFor(l.backing_image),original=R.hex(back),views=Object.fromEntries(Object.entries(l.views).map(([n,v])=>[n,back.subarray(v.offset,v.offset+v.length)]));
  ck(row.id+" coherent readonly subviews",R.hex(views.binding)===R.hex(B)&&R.hex(views.request)===R.hex(Q)&&R.hex(views.raw)===R.hex(raw));
  ck(row.id+" same result and full backing",I.canonical(R.run(views.binding,views.request,views.raw))===I.canonical(result)&&R.hex(back)===original);
 }
 counts[result.status_u32]=(counts[result.status_u32]||0)+1;observations.push({id:row.id,status_u32:result.status_u32,input_identities:[I.identity(B),I.identity(Q),I.identity(raw)],derived:result.derived||null});
}
ck("71 retained and7 aliases",retained===71&&aliases===7);ck("162data-admit620refuse",counts[0]===162&&data.cases.length-counts[0]===620);
ck("all304 byte discriminants",Array.from({length:304},(_,i)=>data.cases.some(c=>c.id==="full-binding304/byte-"+i&&c.expected.status_u32===6)).every(Boolean));
ck("all160 byte discriminants",Array.from({length:160},(_,i)=>data.cases.some(c=>c.id==="full-raw160/byte-"+i&&c.expected.status_u32===7)).every(Boolean));
ck("64 flag and45 GPR cases",data.cases.filter(c=>c.id.startsWith("flags/set-bit-")).length===64&&data.cases.filter(c=>c.id.startsWith("gpr-all64/")).length===45);
const negatives=[];
for(const[name,before,after]of [
 ["wide constant overflow",'"value":18446744073707122728','"value":18446744073709551616'],
 ["public parameter mismatch","fn native_task_owner_irq_eligibility_v1(sb:readbuf","fn native_task_owner_irq_eligibility_v1(sb:mutbuf"],
 ["load result width","rd_byte0:u8 = buffer.load","rd_byte0:u64 = buffer.load"],
 ["unknown store opcode","req_b:u8 = buffer.load","req_b:u8 = buffer.store"],
 ["invalid loop edge","jump loop(b,q,req_i)","jump absent(b,q,req_i)"]
]){
 ck("negative span "+name,T.source.includes(before));const bad=T.source.replace(before,after);let rejected=false,error=null;try{eval(T.shape_reader)(bad,I);}catch(e){rejected=true;error=String(e);}ck("static refusal "+name,rejected);negatives.push({name,error,source_identity:I.identity(bad),scope:"Static text inspector, not subject execution."});
}
const pre=JSON.parse(T.preimages),bundle=JSON.parse(T.bundle),manifest=JSON.parse(T.manifest);
ck("8 additive files",bundle.files.length===8&&manifest.files.length===8&&pre.new_paths.length===8);
for(const f of bundle.files){ck("canonical body "+f.path,I.canonical(I.identity(f.text))===I.canonical(f.identity));ck("manifest "+f.path,manifest.files.some(r=>r.path===f.path&&I.canonical(r.identity)===I.canonical(f.identity)));ck("new absent "+f.path,pre.new_paths.some(r=>r.path===f.path&&r.preimage===null&&r.identity.git_blob===f.identity.git_blob));}
ck("whole bundle",manifest.bundle.git_blob===I.identity(T.bundle).git_blob);
const fix=JSON.parse(T.profile_fix);
ck("oldv8 HOLD retained",fix.status==="OLD_UNEXECUTED_HOLD_NEW_STATIC_CANDIDATE"&&fix.old.source.git_blob==="bf0d0a6036edb936f15cb60706c82e17c5f041fe"&&fix.all7_function_bodies_unchanged);
ck("corrected profile identity",fix.new_source.git_blob===I.identity(T.source).git_blob);
return{schema:"heptakernel.owner-irq-eligibility-core-review.v1",status:"STATIC_REFERENCE_DATA_PASS_SUBJECT_UNEXECUTED",inputs:Object.fromEntries(Object.keys(T).sort().map(r=>[r,I.identity(T[r])])),checks,shape_result:I.identity(T.shape_result),shape_checks:shape.checks.length,shape:shape.shape,cost:shape.cost,finite:{cases:observations.length,by_status:counts,retained_original_successes:retained,readonly_alias_layouts:aliases,complete_observations_identity:I.identity(I.canonical(observations)),observations},static_inspector_negatives:negatives,execution:{H:0,Python:0,VM:0,HIA:0,compiler:0,native:0,guest:0,main:0},physical_return_readiness:false,limitations:abi.external_obligations};
})