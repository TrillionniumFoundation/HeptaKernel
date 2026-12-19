// Independent source/arithmetic review; never imports or executes candidate Python.
function ordinaryReturnReviewData(inputs) {
  const checks = [];
  function need(value, label) { checks.push({label, pass: !!value}); if (!value) throw Error(label); }
  const checker=inputs.checker.raw, policy=JSON.parse(inputs.policy.raw);
  const parent=inputs["tools/check_disk_init_syscall_exit_stack.py"].raw;
  const oldPolicy=JSON.parse(inputs["compatibility/disk-init-syscall-exit-stack-abi.json"].raw);
  const boot=inputs["arch/x86_64/disk_init_boot.S"].raw;
  const overlay=inputs["tools/hia_syscall_capture_overlay.py"].raw;
  const captureLock=JSON.parse(inputs["compatibility/hia-syscall-capture-toolchain-lock.json"].raw);
  const image=inputs["tools/check_disk_init_fault_stack.py"].raw;
  const decoder=inputs["tools/check_disk_init_boot_stack.py"].raw;
  const runtime=inputs["tools/build_disk_init_runtime.py"].raw;
  need(checker.includes('POLICY_SHA256 = "'+inputs.policy.id.sha256+'"'),"complete policy SHA pinned");
  for (const [path, digest] of Object.entries(policy.source_pins))
    need(inputs[path] && inputs[path].id.sha256===digest,"whole source pin: "+path);
  const saved=["rbx","rbp","r12","r13","r14","r15"];
  const gprs=["rax","rbx","rcx","rdx","rsi","rdi","rbp","r8","r9","r10","r11","r12","r13","r14","r15"];
  need(parent.includes("SAVED = ("+saved.map(x=>"'"+x+"'").join(",")+")"),"six fixed callee-save registers");
  need(parent.includes("GPRS = ("+gprs.map(x=>"'"+x+"'").join(",")+")"),"fifteen fixed capture registers");
  need(oldPolicy.capture_gpr_push_order.join(",")===gprs.join(","),"original capture push order");
  need(oldPolicy.callback_gpr_push_order.join(",")===saved.join(","),"original callback push order");
  const callback=[
    ["phase13",11,0],["load_result_frame",7,0],["read_full_saved_rax",4,0],
    ["publish_full_result",7,0],["increment_return_count",7,0],
    ["load_return_frame",7,0],["publish_return_frame",7,0],["phase11",11,0],
    ["release_callback_alignment",4,-8],
    ...[...saved].reverse().map(x=>["restore_"+x,x.startsWith("r1")?2:1,-8]),
    ["return_to_capture",1,-8]
  ];
  let debt=5*8+15*8+8+saved.length*8+8, offset=0;
  const callbackSteps=callback.map(([name,bytes,change])=>{const row={name,offset,bytes,before:debt,change,after:debt+change};offset+=bytes;debt+=change;return row;});
  need(offset===76 && callbackSteps.length===16,"complete callback return is 76 bytes / 16 instructions");
  need(callbackSteps[0].before===policy.callback_debt_before_unwind && debt===policy.callback_debt_after_ret,"224 to 160 callback unwind");
  need(callbackSteps.every(x=>x.after>=160),"callback never consumes the captured frame");
  need(8*(gprs.length-1-gprs.indexOf("rax"))===112,"saved full RAX offset 112");
  const popAssembly=[...saved].reverse().map(r=>"    popq %"+r).join("\n");
  need(boot.includes("    addq $8,%rsp\n"+popAssembly+"\n    ret\n"),"unchanged complete assembly restore sequence");
  need(boot.includes("    PHASE 13\n    movq captured_frame(%rip),%rax\n    movq 112(%rax),%rdx"),"assembly observation reads full saved result");
  need(boot.includes("    movq captured_frame(%rip),%rax\n    movq %rax,runtime_state+25*8(%rip)\n    PHASE 11"),"assembly returns current capture slot");
  const guardGroups=[
    ["frame_nonzero",2,1],["frame_alignment",2,1],["frame_start_range",4,1],
    ["frame_end_range",4,1],["live_flags",4,1],["live_cs",3,1],["live_ss",3,1],
    ["saved_cs",3,1],["saved_ss",3,1],["saved_rip",6,2],["saved_rsp",6,2],["saved_flags",6,2]
  ];
  const guards=guardGroups.reduce((s,x)=>s+x[2],0),guardSuccessfulInstructions=guardGroups.reduce((s,x)=>s+x[1],0);
  need(guards===policy.post_callback_guard_count && guards===15,"post-callback 15 bounded guards");
  need(160+8===policy.post_callback_guard_peak,"single guard push peak 168");
  need(parent.includes("c.take('pushf',raw=b'\\x9c',change=8") && parent.includes("c.take('pop','rdx',raw=b'\\x5a',change=-8)"),"guard scratch pair is exact");
  const frames={gpr_bytes:15*8,iret_bytes:5*8,iret_order:["RIP","CS","RFLAGS","RSP","SS"],offsets:{rax:112,RIP:120,CS:128,RFLAGS:136,RSP:144,SS:152}};
  need(frames.gpr_bytes===policy.saved_gpr_bytes && frames.iret_bytes===policy.iret_frame_bytes,"120 GPR bytes and 40 IRET bytes");
  need(frames.iret_order.join(",")===policy.iret_frame_order.join(","),"independent stack frame item order");
  need(160-frames.gpr_bytes===40 && 40-frames.iret_bytes===0,"160 to 40 then consume 40");
  need(guardSuccessfulInstructions===46 && guardSuccessfulInstructions+1+15+1+1===64,"64 successful capture-return instructions");
  need(64+15+1===80,"80 decoded capture-return instructions including refusal traps and trailing UD2");
  need(overlay.includes('syscall_capture_swapgs(o, w)\n    emit(o, w, 0x48)\n    emit(o, w, 0xcf)\n    emit(o, w, 0x0f)\n    emit(o, w, 0x0b)'),"fixed overlay final SWAPGS IRETQ UD2");
  need(captureLock.terminal_text_sha256===oldPolicy.capture_terminal_text_sha256,"whole capture release text pin inherited");
  const sourceObligations=[
    ['actual symbol end','ends == {sentinel.following}'],
    ['symbol start and nonzero size','symbol["value"] == symbols[parent.CAPTURE_EXPORT] and symbol["size"] > 0'],
    ['released text containment','sentinel.following <= span["text_base"] + span["text_bytes"]'],
    ['two images required','len(images) == 2'],
    ['both raw images reread','zip(("linked", "image"), raw_images, strict=True)'],
    ['all original objects reread','for row in inherited["complete_raw_object_binding"]'],
    ['parent transitive bound invoked','expected_exit_kind=parent.KINDS[1], expected_callback_kind=parent.CALLBACK_KINDS[1]'],
    ['new ordinary bounds added','ordinary_callback_unwind=callback["maximum_stack_bytes"]'],
    ['whole input receipt after-check','== input_before'],
    ['runtime verifier required by qualification','verified = runtime.verify_runtime(path)'],
    ['ordinary runtime credit withheld','ordinary_user_return_qualified=False, runtime_qualified=False'],
    ['capture full span compared','section_bytes(images[1], start, len(whole)) == whole']
  ];
  for(const [label,literal] of sourceObligations)need(checker.includes(literal),label);
  need(image.includes("require(allocated[0] == allocated[1]") && image.includes("require(load_maps[0] == load_maps[1]"),"inherited complete allocated bytes and LOAD maps");
  need(image.includes("require(identity(receipt['path']) == receipt") && image.includes("offset + row['size'] <= owner['offset'] + owner['file_bytes']"),"inherited whole image identity and file-backed owner bounds");
  need(decoder.includes("require(cursor == base + len(raw)") && decoder.includes("address == cursor"),"decoder total byte coverage and adjacency");
  need(runtime.includes("Read-only exact verification") && runtime.includes("native.verify_build(report['native'])"),"runtime keeps original build verifier obligation");
  need([policy.syscall_stack_bytes,policy.minimum_capacity_multiple,policy.additional_reserve_bytes].join(",")===[oldPolicy.syscall_stack_bytes,oldPolicy.minimum_capacity_multiple,oldPolicy.additional_reserve_bytes].join(","),"capacity 262144 / multiple 3 / reserve 4096 unchanged");
  need(policy.ordinary_user_return_qualified===false && policy.runtime_qualified===false && policy.guest_executions===0,"policy keeps all runtime qualifications false");
  return {schema:"heptakernel.ordinary-return-independent-source-data.v1",status:"PASS",checks,
    callback:{bytes:offset,instructions:callbackSteps.length,steps:callbackSteps},
    capture:{guard_groups:guardGroups,guards,successful_guard_instructions:guardSuccessfulInstructions,
      successful_return_instructions:64,all_instructions_including_alternatives:80,
      entry_debt:160,maximum_debt:168,gpr_pop_debt:40,remaining_kernel_frame_debt_after_successful_iret:0,frames},
    conditional_bound:"The inherited component set already contains callback_prefix=224. The new fixed maxima 224 and 168 cannot raise that maximum; each image still requires the full inherited transitive proof.",
    limitations:["No image bytes, real symbol sizes or stack bound were evaluated in this source-only check.","Post-IRET RSP is the saved user RSP; zero kernel frame debt is not a kernel RSP value.","Current-slot ownership, native callee preservation, mappings and architecture mode remain explicit inherited preconditions."],
    execution:{candidate_Python:0,objdump:0,restoration:0,compiler:0,native:0,guest:0,refs:0}};
}
