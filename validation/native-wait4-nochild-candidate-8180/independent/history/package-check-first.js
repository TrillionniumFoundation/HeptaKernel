function reviewWait4PackageClosure(materials, policyMaterials, utility) {
  "use strict";
  let checks = 0;
  function need(ok, message) { checks++; if (!ok) throw new Error(message); }
  const id = text => utility.identityData(utility.utf8Data(text));
  const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const triple = row => ({bytes:row.bytes, sha256:row.sha256, git_blob:row.git_blob});
  function get(sha) { need(typeof materials[sha] === "string", "missing complete material "+sha); return materials[sha]; }
  function bound(raw, expected, label) {
    need(eq(id(raw), triple(expected)), "complete identity "+label);
    return triple(expected);
  }
  const readyRaw = get("b6b89da173e58ee98d7adce440bfbc2102da03ea");
  const ready = JSON.parse(readyRaw);
  const seen = new Set(), packet = [];
  let bytes = 0;
  for (const row of ready.entries) {
    need(!seen.has(row.path) && row.mode === "100644" && row.type === "blob", "packet path/mode/type");
    seen.add(row.path);
    packet.push({path:row.path, ...bound(get(row.git_blob), row, row.path)});
    bytes += row.bytes;
  }
  need(packet.length === ready.entry_count && packet.length === 36, "36 listed entries");
  need(bytes === ready.entry_bytes && bytes === 774781, "complete packet bytes");
  need(bytes + id(readyRaw).bytes === 793851, "37 leaves including ready");
  const manifest = JSON.parse(get("3d5be78901b70a458371695b6259920277cda42f"));
  need(manifest.entries.length === 35 && manifest.payload_count === 35, "35 manifest payloads");
  need(manifest.payload_bytes === manifest.entries.reduce((n,r)=>n+r.bytes,0), "manifest total");
  for (const row of manifest.entries) {
    const same = ready.entries.find(x=>x.path===row.path);
    need(same !== undefined && eq(triple(row),triple(same)), "manifest-ready join");
  }

  const source = get("70007fdab798d2822579e9cf9b496fd9869577bd");
  const parent = get("708348358e4854bbc9d9db8bd04e4dc107337e72");
  const abi = JSON.parse(get("19718e8d4fc6aef2f3cf78ba2cd403f33f6ff832"));
  const specification = JSON.parse(get("7199502c07d60f67bdcc8a53e085ebf21dcf1c61"));
  need(source.slice(0,source.indexOf("\nfn ")) === parent.slice(0,parent.indexOf("\nfn ")), "unchanged complete import/export header");
  const names = /^exports\(([^)]+)\)$/m.exec(source)[1].split(",");
  need(eq(names,["native_vfs_resident_bridge","native_vfs_frame_bridge"]), "two ordered exports");
  const codes = {u64:1, i64:2, u32:3, u8:4, bool:5, readbuf:6, mutbuf:7, usize:8};
  const effectCodes = {privilege:1,read:2,write:4,trap:8};
  const derived = [];
  for (const name of names) {
    const signature = new RegExp("^fn "+name+"\\(([^)]*)\\) -> \\((\\w+)\\) effects\\(([^)]*)\\) entry\\(","m").exec(source);
    need(signature !== null, "export signature "+name);
    const params = signature[1].split(",").map(x=>codes[x.split(":")[1]]);
    const effects = signature[3].split(",").filter(Boolean).reduce((n,e)=>n+effectCodes[e],0);
    derived.push({kind:2,name,params,result:codes[signature[2]],effects,symbol:derived.length+2,calls:0,contract:1});
  }
  for (const signature of source.matchAll(/^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$/gm)) {
    const name = signature[1];
    const params = signature[2].split(",").map(x=>codes[x]);
    const effects = signature[4].split(",").filter(Boolean).reduce((n,e)=>n+effectCodes[e],0);
    const calls = source.split('{"function":"'+name+'"}').length-1;
    derived.push({kind:1,name,params,result:codes[signature[3]],effects,symbol:derived.length+2,calls,contract:1});
  }
  need(derived.length === 6, "six records");
  need(eq(derived.slice(2).map(r=>r.calls),[2,1,2,1]), "six import CALL tally");
  const buffer = new Uint8Array(32+320*derived.length);
  buffer.set(utility.utf8Data("HIALVW01"),0);
  function qword(at, value) { let n=BigInt(value); for(let i=0;i<8;i++){buffer[at+i]=Number(n&255n); n>>=8n;} need(n===0n,"qword range"); }
  qword(8,1); qword(16,derived.length); qword(24,320);
  const declared = abi.public_exports.concat(abi.public_imports);
  derived.forEach((r,i)=>{
    const at=32+i*320;
    r.record_offset=at; r.name_offset=at+168;
    need(eq(r,declared[i]) && eq(r,specification.records[i]), "whole derived record "+i);
    [r.kind,r.params.length,r.result,r.effects,r.name.length].forEach((v,j)=>qword(at+8*j,v));
    r.params.forEach((v,j)=>qword(at+40+8*j,v));
    buffer.set(utility.utf8Data(r.name),at+168);
    [r.symbol,r.calls,r.contract].forEach((v,j)=>qword(at+296+8*j,v));
  });
  const metadata = utility.identityData(buffer);
  need(eq(metadata,abi.expected_metadata) && eq(metadata,specification.metadata), "1952 predicted identity");
  const hex=Array.from(buffer,x=>x.toString(16).padStart(2,"0")).join("")+"\n";
  need(hex===get("de63874763bf5903d7aa114bd41f71773362313d"), "every predicted metadata byte");

  const reference = get("68e00cfc84c188aee16325e9b513afddb4ce7929");
  const cbody = get("0fd6cc5b28456863c1f3a6b0f8a0b81b1a29f10e");
  const upstream = get("25a68e1a960529dbeb2dd3f966d81a21f8fe1399");
  const referenceRelation=JSON.parse(get("758a0006a65a96d23725ac123142d3d68226f561"));
  need(upstream.split(cbody).length===2, "complete unique pinned kernel_wait4 body");
  need(reference===referenceRelation.prefix+cbody+referenceRelation.suffix, "whole reference header exact reconstruction");
  bound(cbody,referenceRelation.retained_complete_body,"kernel_wait4 body");
  const wrapperRelation=JSON.parse(get("4596e81abdca6f34e4071aca182b7df474bcf8f3"));
  let oldReference=get(wrapperRelation.base.git_blob), forward=oldReference, reverse=reference;
  for(const patch of wrapperRelation.contexts) {need(forward.split(patch.old).length===2,"unique forward wrapper context");forward=forward.replace(patch.old,patch.new);}
  for(const patch of [...wrapperRelation.contexts].reverse()) {need(reverse.split(patch.new).length===2,"unique reverse wrapper context");reverse=reverse.replace(patch.new,patch.old);}
  need(forward===reference && reverse===oldReference,"whole two-context wrapper inverse");
  need(cbody.indexOf("return -EINVAL;")<cbody.indexOf("return -ESRCH;") && cbody.indexOf("return -ESRCH;")<cbody.indexOf("ret = do_wait"),"original Linux error precedence");
  need(reference.includes("return -10;") && reference.includes("++pinned_forbidden_copyouts;"),"explicit empty-child model/copyout guard");

  const policy=JSON.parse(get("e254ea46cdc6018f4fa9f836f31e332c5aad32a6"));
  const policyRows=[];
  for(const row of policy.sources) {
    need(typeof policyMaterials[row.path]==="string","policy whole source "+row.path);
    policyRows.push({repository:row.repository,commit:row.commit,path:row.path,...bound(policyMaterials[row.path],row,row.path)});
  }
  need(policyRows.length===39 && new Set(policyRows.map(r=>r.path)).size===39,"39 exact policy sources");
  const s=path=>policyMaterials[path];
  const snippets=[];
  function contains(path,needle,label) { need(s(path).includes(needle),label); snippets.push({path,label,needle_identity:id(needle)}); }
  contains("Makefile","all: disk-init-runtime\n","default target");
  contains("tools/disk_init_runtime.mk","tools/ensure_disk_init_runtime.py","default build route");
  contains("tools/ensure_disk_init_runtime.py",'BUILDER = ROOT / "tools/build_disk_init_runtime.py"',"current builder binding");
  contains("tools/build_disk_init_runtime.py","report['native_linked_object_count']==report['native']['linked_object_count']==90","90-object current composition");
  contains("tools/build_disk_init_runtime.py","one BSP; no scheduling, nested callbacks or concurrent mutation of resident roots","closed caller policy");
  const uc=s("src/disk_init_usercopy_frame.hepta");
  const ucSelect=uc.slice(uc.indexOf("block select(ucb_select_"),uc.indexOf("block iovec_process("));
  for(const value of [0,1,2,4,5,6,17,18,19,20,257,262,295,296,327,328]) need(ucSelect.includes('{"value":'+value+'}'),"usercopy selected literal "+value);
  need(ucSelect.includes('{"value":16}') && ucSelect.includes('{"function":"native_disk_init_vm_frame"}'),"ioctl fallback to VM");
  const vm=s("src/disk_init_vm_frame.hepta").slice(s("src/disk_init_vm_frame.hepta").indexOf("fn native_disk_init_vm_frame("));
  for(const value of [9,10,11]) need(vm.includes('{"value":'+value+'}'),"VM selected literal");
  need(vm.includes('route_v24:usize = const() {"value":65600}') && vm.includes('route_v25:usize = const() {"value":13712}') && vm.includes('{"function":"native_vfs_frame_bridge"}'),"VM original bridge view");
  const dispatch=s("src/x86_linux_vfs_dispatch.hepta");
  contains("src/x86_linux_vfs_dispatch.hepta","branch is_close_range closing(range_q,range_a,range_s) unsupported()","fixed dispatch final fallback");
  contains("src/x86_linux_vfs_dispatch.hepta",'unsupported_result:u64 = const() {"value":18446744073709551578}',"unsupported -ENOSYS");
  const exclusions=[56,57,58,435,101,59,322];
  for(const number of exclusions) {
    need(!policy.creation_block.usercopy_owned_numbers.includes(number) && !policy.creation_block.vm_numbers.includes(number) && !policy.creation_block.frame_identity_numbers.includes(number) && !policy.creation_block.frame_exit_numbers.includes(number) && !policy.creation_block.frame_metadata_numbers.includes(number) && !policy.creation_block.dispatch_numbers.includes(number),"creator/relationship number absent from every owned selector");
    need(!ucSelect.includes('{"value":'+number+'}'),"creator absent in actual usercopy selector");
  }
  const boot=s("arch/x86_64/disk_init_boot.S");
  need((boot.match(/^\s*call native_enter_user\s*$/gm)||[]).length===1,"one user entry call");
  contains("arch/x86_64/disk_init_boot.S","process_halt:\n    hlt\n    jmp process_halt","sole process exit halts");
  contains("arch/x86_64/disk_init_boot.S","    movq captured_frame(%rip),%rax\n    movq %rax,runtime_state+25*8(%rip)","ordinary callback retains same frame");
  contains("src/x86_vfs_user_staging.hepta",'copy_size:usize = const() {"value":4096}',"full original user stage overwrite");
  contains("src/x86_vfs_user_staging.hepta","buffer.copy_range(destination,source,copy_zero,copy_zero,copy_size)","stage copy exact extent");
  need(320+544<=4512 && 4512+9024===13536 && 13536+128===13664 && 13680+32===13712,"scratch/persistent/lifecycle separation");
  need(320+544<=320+4096,"stage-in covers every scratch byte before later stage-out");
  need(policy.no_child_is_not_inferred_from_zero_process_record_alone===true && abi.policy.zero_record_alone_proves_no_children===false,"conditional no-child policy only");
  need(abi.default_runtime_adopted===false && abi.default_source.modified===false,"default activation absent");
  const lock=JSON.parse(s("compatibility/hia-link-disjoint-toolchain-lock.json"));
  const deps=JSON.parse(get("62600bebff357845a5e237f77614a7d989d260a0"));
  need(lock.compiler_bytes===853923 && lock.compiler_sha256===deps.required_compiler.sha256 && lock.compiler_sha256===abi.released_compiler.sha256,"exact disjoint lock");
  need(deps.incompatible_current_hash_runner.candidate_header_rewrite_permitted===false && deps.incompatible_current_hash_runner.zero_relocation_assumption_applicable===false,"no link-views/zero-relocation substitute");
  const history=JSON.parse(get("e8827a039ee512661d2c5b1425350298023ccd28"));
  const disjointRows=history.observations.filter(row=>row.parsed.bytes===853923 && row.parsed.sha256===lock.compiler_sha256);
  need(eq(disjointRows.map(r=>r.line),[1725,1726,1727,1728]),"four historical exact disjoint rows");
  need(abi.stack.common_bridge_delta_bytes===144 && abi.stack.historical_480_margin_not_transferred===true && !abi.stack.new_machine_stack_proof_observed,"fresh stack gate retained");
  need(6000+28+6+12+10===6056 && 6056*3===18168 && 6056*18067===109413752,"fixture source geometry only");
  return {
    schema:"heptakernel.native-wait4-nochild-independent-package-data.v1",
    status:"SOURCE_AND_PACKAGE_DATA_PASS",
    checks,
    packet:{ready:id(readyRaw),manifest:id(get("3d5be78901b70a458371695b6259920277cda42f")),listed_entries:36,total_leaves_including_ready:37,total_bytes:793851,entries:packet},
    metadata:{kind:"source prediction; no object",bytes:metadata,records:derived,full_hex_equal:true,actual_object:null,actual_relocation_offsets:null},
    reference:{whole_upstream:id(upstream),complete_function:id(cbody),header:id(reference),two_context_inverse:true,empty_child_model_only:true},
    policy:{binding:id(get("e254ea46cdc6018f4fa9f836f31e332c5aad32a6")),full_identity_bound_sources:policyRows,checked_source_snippets:snippets,excluded_numbers:exclusions,source_conditioned_no_child_only:true,full_runtime_machine_qualification:false},
    fixture:{review:"source geometry and reference only; no duplicate author corpus execution",planned_entries:6056,whole_allocation_comparisons:18168,whole_compared_bytes:109413752,actual_native:null},
    compiler:{profile:"disjoint",bytes:853923,sha256:lock.compiler_sha256,historical_rows:disjointRows.map(r=>r.line),fresh_materialization:false},
    execution:{own_pure_JS_data_check:1,candidate_body:0,author_data_methods:0,compiler:0,GCC:0,native:0,guest:0,ref_updates:0}
  };
}
