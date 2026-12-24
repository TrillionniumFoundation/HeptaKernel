#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Stack-qualified top-level opt-in owner preparation/validation; no live activation."""
from __future__ import annotations
import argparse,ctypes as C,hashlib,json,os,pathlib,random,re,shutil,struct,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import test_default_task_domain_vm_transition as baseline
import default_task_domain_vm_transition_cases as transition_cases
import default_task_domain_vm_transition_oracle as transition_model
import default_task_domain_vm_request_oracle as request_model
import default_task_domain_vm_state_cases as state_cases
import default_task_domain_vm_state_oracle as state_model

HIA=ROOT/"src/linux_x86_anon_owner_mmap_v2.hepta"
VMA=ROOT/"src/linux_x86_vma_flags_v1.hepta"
LOCK=ROOT/"compatibility/native-linux-x86-anon-owner-mmap-v2-graph-lock.json"
P=524288; B=1048576; C_BYTES=122880; R=127872; W=1700840
STAGE_AT=P; REQ_AT=P+B; POLICY_IN=REQ_AT+R; POLICY_OUT=POLICY_IN+72
assert POLICY_OUT+32==W
MASK=(1<<64)-1;EINVAL=MASK-21;EOPNOTSUPP=MASK-94;EIO=MASK-4
EXPORT="native_linux_x86_anon_owner_mmap_prepare_v1"
IMPORTS=["native_default_task_domain_vm_state_check","native_default_task_domain_vm_request_prepare","native_linux_x86_anon_mmap_vma_plan_v1","native_default_task_domain_vm_transition_prepare","native_default_task_domain_vm_transition_validate"]
VMA_EXPORTS=["native_linux_x86_calc_vm_prot_bits_v1","native_linux_x86_calc_vm_flag_bits_v1","native_linux_x86_arch_validate_prot_v1","native_linux_x86_override_mprotect_pkey_v1","native_linux_x86_mdwe_deny_v1","native_linux_x86_mm_pkey_is_allocated_v1","native_linux_x86_mprotect_vma_plan_v1","native_linux_x86_anon_mmap_vma_plan_v1"]
COMPILER="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
CORE="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
VIEWS="58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
def sha(b):return hashlib.sha256(b).hexdigest()
def gitblob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def word(raw,offset):return struct.unpack_from("<Q",raw,offset)[0]
def setword(raw,offset,value):
    b=bytearray(raw);struct.pack_into("<Q",b,offset,value);return bytes(b)
def run(args,**kwargs):
    p=subprocess.run([str(x) for x in args],capture_output=True,**kwargs)
    if p.returncode:raise RuntimeError((pathlib.Path(str(args[0])).name,p.returncode,p.stderr.decode(errors="replace")[:4000]))
    return p.stdout
def locked():
    lock=json.loads(LOCK.read_text())
    for row in lock["files"]:
        raw=(ROOT/row["path"]).read_bytes();assert (len(raw),sha(raw),gitblob(raw))==(row["bytes"],row["sha256"],row["git_blob"]),row["path"]
    assert lock["owner_object_sha256"]==baseline.object_pins()
    return lock
def guard(raw,align,fill):
    prefix=bytes([fill])*(64+align);suffix=bytes([fill^0xff])*64
    b=C.create_string_buffer(prefix+raw+suffix,len(prefix)+len(raw)+len(suffix));addr=C.addressof(b)+len(prefix);assert addr%8==align
    return b,addr,prefix,suffix
def after_guard(b,p,s):raw=bytes(b);assert raw.startswith(p) and raw.endswith(s);return raw[len(p):-len(s)]
def bind_three(lib,name):
    fn=getattr(lib,name);fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint64;return fn
def invoke_three(fn,a,b,c,align,lengths=None):
    roots=[guard(x,(align+i*3)%8,0x52+i*17) for i,x in enumerate([a,b,c])]
    lengths=lengths or [len(a),len(b),len(c)]
    args=[z for root,n in zip(roots,lengths) for z in [root[1],n]]
    status=fn(*args);after=[after_guard(root[0],root[2],root[3]) for root in roots]
    assert after[0]==a and after[1]==b
    return status,after[2]
def invoke_state(fn,env,current):
    config=C.create_string_buffer(env[:64],64);ctx=C.create_string_buffer(current,len(current))
    status=fn(config,64,ctx,len(current));assert bytes(config)==env[:64] and bytes(ctx)==current
    return status
def compile_obj(compiler,source,out,name):
    p=out/(name+".o");p.write_bytes(run([compiler],input=source,env={"PATH":""}));return p
def original_report(args,out):
    native=baseline.native
    if args.reference:
        report=json.loads(args.reference.resolve().read_bytes());native.verify(report)
    else:
        report=native.build(out/"original-reference",core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_dir,views_compiler_dir=args.views_dir)
        native.verify(report)
    assert report["status"]=="COMPILED"
    paths=[pathlib.Path(report[role]["path"]) for role in native.LINK_ORDER]
    pins=baseline.object_pins()
    for role,path in zip(native.LINK_ORDER,paths):assert sha(path.read_bytes())==pins[role]
    assert report["native_object_count"]==8 and report["preserved_original_objects"]==7
    return report,paths
def stack_analysis(native,library,names):
    parsed=native.elf(library.read_bytes());section=parsed["sections"][".text"]
    syms={name:r["value"] for name,r in parsed["symbols"].items()}
    policy=native.stack.load_policy();assert (policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096)
    decoder=pathlib.Path(shutil.which("objdump")).resolve()
    decoded=native.stack.decode(section["data"],section["address"],decoder)
    result={}
    for name in names:
        try:
            analyzer=native.stack.Analyzer(decoded,[(section["address"],section["address"]+section["size"])],syms,-1,65536)
            bound=analyzer.function(syms[name]);assert bound["return_sites"]>0 and not analyzer.handoff_sites
            complete=bound["bytes"]+8;required=3*complete+4096
            result[name]={"complete_graph_analyzed":True,"complete_stack_bytes":complete,"required_stack_bytes":required,"policy_passed":required<=65536}
        except Exception as error:
            result[name]={"complete_graph_analyzed":False,"error_type":type(error).__name__,"policy_passed":False}
    return result

NEW=["native_linux_x86_anon_owner_mmap_prepare_v2","native_linux_x86_anon_owner_mmap_validate_v2"]
OLD=["native_default_task_domain_vm_transition_prepare","native_default_task_domain_vm_transition_validate"]
FIX=ROOT/"tests/fixtures/linux_x86_anon_owner_mmap_v2"
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--core-compiler",type=pathlib.Path,required=True)
    p.add_argument("--disjoint-dir",type=pathlib.Path,required=True)
    p.add_argument("--views-dir",type=pathlib.Path,required=True)
    p.add_argument("--reference",type=pathlib.Path)
    p.add_argument("--output",type=pathlib.Path,required=True)
    a=p.parse_args()
    assert os.uname().machine=="x86_64";a.core_compiler=a.core_compiler.resolve();a.disjoint_dir=a.disjoint_dir.resolve();a.views_dir=a.views_dir.resolve()
    compiler=a.disjoint_dir/"compiler-rebuilt-2"
    assert sha(compiler.read_bytes())==COMPILER and sha(a.core_compiler.read_bytes())==CORE and sha((a.views_dir/"compiler-rebuilt-2").read_bytes())==VIEWS
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    lock=locked();baseline.verify_model_inputs()
    run([sys.executable,"-I","-B",ROOT/"tools/author_linux_x86_anon_owner_mmap_v2.py","--check",HIA])
    report,old_paths=original_report(a,out);native=baseline.native
    source=HIA.read_bytes();candidate=compile_obj(compiler,source,out,"candidate-a");candidate2=compile_obj(compiler,source,out,"candidate-b");assert candidate.read_bytes()==candidate2.read_bytes()
    provider_source=VMA.read_bytes();assert sha(provider_source)=="8fa915c17162d1295723b4548ecd2d4f92f65455619e5b96d00324ab02f5da1d"
    vma=compile_obj(compiler,provider_source,out,"vma-provider");assert sha(vma.read_bytes())=="c6deda0072e5b4f5bb709bfae56637d15f8fd3fbb90a6441bb3601c28b43df29"
    imports=sorted(set(native.IMPORTS)|{"native_linux_x86_anon_mmap_vma_plan_v1"})
    syms=run(["readelf","-Ws",candidate]).decode().splitlines()
    assert sorted(x.split()[-1] for x in syms if " GLOBAL " in x and " FUNC " in x and " UND " not in x)==sorted(NEW)
    assert sorted(x.split()[-1] for x in syms if " GLOBAL " in x and " UND " in x)==imports
    reloc=[x for x in run(["readelf","-Wr",candidate]).decode().splitlines() if "R_X86_64_" in x]
    assert len(reloc)==8 and all("R_X86_64_PLT32" in x and x.endswith(" - 4") for x in reloc)
    assert sorted(x.split()[-3] for x in reloc)==sorted([*native.ROLE_IMPORT_SITES["caller"],"native_linux_x86_anon_mmap_vma_plan_v1"])
    paths=[candidate,vma,*old_paths[1:]];hashes=[sha(x.read_bytes()) for x in paths]
    gate_dir=out/"new-original-gate";gate_dir.mkdir()
    expected_exports=[*NEW,*VMA_EXPORTS,*[x for x in native.EXPORTS if x not in OLD]]
    with native.unified.sealed_objects(paths,hashes) as snap:
        gate_library,gate,gate_receipt=native.unified.load_unified_gate(gate_dir,a.core_compiler)
        assert (gate_receipt["object_capacity"],gate_receipt["output_bytes"])==(24,256)
        payload=native.unified.bundle(snap["payloads"])
        code,answer,workspace=native.unified.gate_call(gate,payload)
        (gate_dir/"gate-output.bin").write_bytes(answer)
        assert code==0 and answer[:8]==b"HIALVO01",(code,answer.hex())
        records=[r for path in snap["paths"] for r in native.abi_records(path)]
        relocations=sum(native.elf(raw)["sections"].get(".rela.text",dict(size=0))["size"]//24 for raw in snap["payloads"])
        assert struct.unpack_from("<3Q",answer,8)==(9,len(records),relocations)
        assert len(records)==35 and relocations==15 and all(r["contract"]==1 and r["register_words"]<=6 for r in records)
        order=list(struct.unpack_from("<9Q",answer,32));assert sorted(order)==list(range(9)) and answer[104:]==bytes(152)
        native.unified.verify_originals(paths,snap["payloads"])
        library=out/"checked-owner-v2.so"
        run(["ld","-shared","--no-undefined","-Bsymbolic","-z","noexecstack","-o",library,*snap["paths"]],pass_fds=snap["descriptors"])
    assert run(["nm","-u",library]).strip()==b"" and "(NEEDED)" not in run(["readelf","-Wd",library]).decode()
    linked=native.elf(library.read_bytes());assert ".rela.dyn" not in linked["sections"] and ".rela.plt" not in linked["sections"]
    assert {name for name,row in linked["symbols"].items() if row["info"]==18 and row["section"]==linked["sections"][".text"]["index"]}==set(expected_exports)
    stack=stack_analysis(native,library,expected_exports)
    (out/"stack-summary.json").write_text(json.dumps(stack,indent=2,sort_keys=True)+"\n")
    assert all(row["policy_passed"] for row in stack.values()),stack
    assert stack[NEW[0]]["complete_stack_bytes"]==20192 and stack[NEW[1]]["complete_stack_bytes"]==20224
    max_stack=max(row["required_stack_bytes"] for row in stack.values());assert max_stack==65104
    # Preserve and rerun the rejected graph alternatives: a real one-shot
    # nested caller and minimal validator wrapper cannot meet the same bound.
    negative_stack={}
    for name,fixture,entry,providers,expected in [
        ("one_shot","rejected-one-shot.hepta.txt","native_linux_x86_anon_owner_mmap_prepare_v1",[vma,*old_paths],75424),
        ("minimal","minimal-validate-probe.hepta.txt","native_owner_minimal_validate_probe",old_paths,67168)
    ]:
        obj=compile_obj(compiler,(FIX/fixture).read_bytes(),out,"stack-rejected-"+name)
        so=out/("stack-rejected-"+name+".so")
        run(["ld","-shared","--no-undefined","-Bsymbolic","-z","noexecstack","-o",so,obj,*providers])
        row=stack_analysis(native,so,[entry])[entry];assert row["complete_graph_analyzed"] and not row["policy_passed"] and row["required_stack_bytes"]==expected,row
        negative_stack[name]=dict(row,source_sha256=sha((FIX/fixture).read_bytes()),object_sha256=sha(obj.read_bytes()))
    origlib=out/"original-direct.so";run(["ld","-shared","--no-undefined","-Bsymbolic","-z","noexecstack","-o",origlib,*old_paths])
    original=C.CDLL(str(origlib));new=C.CDLL(str(library))
    init=bind_three(original,"native_default_task_domain_vm_state_init")
    prepare=bind_three(original,OLD[0]);validate=bind_three(original,OLD[1])
    candidate_prepare=bind_three(new,NEW[0]);candidate_validate=bind_three(new,NEW[1])
    fixtures=state_cases._fixtures(transition_cases.DEFAULT_SEED);actual_ready=[];cases=[]
    for i,fix in enumerate(fixtures):
        status,ctx=invoke_three(init,fix["config"],fix["paging"],fix["initial"],i%8);assert status==0 and ctx==fix["ready"]
        actual_ready.append(ctx)
        cases.append((f"fresh-native-init-{i}",transition_cases.envelope(fix["config"]),ctx))
    va=transition_model.request_model.ANONYMOUS_BASE
    for i,fix in enumerate(fixtures[:4]):
        for length in [0,1,4095,4096,4097,16*4096,64*4096,64*4096+1,MASK]:
            cases.append((f"length-{i}-{length}",transition_cases.envelope(fix["config"],length=length),actual_ready[i]))
        capacity=len(transition_cases.owner_cases._available(fix["domain"]))
        for pos in [(1,3,5,7),tuple(range(16)),tuple(range(64)),tuple(range(0,64,2))]:
            pos=pos[:capacity]
            cur=transition_cases._current(fix,pos,2)
            for pages in [1,2,8]:
                cases.append((f"fit-{i}-{len(pos)}-{pages}",transition_cases.envelope(fix["config"],length=pages*4096),cur))
        occupied=transition_cases._current(fix,(0,1,3,4)[:capacity],2)
        for prot in [0,1,2,3,4,7]:
            for npages in [0,1,4]:
                cases.append((f"existing-protect-{i}-{prot}-{npages}",transition_cases.envelope(fix["config"],number=10,address=va,length=npages*4096,protection=prot),occupied))
        for first,npages in [(0,1),(1,4),(3,2),(4,0)]:
            cases.append((f"existing-unmap-{i}-{first}-{npages}",transition_cases.envelope(fix["config"],number=11,address=va+first*4096,length=npages*4096),occupied))
    fix=fixtures[0];base=transition_cases.envelope(fix["config"]);current=actual_ready[0]
    for addr in [0,1,0x40000000,MASK]:
        for offset in [0,1,4096,MASK]:cases.append((f"address-offset-{addr}-{offset}",transition_cases.envelope(fix["config"],address=addr,offset=offset),current))
    for prot in [0,1,2,3,4,7,MASK]:
        for flags in [2,34,35,MASK]:cases.append((f"profile-{prot}-{flags}",transition_cases.envelope(fix["config"],length=0,protection=prot,flags=flags),current))
    for number in [0,0x100000009,MASK]:
        cases.append((f"number-{number}",transition_cases.envelope(fix["config"],number=number),current))
    for phase in [1,MASK]:cases.append((f"phase-{phase}",transition_cases.envelope(fix["config"],phase=phase),current))
    for generation in [2,MASK]:
        cur=transition_cases._current(fix,(),generation)
        for length in [0,4096]:cases.append((f"generation-{generation}-{length}",transition_cases.envelope(fix["config"],length=length),cur))
    for offset in [0,8,272,280,4096,8192]:
        bad=bytearray(current);bad[offset]^=1;cases.append((f"current-corrupt-{offset}",base,bytes(bad)))
    bad=bytearray(current);bad[0]^=1
    cases.append(("current-first",transition_cases.envelope(fix["config"],number=10,phase=1,protection=7),bytes(bad)))
    public_poison=bytes([0x66])*P;work_poison=bytes([0x3c])*P
    statuses={};linux_results={};map_proposals=0;return_only=0;existing_nonmmap=0;rejected=0;obligations=0;validated=0;distinct=set();transcript=hashlib.sha256()
    good_map=None
    for index,(name,env,cur) in enumerate(cases):
        distinct.add(sha(cur))
        old_status,old_prop=invoke_three(prepare,env,cur,public_poison,index%8)
        new_status,new_prop=invoke_three(candidate_prepare,env,cur,public_poison,index%8)
        model_status,roots,_=transition_model.predict("prepare",(env,cur,public_poison))
        assert old_status==new_status==model_status and old_prop==new_prop==roots[2],name
        if new_status:
            rejected+=1
        else:
            old_val,old_bundle=invoke_three(validate,env,cur,old_prop+work_poison,index%8)
            new_val,new_bundle=invoke_three(candidate_validate,env,cur,new_prop+work_poison,index%8)
            model_val,model_bundle,_=transition_model.predict("validate",(env,cur,new_prop+work_poison))
            assert old_val==new_val==model_val==0 and old_bundle==new_bundle==model_bundle[2],name
            assert new_bundle[:P]==new_prop and new_prop[521472:]==bytes(P-521472)
            transition_cases._assert_ready(new_prop,env,cur)
            inner=new_prop[256:128128];disposition=word(inner,16);result=word(inner,24);number=word(inner,56)
            linux_results[str(result)]=linux_results.get(str(result),0)+1
            if number==9 and disposition==2:
                map_proposals+=1;obligations+=word(new_prop,128)
                if good_map is None:good_map=(env,cur,new_prop)
            elif number==9:return_only+=1
            else:existing_nonmmap+=1
            validated+=1
        statuses[str(new_status)]=statuses.get(str(new_status),0)+1
        transcript.update(name.encode()+b"\0"+struct.pack("<Q",new_status)+hashlib.sha256(new_prop).digest())
    assert good_map is not None
    env,cur,proposal=good_map
    malformed=0
    for entry,fn,oldfn,size in [("prepare",candidate_prepare,prepare,P),("validate",candidate_validate,validate,B)]:
        payload=public_poison if entry=="prepare" else proposal+work_poison
        for axis,values in [(0,[0,127,129,MASK]),(1,[0,C_BYTES-1,C_BYTES+1,MASK]),(2,[0,size-1,size+1,MASK])]:
            for value in values:
                dims=[128,C_BYTES,size];dims[axis]=value
                first,after=invoke_three(fn,env,cur,payload,malformed%8,dims)
                original_first,original_after=invoke_three(oldfn,env,cur,payload,malformed%8,dims)
                assert first==original_first==EINVAL and after==original_after==payload
                malformed+=1
    validation_refusals=[]
    def refusal(label,e,c,b):
        ns,na=invoke_three(candidate_validate,e,c,b,0);os_,oa=invoke_three(validate,e,c,b,0)
        ms,ma,_=transition_model.predict("validate",(e,c,b))
        assert ns==os_==ms and na==oa==ma[2] and ns!=0 and na[:P]==b[:P],label
        validation_refusals.append({"case":label,"status":ns,"first_proposal_unchanged":True,"whole_bundle_unchanged":na==b})
    refusal("skip_prepare",env,cur,public_poison+work_poison)
    stale=bytearray(cur);stale[-1]^=1;refusal("stale_current_byte",env,bytes(stale),proposal+work_poison)
    stale_epoch=transition_cases._current(fix,(),2);refusal("stale_owner_epoch",env,stale_epoch,proposal+work_poison)
    wrong_env=setword(env,24,word(env,24)^4096);refusal("wrong_encoded_config_extent",wrong_env,cur,proposal+work_poison)
    wrong_request=setword(env,112,word(env,112)^1);refusal("changed_ignored_request_byte",wrong_request,cur,proposal+work_poison)
    for offset in [0,16,24,256,384,512,128128,251136,521472,P-1]:
        altered=bytearray(proposal);altered[offset]^=1;refusal(f"tamper_proposal_{offset}",env,cur,bytes(altered)+work_poison)
    # Same-epoch validation is deliberately idempotent in the original
    # value-snapshot protocol. Distinct ordinary buffer addresses with exact
    # same bytes are permitted, never represented as physical identity.
    replay=[]
    for _ in range(2):
        status,after=invoke_three(candidate_validate,bytes(bytearray(env)),bytes(bytearray(cur)),proposal+work_poison,0)
        assert status==0 and after[:P]==proposal
        replay.append(sha(after))
    assert replay[0]==replay[1]
    # Mutants prove the shallow profile gate actually runs and blocks
    # normalization mismatch. Mutated policy provider is a separate actual
    # native object, not a host assertion that bypasses the target.
    controls=[]
    mutants=[("required_flags",'required_flags:u64 = const() {"value":115}','required_flags:u64 = const() {"value":114}'),
             ("original_bounds","branch original_bounds number(p) no()","branch original_bounds no() number(p)")]
    for name,old,newtext in mutants:
        text=source.decode();assert text.count(old)==1
        mo=compile_obj(compiler,text.replace(old,newtext).encode(),out,"mutant-"+name)
        ml=out/("mutant-"+name+".so");run(["ld","-shared","--no-undefined","-Bsymbolic","-z","noexecstack","-o",ml,mo,vma,*old_paths[1:]])
        mlib=C.CDLL(str(ml));mfn=bind_three(mlib,NEW[0]);mval=bind_three(mlib,NEW[1])
        status,failed=invoke_three(mfn,env,cur,public_poison,0);assert status==EIO and failed[521472:]==bytes(P-521472),name
        valstatus,_=invoke_three(mval,env,cur,failed+work_poison,0);assert valstatus!=0
        controls.append(name)
    provider_text=provider_source.decode();old='maybits:u64 = const() {"value":112}';newtext='maybits:u64 = const() {"value":96}';assert provider_text.count(old)==1
    mo=compile_obj(compiler,provider_text.replace(old,newtext).encode(),out,"mutant-vma-provider")
    ml=out/"mutant-vma-provider.so";run(["ld","-shared","--no-undefined","-Bsymbolic","-z","noexecstack","-o",ml,candidate,mo,*old_paths[1:]])
    mlib=C.CDLL(str(ml));mfn=bind_three(mlib,NEW[0]);mval=bind_three(mlib,NEW[1])
    status,failed=invoke_three(mfn,env,cur,public_poison,0);assert status==EIO and failed[521472:]==bytes(P-521472)
    valstatus,_=invoke_three(mval,env,cur,failed+work_poison,0);assert valstatus!=0;controls.append("wrong_linked_vma_flags")
    receipt={"schema":"heptakernel.native-linux-x86-anon-owner-mmap-v2-test","status":"PASS","graph_lock_sha256":sha(LOCK.read_bytes()),"source_sha256":sha(source),"native_object_sha256":sha(candidate.read_bytes()),"native_object_bytes":candidate.stat().st_size,
      "cold_objects_identical":True,"compiler_sha256":COMPILER,"original_core_compiler_sha256":CORE,"original_views_compiler_sha256":VIEWS,"original_owner_build_status":report["status"],"original_owner_native_object_pins":baseline.object_pins(),"original_owner_reference_compiles":report["total_subject_object_compiles"],"original_owner_reference_native_gate_calls":report["original_native_gate_calls_with_subject_inputs"],"retained_unchanged_original_providers":7,"prior_vma_provider_sha256":sha(vma.read_bytes()),
      "new_graph_native_gate_status":code,"native_gate_profile":gate_receipt["profile"],"graph_objects":9,"graph_records":len(records),"graph_relocations":relocations,"graph_exports":len(expected_exports),"object_imports":imports,"linked_undefined_symbols":0,"linked_shared_library_needed":0,"stack_policy_bytes":65536,"all_export_stack_graphs_analyzed":len(stack),"maximum_required_stack_bytes":max_stack,"candidate_prepare_stack":stack[NEW[0]],"candidate_validate_stack":stack[NEW[1]],"stack_summary":stack,"rejected_stack_alternatives":negative_stack,
      "real_native_state_initializations":len(actual_ready),"actual_owner_prepare_cases":len(cases),"distinct_current_snapshots":len(distinct),"complete_proposal_native_and_model_compares":len(cases),"validated_complete_proposals":validated,"native_normalized_mapping_proposals":map_proposals,"original_mmap_return_only_proposals":return_only,"unchanged_existing_nonmmap_proposals":existing_nonmmap,"prepare_refusals_original_private_bytes_equal":rejected,"private_pmm_zero_obligations":obligations,"prepare_status_counts":statuses,"linux_result_counts":linux_results,"malformed_extent_unchanged":malformed,"validation_refusals":validation_refusals,"same_epoch_readonly_validation_repeat_identical":True,"different_buffer_address_same_bytes_allowed_value_contract":True,"executed_negative_controls":controls,"full_current_and_envelope_unchanged_all_calls":True,"no_public_or_live_publish_export":True,"comparison_digest":transcript.hexdigest(),"scope":"opt-in original-top-level native ordinary allocated owner workspace; exact original private prepare/validate model and byte results; phase-specific sampled flag-profile gate; no physical zero/publish/TLB/CPL3 syscall, no live commit or widened Linux VMA/COW owner, no raw-pointer-identity or same-epoch read-only replay prevention claim"}
    (out/"receipt.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n");print(json.dumps({k:v for k,v in receipt.items() if k!="stack_summary"},sort_keys=True))
if __name__=="__main__":main()
