#!/usr/bin/env python3
"""Execute only five admitted ordinary entries of the original 21-object image."""
from pathlib import Path
import ast,collections,ctypes as C,fcntl,gzip,hashlib,json,mmap,os,platform,resource,signal,stat,struct,sys,time,traceback
BASE=Path("/home/qq/heptakernel-a10c-exec21-ordinary-native-v1")
OUT=BASE/"native-v1"
ORACLE=BASE/"oracle-v1"
NAMES=("raw","context","workspace")
SIZES=(160,122880,522800)
PACKET_AT,PACKET_BYTES=132096,390704
U64=(1<<64)-1
ENTRIES={
 "prepare":"native_disk_init_exec_commit_prepare_compact_v1",
 "reserve":"native_disk_init_exec_frame_reserve_v1",
 "bind":"native_disk_init_exec_frame_bind_v1",
 "abort":"native_disk_init_exec_path_reserve_abort_v1",
 "handoff":"native_disk_init_exec_frame_handoff_v1"}
PINS={
 "inputs/custody.json":(334426,"fedd8345dabb38690d7514c089d98d16490bd878f88ff54f102af1b2c9bd84cb"),
 "preflight-v1/report.json":(131342,"ad2c1dc8455e67cacab77493c0b79d6389510886d50e1bfb6326bb5723614a96"),
 "oracle-v1/report.json":(187062,"f592e08d717448f8b050ef15338e24f83d059b0b65ac9411efbf1d3202198823"),
 "harness/schedule-v1.json":(12939,"9f74592cecda7e81618d062936351e31f94624677bce7357b7bae51b3dae50d3"),
 "inputs/exec-path-reserve-real.so":(699480,"dc9cc4de0ff0644b5d0e3b816bc1c23b740e2a327181b3490cb1777f8554c583"),
 "source/tests/hia_link_scalar_support.py":(10416,"a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7"),
 "source/tests/hia_link_views_support.py":(10537,"cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455"),
 "inputs/owner-native-consumer.original.py":(30962,"425493de222a2ab46078cda31d979750b591f63f57a4785f77b6e59e313ca995")}
def require(value,message):
    if not value:raise ValueError(message)
def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(v):return (json.dumps(v,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()
def save(p,v):
    temporary=p.with_name(p.name+".pending")
    temporary.write_bytes(encoded(v));os.replace(temporary,p)
def word(b,at=0):return struct.unpack_from("<Q",b,at)[0]
def put(b,at,v):struct.pack_into("<Q",b,at,v)
def checked(p,pin):
    p=Path(p)
    require(p==p.resolve(strict=True),"Noncanonical input: "+str(p))
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW),"rb") as f:
        a=os.fstat(f.fileno());b=f.read();z=os.fstat(f.fileno())
    require(stat.S_ISREG(a.st_mode) and
        (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
        (z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns),"Input changed: "+str(p))
    require((len(b),sha(b))==tuple(pin),"Input identity mismatch: "+str(p))
    return b
def extract(rel,name,scope):
    raw=checked(BASE/rel,PINS[rel])
    tree=ast.parse(raw,str(BASE/rel))
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name==name]
    require(len(nodes)==1,"Missing extracted original definition")
    module=ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[]))
    exec(compile(module,str(BASE/rel),"exec"),scope)
    return scope[name]
def load_expected(refs):
    values={}
    for name in NAMES:
        ref=refs[name];p=Path(ref["path"])
        require(not p.is_absolute() and ".." not in p.parts and p.parts[0]=="payloads","Unsafe oracle payload")
        b=gzip.decompress((ORACLE/p).read_bytes())
        require((len(b),sha(b))==(ref["bytes"],ref["sha256"]),"Oracle payload identity")
        values[name]=b
    return values
def store(raw):
    raw=bytes(raw);digest=sha(raw);p=OUT/"observed-payloads"/(digest+".bin.gz")
    if not p.exists():p.write_bytes(gzip.compress(raw,mtime=0))
    return dict(bytes=len(raw),sha256=digest,path=str(p.relative_to(OUT)))
def observe(views):
    values={};record={}
    for name,v in zip(NAMES,views):
        b=C.string_at(v.address,v.length)
        whole=v.mapping[v.prefix:v.prefix+v.accessible_size]
        expected=bytearray(v.initial);expected[v.offset:v.offset+v.length]=b
        values[name]=b
        record[name]=dict(payload=store(b),complete_accessible_mapping=store(whole),
            logical_bytes=v.length,mapped_bytes=v.accessible_size,
            canaries_unchanged=whole==bytes(expected),logical_end_has_prot_none_page=v.guard_end)
    return values,record
def guard_check(record):
    require(all(r["canaries_unchanged"] for r in record.values()),"Owned mapping canary changed")
def protect(v,protection):
    require(v.system.mprotect(v.accessible_base,v.accessible_size,protection)==0,"mprotect failed")
def readable(views):
    for name,v in zip(NAMES,views):protect(v,mmap.PROT_READ if name=="raw" else mmap.PROT_READ|mmap.PROT_WRITE)
def permit_write(v,offset,length):
    require(0<=offset and 0<length and offset+length<=v.length,"Writable subview is not owned")
    start=(v.address+offset)//mmap.PAGESIZE*mmap.PAGESIZE
    end=(v.address+offset+length+mmap.PAGESIZE-1)//mmap.PAGESIZE*mmap.PAGESIZE
    require(v.accessible_base<=start<end<=v.accessible_base+v.accessible_size,"Writable page span escapes owned mapping")
    require(v.system.mprotect(start,end-start,mmap.PROT_READ|mmap.PROT_WRITE)==0,"Writable mprotect failed")
    return dict(logical_offset=offset,logical_bytes=length,page_start=start,page_bytes=end-start)
def permissions(views,operation,shape):
    if shape:
        for v in views:protect(v,0)
        return dict(all_payload_mappings_prot_none=True,writable_subviews=[])
    for v in views:protect(v,mmap.PROT_READ)
    writable=[]
    spans={"prepare":[(2,PACKET_AT,PACKET_BYTES)],
        "reserve":[(1,4096,4096),(2,0,20480)],
        "bind":[(2,0,57344)],
        "abort":[(1,4096,4096),(2,0,SIZES[2])],
        "handoff":[(2,0,20480)]}[operation]
    for root,offset,length in spans:
        writable.append(dict(root=NAMES[root],**permit_write(views[root],offset,length)))
    return dict(all_payload_mappings_prot_none=False,otherwise_readonly=True,
        writable_subviews=writable,page_granularity=mmap.PAGESIZE)
def arguments(views,step,ps,rs):
    raw,context,work=views;operation=step["operation"];shape="lengths" in step
    if operation=="prepare":
        spans=[(raw,0,160),(context,0,122880),(work,PACKET_AT,PACKET_BYTES)]
    elif operation in ("reserve","handoff"):
        spans=[(context,40960,12288),(context,4096,4096),(work,0,20480)]
    elif operation=="bind":
        spans=[(work,PACKET_AT,PACKET_BYTES),(work,0,57344)]
    elif operation=="abort":
        spans=[(context,0,122880),(work,0,SIZES[2])]
    else:raise ValueError("Unadmitted entry")
    addresses=[]
    for v,offset,length in spans:
        require(0<=offset and offset+length<=v.length,"Subview not owned")
        addresses.append((v.address+offset,v.address+offset+length))
    ordered=sorted(addresses)
    require(all(a[1]<=b[0] for a,b in zip(ordered,ordered[1:])),"Simultaneous entry views overlap")
    lengths=step.get("lengths",[n for _,_,n in spans])
    require(len(lengths)==len(spans),"Invalid declared ABI word count")
    args=[]
    if operation=="bind":
        require(shape or ps is not None and rs is not None,"Current actual native statuses required")
        args=[0 if ps is None else ps,0 if rs is None else rs]
    args.extend(v for (start,_),length in zip(addresses,lengths) for v in (start,length))
    return args,dict(physical_pointer_source="owned host mappings only",
        original_logical_spans=[list(x) for x in addresses],declared_lengths=lengths,
        current_actual_prepare_status=ps,current_actual_reserve_status=rs,
        diagnostic_unused_status_placeholder=operation=="bind" and (ps is None or rs is None))
def authority(work):return work[:256]+work[12288:20480]
def ownership(values):
    work=values["workspace"];context=values["context"]
    return dict(receipt_magic=word(work),phase=word(work,96),
        authoritative_sha256=sha(authority(work)),official_sha256=sha(context[4096:8192]),
        before_snapshot_sha256=sha(work[12288:16384]),after_snapshot_sha256=sha(work[16384:20480]),
        frame_values=[word(work,128+8*i) for i in range(6)],
        arena_values=[word(work,176+8*i) for i in range(6)],
        frame_values_are_data_only=True,
        ready_words={str(at):word(work,at) for at in (123040,131912,20480,PACKET_AT)})

def bound_model(work):
    packet=work[PACKET_AT:]
    out=bytearray(work[:57344]);out[20480:]=bytes(36864)
    sources=(74784,49536,53632,57728,61824,65920)
    for i,source in enumerate(sources):
        out[24576+4096*i:24576+4096*(i+1)]=packet[source:source+4096]
        struct.pack_into("<4Q",out,20736+32*i,i,word(work,128+8*i),source,24576+4096*i)
    out[49152:53248]=work[12288:16384]
    out[53248:57344]=work[16384:20480]
    fixed={8:1,16:57344,24:390704,32:20480,40:36864,48:6,56:4096,64:1,72:0,80:0,
        168:20736,176:24576,184:49152,192:53248,200:12288,208:16384,216:0,224:1,232:0,240:0,248:0}
    for at,value in fixed.items():put(out,20480+at,value)
    for at,source in ((88,32),(96,40),(104,48),(112,56)):put(out,20480+at,word(work,source))
    for at,source in ((120,48),(128,56),(136,64),(144,72),(152,80),(160,88)):put(out,20480+at,word(packet,source))
    put(out,20480,int.from_bytes(b"HKXFB001","little"))
    return bytes(out)
def semantic(operation,status,before,after,step,allocation_model,pmm_case):
    b,w=before["workspace"],after["workspace"]
    bc,ac=before["context"],after["context"]
    require(after["raw"]==before["raw"],"Read-only raw frame changed")
    require(ac[:4096]==bc[:4096] and ac[8192:]==bc[8192:],"Context outside official PMM changed")
    if "lengths" in step:
        require(status==(-22&U64) and after==before,"Shape refusal touched payload or returned wrong status")
        return dict(kind="protected_shape_refusal",full_payloads_unchanged=True,
            all_payload_mappings_prot_none_during_call=True)
    if operation=="prepare":
        require(ac==bc and w[:PACKET_AT]==b[:PACKET_AT],"Prepare changed outside private packet")
        if status==0:
            p=w[PACKET_AT:]
            require(word(p)==0x3130504358454b48,"Prepared packet READY missing")
            require(p[144320:267200]==bc and p[390080:390240]==before["raw"],"Prepared original context/raw snapshots differ")
        return dict(kind="prepare_success" if status==0 else "prepare_refusal",
            original_fixture_full_packet_comparison=True,
            complete_original_context_and_raw_snapshot_checked=status==0,
            privileged_pathname_entry_used=False)
    if operation=="reserve":
        if status==0:
            expected,receipt,model=allocation_model(bc[40960:53248],bc[4096:8192])
            require(ac[4096:8192]==expected and w[:256]==receipt,"Independent allocation/receipt mismatch")
            require(w[12288:16384]==bc[4096:8192] and w[16384:20480]==expected,"Reservation snapshots mismatch")
            prior_match=False
            if pmm_case is not None:
                folder=BASE/"inputs/owner-fixtures"/("call-%04d"%pmm_case)
                require(w[:20480]==(folder/"work.native-after").read_bytes() and
                    ac[4096:8192]==(folder/"metadata.native-after").read_bytes(),"Prior real owner fixture comparison failed")
                prior_match=True
            return dict(kind="reserve_success",independent_set_model=model,
                complete_receipt_and_allocator_match=True,complete_snapshots_match=True,
                same_qualified_native_owner_poststate=prior_match,lease_is_actual_same_allocation=True)
        require(ac[4096:8192]==bc[4096:8192],"Reserve refusal changed official allocator")
        if status==(-16&U64):
            require(w==b,"Busy reserve changed workspace")
            return dict(kind="reserve_refusal",official_unchanged=True,authoritative_lease_preserved=True)
        require(w[:256]==b[:256]==bytes(256),"Reserve refusal published a lease")
        return dict(kind="reserve_refusal",official_unchanged=True,no_authoritative_lease_published=True,
            scratch_snapshots_may_change=True)
    if operation=="bind":
        require(ac==bc and w[:20480]==b[:20480] and w[PACKET_AT:]==b[PACKET_AT:],"Binder changed authority, packet or official context")
        if status==0:
            require(w[:57344]==bound_model(b),"Independent complete binding-copy specification mismatch")
            return dict(kind="bind_success",complete_private_binding_matches=True,
                six_complete_pages_and_records_checked=True,authority_and_packet_preserved=True,
                physical_frame_accesses=0)
        require(w[20480:57344]==bytes(36864),"Binding refusal did not clear complete output")
        return dict(kind="bind_refusal",whole_binding_output_cleared=True,authoritative_lease_preserved=True)
    if operation=="abort":
        if status==0:
            require(ac[4096:8192]==b[12288:16384] and w[:256]==bytes(256),"Abort failed exact official rollback/lease clear")
            require(all(word(w,at)==0 for at in (123040,131912,20480,PACKET_AT)),"Abort failed READY invalidation")
            require(struct.unpack_from("<8Q",w,57344)==
                (int.from_bytes(b"HKXTC001","little"),1,8,U64,U64,U64,0,0),"Abort control report differs")
            return dict(kind="abort_success",official_exact_before_restored=True,
                complete_receipt_cleared=True,four_ready_words_invalidated=True,control_report_checked=True)
        require(ac==bc and authority(w)==authority(b),"Abort refusal changed official allocator or authority")
        return dict(kind="abort_refusal",official_unchanged=True,authoritative_lease_preserved=True)
    if operation=="handoff":
        expected=bytearray(b);put(expected,96,2)
        require(status==0 and ac==bc and w==bytes(expected),"Handoff changed more than phase")
        return dict(kind="handoff_success",only_authoritative_phase_changed=True,
            actual_hardware_handoff=False,official_unchanged=True)
    raise ValueError("Unknown semantic operation")

OUT.mkdir(mode=0o700,exist_ok=False)
(OUT/"observed-payloads").mkdir();(OUT/"trajectories").mkdir()
report=dict(schema="heptakernel.exec21-ordinary-native.v1",status="FAIL",
    native_calls_attempted=0,native_calls_returned=0,native_calls_passed=0,
    native_return_count_known=True,pending_native_call=None,
    protected_shape_calls_passed=0,generated_library_loads=0,
    native_export_counts={name:0 for name in ENTRIES.values()},trajectories=[],
    compiler_invocations=0,decoder_invocations=0,numerical_stack_analysis_invocations=0,
    guest_executions=0,physical_frame_accesses=0,live_official_pmm_accesses=0,
    original_sources_or_reports_modified=False,default_runtime_adopted=False,
    full_linux_acceptance="HOLD",privileged_pathname_entry_executed=False,
    synthetic_pathname_execution_credit=False,eight_frame_implementation_used=False,
    native_internal_provider_call_count=None,internal_ready_write_order_dynamically_observed=False,
    native_internal_control_flow_trace_captured=False,
    generated_code_boundary="five ordinary owned-buffer exported entries of the fixed original 21-object image")
blocked=[];fd=None
save(OUT/"report.json",report)
try:
    require(not sys.flags.optimize and __debug__,"Assertions required")
    require(sys.platform=="linux" and platform.machine()=="x86_64" and
        sys.byteorder=="little" and C.sizeof(C.c_void_p)==8,"Linux x86-64 host required")
    require(signal.getsignal(signal.SIGSEGV)==signal.SIG_DFL and
        signal.getsignal(signal.SIGBUS)==signal.SIG_DFL,"Unexpected fault handlers")
    old_stack=resource.getrlimit(resource.RLIMIT_STACK)
    target=8*1024*1024
    require(old_stack[1]==resource.RLIM_INFINITY or old_stack[1]>=target,"Insufficient host FFI stack limit")
    resource.setrlimit(resource.RLIMIT_STACK,(target,old_stack[1]))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    report["host_stack"]=dict(previous=list(old_stack),current=list(resource.getrlimit(resource.RLIMIT_STACK)),
        purpose="host Python/FFI consumer scope only; not a new kernel-stack proof")
    rawinputs={name:checked(BASE/name,pin) for name,pin in PINS.items()}
    custody=json.loads(rawinputs["inputs/custody.json"])
    preflight=json.loads(rawinputs["preflight-v1/report.json"])
    oracle=json.loads(rawinputs["oracle-v1/report.json"])
    schedule=json.loads(rawinputs["harness/schedule-v1.json"])
    require(preflight["status"]=="ORDINARY_PREFLIGHT_PASS" and oracle["status"]=="ORACLE_PASS","Required prior gates not qualified")
    require(set(preflight["selected_entries"])==set(ENTRIES.values()),"Ordinary entry set differs")
    require((oracle["calls"],oracle["source_interpreted_calls"],oracle["prepare_model_calls"],oracle["native_subject_calls"])==(66,45,14,0),"Pure oracle counts differ")
    require((schedule["native_call_count"],schedule["trajectory_count"],schedule["shape_call_count"])==(66,12,7),"Schedule count differs")
    report["prior_source_models"]=dict(source_interpreted_calls=45,prepare_model_calls=14,
        exact_shape_contract_controls=7,native_subject_calls=0,not_added_to_native_counts=True)
    report["inputs"]={name:dict(bytes=pin[0],sha256=pin[1]) for name,pin in PINS.items()}
    report["selected_entry_contracts"]=preflight["selected_entries"]
    elf=extract("source/tests/hia_link_scalar_support.py","elf",dict(struct=struct))
    GuardedView=extract("source/tests/hia_link_views_support.py","GuardedView",dict(C=C,mmap=mmap,sha=sha))
    allocation_model=extract("inputs/owner-native-consumer.original.py","allocation_model",
        dict(struct=struct,word=word,put=put,require=require,LOW=0xc01000,HIGH=0x4000000))
    library_raw=rawinputs["inputs/exec-path-reserve-real.so"];parsed=elf(library_raw)
    require(struct.unpack_from("<HH",library_raw,16)==(3,62),"Unexpected image kind")
    sections=parsed["sections"]
    for name in (".rela.dyn",".rela.plt",".init",".fini",".init_array",".fini_array",".preinit_array"):
        require(not sections.get(name,{}).get("size"),"Unexpected runtime dependency/initializer: "+name)
    require(sections[".hia.abi"]["size"]>0 and sections[".hia.uabi"]["size"]>0,"Missing complete mixed ABI metadata")
    dynamic=sections.get(".dynamic",{}).get("data",b"")
    require(len(dynamic)%16==0,"Malformed dynamic table")
    for at in range(0,len(dynamic),16):
        tag,value=struct.unpack_from("<QQ",dynamic,at)
        require(tag not in (1,12,13,25,26,32) or value==0,"Unexpected dynamic dependency/initializer")
    text_section=sections[".text"]
    require((text_section["size"],sha(text_section["data"]))==
        (670399,"041232f72ffa9c691616caf433e9294868c50cab536cdc45726ed7758843f218"),"Complete image text mismatch")
    allowed_library=None
    def audit(event,args):
        reason=None
        if event in ("subprocess.Popen","os.system","os.posix_spawn") or event.startswith("socket."):reason="external execution/network"
        elif event=="ctypes.dlopen" and args[0] not in (None,allowed_library):reason="unadmitted library"
        elif event=="ctypes.dlsym" and args[1] not in set(ENTRIES.values())|{"mprotect"}:reason="unadmitted export"
        elif event=="open" and not isinstance(args[0],int):
            flags=args[2]
            if flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):
                if not Path(args[0]).resolve().is_relative_to(OUT):reason="write outside native output"
        if reason:
            blocked.append(dict(event=event,reason=reason))
            raise RuntimeError("Native consumer blocked "+reason)
    sys.addaudithook(audit)
    fd=os.memfd_create("heptakernel-exec21-ordinary-native-v1",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    position=0
    while position<len(library_raw):
        count=os.write(fd,library_raw[position:]);require(count>0,"Short image write");position+=count
    seals=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE
    require(seals==15,"Unexpected Linux seal mask")
    fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals)
    require(fcntl.fcntl(fd,fcntl.F_GET_SEALS)==15 and os.pread(fd,len(library_raw),0)==library_raw,"Sealed image mismatch")
    allowed_library="/proc/self/fd/"+str(fd)
    library=C.CDLL(allowed_library,mode=os.RTLD_LOCAL|os.RTLD_NOW)
    report["generated_library_loads"]+=1
    functions={};biases=set();export_addresses={}
    for operation,name in ENTRIES.items():
        function=getattr(library,name);address=C.cast(function,C.c_void_p).value
        symbol=parsed["symbols"][name]
        require(address and symbol["info"]&15==2,"Invalid function export")
        biases.add(address-symbol["value"])
        function.argtypes=([C.c_void_p,C.c_uint64]*2 if operation=="abort" else
            [C.c_uint64,C.c_uint64,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64] if operation=="bind" else
            [C.c_void_p,C.c_uint64]*3)
        function.restype=C.c_uint64;functions[operation]=function
        export_addresses[name]=dict(loaded_address=address,elf_value=symbol["value"])
    require(len(biases)==1,"Inconsistent native load bias")
    bias=biases.pop()
    def text_matches():return C.string_at(bias+text_section["address"],text_section["size"])==text_section["data"]
    require(text_matches(),"Loaded complete text differs")
    report["native_image"]=dict(seal_mask=15,loaded_exports=export_addresses,
        complete_sealed_file_sha256=sha(library_raw),complete_text_sha256=sha(text_section["data"]),
        complete_loaded_text_before_matches=True)
    save(OUT/"report.json",report)

    require(len(oracle["trajectories"])==len(schedule["trajectories"])==12,"Trajectory closure differs")
    for ti,(expected_case,declaration) in enumerate(zip(oracle["trajectories"],schedule["trajectories"])):
        require(expected_case["name"]==declaration["name"] and expected_case["status"]=="PASS","Trajectory identity/status mismatch")
        require(len(expected_case["steps"])==len(declaration["steps"]),"Trajectory step count mismatch")
        initial=load_expected(expected_case["initial"])
        require(tuple(len(initial[n]) for n in NAMES)==SIZES and initial["workspace"][:256]==bytes(256),"Initial fixture has shape error or active lease")
        case_path=OUT/"trajectories"/("%02d.json"%ti)
        case=dict(index=ti,name=declaration["name"],status="RUNNING",
            pmm_case=declaration["pmm_case"],fixture_origin=expected_case["fixture_origin"],
            initial_source_refs=expected_case["initial"],steps=[],owned_lease_copied_from_active_lease=False)
        report["trajectories"].append(case)
        views=[]
        try:
            for index,name in enumerate(NAMES):
                views.append(GuardedView(initial[name],readonly=name=="raw",salt=(0xa5+index*11)&255,guard_end=True))
            regions=sorted((v.base,v.base+len(v.mapping)) for v in views)
            require(all(a[1]<=b[0] for a,b in zip(regions,regions[1:])),"Owned root mappings overlap")
            root_addresses=tuple(v.address for v in views)
            case["roots"]={name:dict(loaded_address=v.address,logical_bytes=v.length,
                mapping_start=v.base,mapping_bytes=len(v.mapping),accessible_start=v.accessible_base,
                accessible_bytes=v.accessible_size,logical_end_has_prot_none_page=True)
                for name,v in zip(NAMES,views)}
            case["same_allocation_authority"]=dict(lease_address=views[2].address,lease_bytes=20480,
                packet_address=views[2].address+PACKET_AT,packet_bytes=PACKET_BYTES,
                addresses_retained_for_entire_trajectory=True)
            ps=rs=None
            for si,(expected,step) in enumerate(zip(expected_case["steps"],declaration["steps"])):
                require(expected["declaration"]==step,"Step declaration differs from fixed schedule")
                readable(views)
                before,before_record=observe(views)
                row=dict(index=si,declaration=step,status="RUNNING",before=before_record,
                    before_ownership=ownership(before),actual_return_observed=False)
                case["steps"].append(row);save(case_path,case);save(OUT/"report.json",report)
                guard_check(before_record)
                require(before==load_expected(expected["before"]),"Actual incoming complete state differs from source expectation")
                if step["kind"]=="data_control":
                    v=views[NAMES.index(step["root"])]
                    offset=step["offset"]
                    if step["mutation"]=="xor_byte":
                        value=bytes([before[step["root"]][offset]^step["value"]])
                    elif step["mutation"]=="set_u64":value=struct.pack("<Q",step["value"])
                    else:raise ValueError("Unknown owned data control")
                    row["controlled_write_permission"]=permit_write(v,offset,len(value))
                    C.memmove(v.address+offset,value,len(value))
                    readable(views);after,record=observe(views)
                    row.update(after=record,after_ownership=ownership(after))
                    save(case_path,case);save(OUT/"report.json",report)
                    guard_check(record)
                    require(after==load_expected(expected["after"]),"Declared data control differs from fixed source state")
                    row.update(status="DATA_CONTROL",native_subject_calls=0)
                    save(case_path,case);save(OUT/"report.json",report)
                    continue
                require(step["kind"]=="native_call","Unknown step kind")
                operation=step["operation"];export=ENTRIES[operation]
                args,arg_record=arguments(views,step,ps,rs)
                row.update(export=export,arguments=args,argument_custody=arg_record,
                    expected_status=expected["expected_status"],actual_status=None,
                    source_trace=expected["source_trace"],
                    memory_protection=permissions(views,operation,"lengths" in step))
                require(text_matches(),"Complete loaded text changed before call")
                report["native_calls_attempted"]+=1
                report["native_return_count_known"]=False
                report["pending_native_call"]=dict(trajectory=ti,step=si,export=export)
                row["native_call_attempted"]=True
                save(case_path,case);save(OUT/"report.json",report)
                began=time.perf_counter_ns()
                actual=functions[operation](*args)
                elapsed=time.perf_counter_ns()-began
                row.update(actual_return_observed=True,actual_status=actual,elapsed_ns=elapsed)
                report["native_calls_returned"]+=1
                report["native_return_count_known"]=True
                report["pending_native_call"]=None
                report["native_export_counts"][export]+=1
                save(case_path,case);save(OUT/"report.json",report)
                readable(views)
                after,record=observe(views)
                row.update(after=record,after_ownership=ownership(after),
                    complete_loaded_text_unchanged=text_matches())
                save(case_path,case);save(OUT/"report.json",report)
                guard_check(record)
                require(actual==expected["expected_status"],"Actual native return differs from fixed original oracle")
                expected_after=load_expected(expected["after"])
                row["whole_payload_matches"]={name:after[name]==expected_after[name] for name in NAMES}
                save(case_path,case);save(OUT/"report.json",report)
                require(all(row["whole_payload_matches"].values()),"Actual native full-buffer state differs from original oracle")
                row["independent_semantics"]=semantic(operation,actual,before,after,step,allocation_model,declaration["pmm_case"])
                require(row["complete_loaded_text_unchanged"] and tuple(v.address for v in views)==root_addresses,"Text or authority address changed")
                row.update(status="PASS",same_native_allocation_addresses_preserved=True)
                report["native_calls_passed"]+=1
                if "lengths" in step:report["protected_shape_calls_passed"]+=1
                if operation=="prepare":ps=actual
                elif operation=="reserve":rs=actual
                save(case_path,case);save(OUT/"report.json",report)
            case["status"]="PASS"
            print(json.dumps(dict(trajectory=case["name"],status="PASS",
                native_returned=report["native_calls_returned"],native_passed=report["native_calls_passed"]),sort_keys=True),flush=True)
        except BaseException as exc:
            case.update(status="FAIL",failure=dict(type=type(exc).__name__,message=str(exc),traceback=traceback.format_exc()))
            if case["steps"] and case["steps"][-1]["status"]=="RUNNING":case["steps"][-1]["status"]="FAIL"
            raise
        finally:
            for v in views:
                v.close()
            case["owned_host_mappings_released"]=True
            save(case_path,case);save(OUT/"report.json",report)
    require(report["native_calls_attempted"]==report["native_calls_returned"]==report["native_calls_passed"]==66,"Incomplete actual native schedule")
    require(report["protected_shape_calls_passed"]==7 and all(c["status"]=="PASS" for c in report["trajectories"]),"Incomplete protected controls/trajectories")
    require(text_matches() and fcntl.fcntl(fd,fcntl.F_GET_SEALS)==15 and os.pread(fd,len(library_raw),0)==library_raw,"Final image identity changed")
    report["native_image"].update(complete_loaded_text_after_matches=True,complete_sealed_file_after_matches=True)
    for rel,pin in PINS.items():checked(BASE/rel,pin)
    for rel,row in custody["source_inputs"].items():
        ident=row["original"] if "original" in row else row
        pin=(ident["bytes"],ident["sha256"])
        checked(Path(row["captured"]),pin)
        if "original" in row:checked(Path(ident["path"]),pin)
    for role,row in custody["objects"].items():
        for kind in ("object","source"):
            ident=row[kind];pin=(ident["bytes"],ident["sha256"])
            checked(Path(row["captured_"+kind]),pin);checked(Path(ident["path"]),pin)
    report["input_readback"]=dict(all_pins_unchanged=True,all_captured_sources_unchanged=True,
        all_original_sources_unchanged=True,source_count=len(custody["source_inputs"]),
        original_and_captured_object_and_generated_source_count=len(custody["objects"]),
        complete_original_library_unchanged=checked(Path(custody["library"]["path"]),
            (custody["library"]["bytes"],custody["library"]["sha256"]))==library_raw)
    require(not blocked,"Consumer attempted unadmitted activity")
    report["semantic_kind_counts"]=dict(collections.Counter(
        step["independent_semantics"]["kind"] for case in report["trajectories"] for step in case["steps"]
        if step["declaration"]["kind"]=="native_call"))
    report.update(status="NATIVE_ORDINARY_COMPONENT_PASS",all_actual_complete_states_retained=True,
        source_counts_and_native_counts_separate=True,all_observed_canaries_unchanged=True,
        all_calls_used_same_trajectory_lease_allocation=True)
except BaseException as exc:
    report["failure"]=dict(type=type(exc).__name__,message=str(exc),traceback=traceback.format_exc())
finally:
    if fd is not None:os.close(fd)
    report["blocked_events"]=blocked
    save(OUT/"report.json",report)
    print(json.dumps({k:report[k] for k in ("status","native_calls_attempted","native_calls_returned",
        "native_calls_passed","native_return_count_known","pending_native_call","protected_shape_calls_passed")},sort_keys=True),flush=True)
sys.exit(0 if report["status"]=="NATIVE_ORDINARY_COMPONENT_PASS" else 1)
