#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary owned-span capture/openat calls and complete saved replay."""
from __future__ import annotations
import argparse,contextlib,ctypes,errno,json,os,struct,sys,time,traceback
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_typed_openat_v1_host_support as host
import ext2_owned_path_capture_v1_reference as model
import ext2_owned_path_capture_v1_build as build
import ext2_owned_path_capture_v1_memory as memory
import hia_ordinary_elf as ordinary_elf
EXPORTS,PARAMETER_CODES=model.EXPORTS,model.PARAMETER_CODES
CAPTURE,INIT,OPENAT,DISPATCH=model.CAPTURE,model.INIT,model.OPENAT,model.DISPATCH
BASE,PAGE,TOTAL,MASK=model.BASE,model.PAGE,model.TOTAL,model.MASK
sha,read_json=host.sha,host.read_json
SCHEMA="heptakernel.ext2-owned-path-capture-v1-native.v1"
INPUT_FILES=("tests/run_ext2_owned_path_capture_v1_native.py",
 "tests/ext2_owned_path_capture_v1_reference.py","tests/ext2_owned_path_capture_v1_build.py",
 "tests/ext2_owned_path_capture_v1_memory.py","tests/test_ext2_owned_path_capture_v1.py")
OPS={CAPTURE:(0,1),INIT:(0,1,3),OPENAT:(0,1,2),DISPATCH:(0,1,3)}

def verify_graph(path,audit):
 audit.phase="graph-verification"
 graph_identity=host.identity(path);graph=json.loads(host.checked(graph_identity))
 build.verify(graph);verify_admission(graph)
 assert graph["schema"]==build.SCHEMA and graph["status"]=="COMPILED"
 assert graph["binding"]["composition"]==build.composition(build.LINK_ORDER)
 assert graph["subject_host_calls"]==graph["privileged_subject_operations"]==graph["guest_executions"]==0
 assert graph["actual_hia_compiler_processes"]==25 and graph["actual_native_gate_calls"]==1
 assert host.checked(graph_identity)==Path(path).read_bytes()
 audit.phase="source";return graph,graph_identity

def validate_abi(graph):
 exports=graph["binding"]["composition"]["exports"]
 assert len(exports)==len(set(exports))==29 and set(EXPORTS)<=set(exports)
 records={r[0]:r for role in build.LINK_ORDER for r in build.ROLE_RECORDS[role] if r[1]==2}
 rows={}
 for name in EXPORTS:
  args=PARAMETER_CODES[name];words=2*len(args)
  assert records[name]==[name,2,args,1,14,words,0,1]
  proof=graph["stack"]["exports"][name]
  assert proof["complete_graph_analyzed"] is proof["policy_passed"] is True
  assert proof["status"]=="PASS" and proof["required_stack_bytes"]<=65536
  rows[name]=dict(parameter_codes=args,root_indices=list(OPS[name]),
   register_words=words,result="u64",effects=14,contract=1)
 return rows

def verify_admission(graph):
    output = Path(graph["output"]) / "admission"
    lock_path = build.unified.UNIFIED_GATE_LOCK
    lock = read_json(lock_path)
    assert lock["schema"] == "heptakernel.hia-view-prelink24-lock.v1"
    for relative, digest in lock["preserved_inputs"].items():
        assert sha((ROOT / relative).read_bytes()) == digest
    source, gate = (output / "gate.hepta").read_bytes(), (output / "gate.o").read_bytes()
    assert source == (ROOT / lock["source"]).read_bytes() and sha(source) == lock["source_sha256"]
    assert gate == (output / "gate.stdout").read_bytes() and sha(gate) == lock["object_sha256"]
    assert (output / "gate.stderr").read_bytes() == b""
    text = build.elf(gate)["sections"][".text"]["data"]
    assert build.elf((output / "gate.so").read_bytes())["sections"][".text"]["data"] == text
    assert sha(text) == lock["text_sha256"]
    expected_gate = dict(abi_record_capacity=lock["abi_record_capacity"], compiler_sha256=lock["compiler_sha256"],
        loaded_complete_text_sha256=lock["text_sha256"], loaded_complete_text_unchanged=True,
        lock_sha256=sha(lock_path.read_bytes()), object_capacity=lock["object_capacity"],
        object_sha256=lock["object_sha256"], original_16_object_gate_and_locks_unchanged=True,
        output_bytes=lock["output_bytes"], profile=lock["profile"], source_sha256=lock["source_sha256"],
        undefined_symbols=[], workspace_bytes=lock["workspace_bytes"])
    objects = [Path(graph["objects"][role]["path"]).read_bytes() for role in build.LINK_ORDER]
    payload = (output / "bundle.bin").read_bytes()
    answer = (output / "gate-output.bin").read_bytes()
    workspace = (output / "gate-workspace.bin").read_bytes()
    assert payload == build.unified.bundle(objects)
    assert len(answer) == lock["output_bytes"] == 256 and answer[:8] == b"HIALVO01"
    assert struct.unpack_from("<3Q", answer, 8) == (12, 46, 17)
    order = list(struct.unpack_from("<12Q", answer, 32))
    assert sorted(order) == list(range(12)) and answer[128:] == bytes(128)
    assert len(workspace) == lock["workspace_bytes"]
    assert graph["graph"]["prelink"] == dict(
        admitted_object_sha256=[sha(raw) for raw in objects], code=0,
        complete_readonly_input_unchanged=True, immutable_link_inputs=True,
        input_sha256=sha(payload), linux_memfd_seals=15, native_gate=expected_gate,
        object_capacity=lock["object_capacity"], objects=12, order=order,
        output_bytes=lock["output_bytes"], output_sha256=sha(answer), profile=lock["profile"],
        records=46, relocations=17, selected_by_object_count=True, workspace_sha256=sha(workspace))
    original_link = read_json(output / "static-link-report.json")
    assert original_link["status"] == "STATIC_LINKED"
    assert original_link["prelink"] == graph["graph"]["prelink"]
    assert original_link["linked"] == graph["graph"]["linked"]

def admitted_library_bytes(graph):
    path = Path(graph["graph"]["linked"]["path"])
    raw = path.read_bytes()
    assert sha(raw) == graph["graph"]["linked"]["shared_sha256"]
    rows = [graph["objects"][role] for role in build.LINK_ORDER]
    assert build.text_bindings(rows, path) == graph["static_text_binding"]
    parsed = build.elf(raw)
    ordinary_elf.validate(raw, parsed, graph["binding"]["composition"]["exports"])
    assert raw[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HHI", raw, 16) == (3, 62, 1)
    assert not any(name in parsed["sections"] for name in (
        ".init", ".fini", ".init_array", ".fini_array", ".preinit_array", ".rela.dyn", ".rela.plt"))
    dynamic = parsed["sections"].get(".dynamic", {}).get("data", b"")
    assert len(dynamic) % 16 == 0
    forbidden = {1, 12, 13, 15, 22, 25, 26, 27, 28, 29, 32, 33}
    assert not any(tag in forbidden for tag, _value in struct.iter_unpack("<qQ", dynamic))
    offset = struct.unpack_from("<Q", raw, 32)[0]
    width, count = struct.unpack_from("<HH", raw, 54)
    assert width == 56 and 0 < count <= 32 and offset + width * count <= len(raw)
    text = parsed["sections"][".text"]
    covering = []
    for index in range(count):
        kind, flags, file_at, address, _physical, file_bytes, memory_bytes, _align = struct.unpack_from(
            "<II6Q", raw, offset + width * index)
        if kind == 0x6474e551:
            assert not flags & 1
        if kind != 1:
            continue
        assert file_bytes <= memory_bytes and file_at + file_bytes <= len(raw)
        assert flags & 3 != 3
        if address <= text["address"] and text["address"] + text["size"] <= address + file_bytes:
            assert flags == 5
            start = file_at + text["address"] - address
            assert raw[start:start + text["size"]] == text["data"]
            covering.append(index)
    assert len(covering) == 1
    return raw, parsed

def source_paths():
    return sorted(build.local_imports({ROOT / name for name in INPUT_FILES}))

def snapshot_sources(output):
    rows = {}
    for path in source_paths():
        name = path.relative_to(ROOT).as_posix()
        row = host.identity(path)
        saved = output / "inputs" / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(host.checked(row))
        saved.chmod(row["mode"])
        rows[name] = row
    return rows

def verify_sources(rows, output):
    assert set(rows) == {path.relative_to(ROOT).as_posix() for path in source_paths()}
    for name, row in rows.items():
        assert row["path"] == str(ROOT / name)
        saved = output / "inputs" / name
        assert host.checked(row) == saved.read_bytes() and saved.stat().st_mode & 0o777 == row["mode"]

@contextlib.contextmanager
def frozen_functions(graph, output, report, audit):
    assert sys.platform == "linux" and os.uname().machine in ("x86_64", "amd64")
    assert ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_size_t) == ctypes.sizeof(ctypes.c_uint64) == 8
    abi = validate_abi(graph)
    raw, parsed = admitted_library_bytes(graph)
    descriptor = os.memfd_create("ext2-typed-openat-v1-host", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        seals, write_errno = host.seal_descriptor(descriptor, raw)
        audit.allowed_library = "/proc/self/fd/" + str(descriptor)
        audit.phase = "native"
        report["library_load_attempts"] += 1
        host.save(output / "report.json", report)
        library = ctypes.CDLL(audit.allowed_library, mode=os.RTLD_NOW | os.RTLD_LOCAL)
        report["new_library_loads"] += 1
        functions = {name: getattr(library, name) for name in EXPORTS}
        for name, function in functions.items():
            function.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * len(PARAMETER_CODES[name])
            function.restype = ctypes.c_uint64
        bound_exports = graph["binding"]["composition"]["exports"]
        function_addresses = {name: ctypes.cast(getattr(library, name), ctypes.c_void_p).value for name in bound_exports}
        assert all(type(address) is int and address > 0 for address in function_addresses.values())
        bases = {function_addresses[name] - parsed["symbols"][name]["value"] for name in bound_exports}
        assert len(bases) == 1
        base = bases.pop()
        address = base + parsed["sections"][".text"]["address"]
        text = parsed["sections"][".text"]["data"]
        mappings = host.mapped_text(address, len(text), descriptor)

        def check_text():
            assert ctypes.string_at(address, len(text)) == text

        check_text()
        (output / "loaded-text.bin").write_bytes(text)
        receipt = dict(original=host.identity(graph["graph"]["linked"]["path"]),
                       required_seals=seals, actual_seals=seals, write_rejection_errno=write_errno,
                       complete_file_readback=True, fd_open_during_calls=True,
                       bound_exports=bound_exports, called_exports=list(EXPORTS), abi=abi,
                       mapped_text=mappings, loaded_text_base=hex(address),
                       memfd_inode=os.fstat(descriptor).st_ino, load_base=hex(base),
                       function_addresses={name: hex(value) for name, value in function_addresses.items()},
                       loaded_text=host.identity(output / "loaded-text.bin"),
                       complete_text_unchanged_after_calls=False)
        host.save(output / "loaded-library.json", receipt)
        report["admitted_library_loads"] += 1
        host.save(output / "report.json", report)
        yield functions, check_text
        check_text()
        host.mapped_text(address, len(text), descriptor)
        assert os.pread(descriptor, len(raw) + 1, 0) == raw == admitted_library_bytes(graph)[0]
        (output / "loaded-text-after.bin").write_bytes(text)
        receipt.update(loaded_text_after=host.identity(output / "loaded-text-after.bin"),
                       complete_text_unchanged_after_calls=True)
        host.save(output / "loaded-library.json", receipt)
    finally:
        audit.allowed_library = None
        audit.phase = "source"
        os.close(descriptor)

def verify_loaded_binding(graph, output):
    _raw, parsed = admitted_library_bytes(graph)
    receipt = host.read_json(output / "loaded-library.json")
    assert receipt["original"] == host.identity(graph["graph"]["linked"]["path"])
    assert receipt["bound_exports"] == graph["binding"]["composition"]["exports"]
    assert receipt["called_exports"] == list(EXPORTS) and receipt["abi"] == validate_abi(graph)
    text = parsed["sections"][".text"]
    address, base = int(receipt["loaded_text_base"], 16), int(receipt["load_base"], 16)
    assert hex(address) == receipt["loaded_text_base"] and hex(base) == receipt["load_base"]
    assert 0 < base <= address < address + text["size"] < 1 << 64
    assert address == base + text["address"]
    assert type(receipt["memfd_inode"]) is int and receipt["memfd_inode"] > 0
    assert receipt["function_addresses"] == {name: hex(base + parsed["symbols"][name]["value"])
        for name in graph["binding"]["composition"]["exports"]}
    assert type(receipt["mapped_text"]) is list and len(receipt["mapped_text"]) == 1
    fields = receipt["mapped_text"][0].split()
    assert len(fields) == 7 and fields[1] == "r-xp" and fields[3] == "00:01"
    assert fields[5:] == ["/memfd:ext2-typed-openat-v1-host", "(deleted)"]
    start, end = (int(value, 16) for value in fields[0].split("-"))
    assert 0 < start <= address < address + text["size"] <= end < 1 << 64
    assert start % 4096 == end % 4096 == 0
    assert int(fields[4]) == receipt["memfd_inode"]
    assert int(fields[2], 16) + address - start == text["offset"]
    assert receipt["required_seals"] == receipt["actual_seals"] == host.snapshots.ALL_SEALS
    assert receipt["write_rejection_errno"] == errno.EPERM
    for name in ("complete_file_readback", "fd_open_during_calls", "complete_text_unchanged_after_calls"):
        assert receipt[name] is True
    for key, name in (("loaded_text", "loaded-text.bin"), ("loaded_text_after", "loaded-text-after.bin")):
        assert receipt[key]["path"] == str(output / name)
        assert host.checked(receipt[key]) == parsed["sections"][".text"]["data"]
    return receipt


def guarded_row(buffer,root):
 assert type(buffer) is host.Buffer
 assert buffer.address==ctypes.addressof(buffer.storage)+host.GUARD_BYTES
 assert ctypes.sizeof(buffer.storage)==buffer.size+2*host.GUARD_BYTES
 return dict(root=root,address=hex(buffer.address),bytes=buffer.size,guard_bytes=host.GUARD_BYTES)

def verify_guarded(rows,roots,names):
 assert type(rows) is list and len(rows)==len(roots)==len(names)
 intervals=[]
 for row,body,name in zip(rows,roots,names,strict=True):
  assert set(row)=={"root","address","bytes","guard_bytes"} and row["root"]==name
  assert type(row["bytes"]) is int and row["bytes"]==len(body)<=host.MAX_BUFFER
  assert row["guard_bytes"]==host.GUARD_BYTES
  address=int(row["address"],16);assert hex(address)==row["address"]
  begin,end=address-host.GUARD_BYTES,address+len(body)+host.GUARD_BYTES
  assert 0<begin<end<1<<64
  assert all(end<=a or b<=begin for a,b in intervals)
  intervals.append((begin,end))
 return intervals

def verify_source_disjoint(source,intervals):
 if source is None:return
 begin=int(source["allocation_base"],16);end=begin+source["allocation_bytes"]
 assert all(end<=a or b<=begin for a,b in intervals)

def guarded_names(kind,name):
 return ["capture/"+name] if kind=="capture" else [name+"/"+root for root in ("image","workspace","output")]

def expected_guards(kind,name):
 return [host.guard_for(n).hex() for n in guarded_names(kind,name)]

def expected_arguments(kind,step,allocations,source):
 if kind=="capture":
  return [source["source_address"],source["source_bytes"],allocations[0]["address"],allocations[0]["bytes"]]
 by_name={r["root"]:r for r in allocations}
 im,work,out=by_name["image"],by_name["workspace"],by_name["output"]
 if step["exported"]==OPENAT:
  return [im["address"],im["bytes"],work["address"],step["workspace_bytes"],
   source["source_address"],source["source_bytes"]]
 return [im["address"],im["bytes"],work["address"],BASE,out["address"],out["bytes"]]

def borrow_binding(kind,step,allocations):
 if kind!="filesystem" or step["exported"]!=OPENAT:return None
 row=next(r for r in allocations if r["root"]=="workspace");base=int(row["address"],16)
 return dict(root_address=hex(base),allocated_bytes=TOTAL,declared_bytes=step["workspace_bytes"],
  context=[hex(base),BASE],capture=[hex(base+BASE),PAGE],
  subranges_disjoint=True,valid_after_exact_shape_check_only=True,
  exact_source_binding=build.author.CALLER_SOURCE)

def identity_record(kind,step,sequence,allocations,source):
 flow="capture" if kind=="capture" else step["flow"]
 exported=CAPTURE if kind=="capture" else step["exported"]
 return dict(sequence=sequence,kind=kind,flow=flow,name=step["name"],exported=exported,
  index=sequence if kind=="capture" else step["index"],layout=step["layout"],
  expected_result=str(step["expected_result"]),
  allocations=allocations,arguments=expected_arguments(kind,step,allocations,source),
  subborrows=borrow_binding(kind,step,allocations),
  caller_patches=[] if kind=="capture" else [
   dict(root=i,offset=at,hex=raw.hex()) for i,at,raw in model.patches(step)],
  source_lifetime="fresh readonly source held through this return" if source is not None else "not passed",
  persistent_state="independent destination" if kind=="capture" else "same actual image/workspace/output allocations",
  fact=dict(stage=step["stage"]) if kind=="capture" else step["fact"])

def event(kind,record,result=None):
 row={k:record[k] for k in ("sequence","kind","flow","index","name","exported")}
 row["event"]=kind
 if kind=="return":row["result"]=str(result)
 return row

def verify_observation(observed,kind,step,sequence,store,*,previous=None,allocation=None):
 fields={"sequence","kind","flow","name","exported","index","layout","expected_result",
  "allocations","arguments","subborrows","caller_patches","source_lifetime","persistent_state","fact",
  "caller_before","before","after","actual_result","guards_before","guards_after","source",
  "complete_text_checked"}
 assert set(observed)==fields
 raw=step["source"] if kind=="capture" else step["inputs"][2]
 source=observed["source"]
 if kind=="capture" or step["exported"]==OPENAT:
  assert source is not None
  memory.verify_source(source,raw,("capture/" if kind=="capture" else step["flow"]+"/")+step["name"],step["layout"])
 else:assert source is None
 wanted=identity_record(kind,step,sequence,observed["allocations"],source)
 for key,value in wanted.items():
  assert observed[key]==value,(step["name"],key)
 before=tuple(store.get(r) for r in observed["caller_before"])
 inputs=tuple(store.get(r) for r in observed["before"])
 after=tuple(store.get(r) for r in observed["after"])
 if kind=="capture":
  assert before==inputs==(step["source"],step["destination"])
  assert after==(step["source"],step["expected_after"])
  intervals=verify_guarded(observed["allocations"],(inputs[1],),("capture",))
  name=step["name"]
 else:
  assert before==step["before"] and inputs==step["inputs"] and after==step["expected_after"]
  assert previous is None or before==previous,("continuous native state",step["name"])
  assert model.apply(before,step)==inputs
  assert allocation is None or observed["allocations"]==allocation
  intervals=verify_guarded(observed["allocations"],(inputs[0],inputs[1],inputs[3]),("image","workspace","output"))
  name=step["flow"]
 verify_source_disjoint(source,intervals)
 assert type(observed["actual_result"]) is str and observed["actual_result"]==str(step["expected_result"])
 assert observed["guards_before"]==observed["guards_after"]==expected_guards(kind,name)
 assert observed["complete_text_checked"] is True
 return int(observed["actual_result"]),after

def flow_receipt(spec,allocations,final):
 return dict(name=spec["name"],block_size=spec["block_size"],allocations=allocations,
  actual_native_calls=model.FS_STEPS,final_roots_sha256=list(map(sha,final)),
  final_descriptors=model.descriptors(final[1]),native_init_calls=1,
  same_workspace_allocations_retained=True,caller_owner_resets=0,
  source_mapping_per_call_is_explicit=True,original_context_bytes=BASE,capture_bytes=PAGE)

def run_calls(functions,check_text,output,report,audit):
 assert set(functions)==set(EXPORTS)
 transport=memory.Runtime(audit,host.identity)
 store=host.Store(output,create=True);counts=report["calls"];flows=[];sources=[]
 with (output/"calls.jsonl").open("x") as journal,(output/"observations.jsonl").open("x") as observations:
  def invoke(kind,step,roots,allocations,guards,buffers,source,caller_before):
   sequence=counts["attempted"]+1
   src=None if source is None else source.before()
   record=identity_record(kind,step,sequence,allocations,src)
   observed=dict(record,caller_before=[store.put(b) for b in caller_before],before=[store.put(b) for b in roots],
    guards_before=guards,source=src)
   argv=[int(v,16) if i%2==0 else v for i,v in enumerate(record["arguments"])]
   check_text();counts["attempted"]+=1
   journal.write(json.dumps(event("begin",record),sort_keys=True)+"\n");journal.flush()
   host.save(output/"call-progress.json",dict(status="AT_CALL_BOUNDARY",calls=counts,pending=observed))
   result=int(functions[record["exported"]](*argv))
   counts["returned"]+=1;counts["entries"][record["exported"]]=counts["entries"].get(record["exported"],0)+1
   journal.write(json.dumps(event("return",record,result),sort_keys=True)+"\n");journal.flush()
   if kind=="capture":after=(source.body(),buffers[0].body())
   else:after=(buffers[0].body(),buffers[1].body(),b"" if source is None else source.body(),buffers[2].body())
   observed.update(actual_result=str(result),after=[store.put(b) for b in after],
    guards_after=[b.guards().hex() for b in buffers],complete_text_checked=False)
   try:
    check_text();observed["complete_text_checked"]=True
    if source is not None:
     observed["source"].update(source.after());source.close()
     observed["source"]["closed_after_return"]=True;sources.append(observed["source"])
   finally:
    observations.write(json.dumps(observed,sort_keys=True)+"\n");observations.flush()
    host.save(output/"call-progress.json",dict(status="RETURNED",calls=counts,pending=None))
   verify_observation(observed,kind,step,sequence,store)
   return after
  for step in model.capture_cases():
   buffer=host.Buffer("capture/"+step["name"],step["destination"])
   allocation=[guarded_row(buffer,"capture")]
   source=memory.Source(transport,"capture/"+step["name"],step["source"],step["layout"])
   try:
    inputs=(source.body(),buffer.body());verify_guarded(allocation,(inputs[1],),("capture",))
    verify_source_disjoint(source.before(),[(buffer.address-host.GUARD_BYTES,buffer.address+buffer.size+host.GUARD_BYTES)])
    invoke("capture",step,inputs,allocation,[buffer.guards().hex()],[buffer],source,inputs)
   finally:
    if not source.closed:source.close()
  for spec in model.specs():
   state=model.initial(spec)
   buffers=[host.Buffer(n,b) for n,b in zip(guarded_names("filesystem",spec["name"]),(state[0],state[1],state[3]),strict=True)]
   allocation=[guarded_row(b,n) for b,n in zip(buffers,("image","workspace","output"),strict=True)]
   for step in model.trace(spec):
    before=(buffers[0].body(),buffers[1].body(),state[2],buffers[2].body())
    assert before==step["before"]
    for index,at,raw in model.patches(step):
     assert index==1 and at in (0,24)
     ctypes.memmove(buffers[1].address+at,raw,len(raw))
    source=memory.Source(transport,spec["name"]+"/"+step["name"],step["source"],step["layout"]) if step["exported"]==OPENAT else None
    try:
     inputs=(buffers[0].body(),buffers[1].body(),b"" if source is None else source.body(),buffers[2].body())
     assert inputs==step["inputs"]
     assert [guarded_row(b,n) for b,n in zip(buffers,("image","workspace","output"),strict=True)]==allocation
     intervals=verify_guarded(allocation,(inputs[0],inputs[1],inputs[3]),("image","workspace","output"))
     verify_source_disjoint(None if source is None else source.before(),intervals)
     state=invoke("filesystem",step,inputs,allocation,[b.guards().hex() for b in buffers],buffers,source,before)
    finally:
     if source is not None and not source.closed:source.close()
   flows.append(flow_receipt(spec,allocation,state))
 report["memory_runtime"]=transport.receipt()
 report["source_mapping_count"]=len(sources)
 memory.verify_runtime(report["memory_runtime"],sources,host.identity)
 assert counts==dict(attempted=model.EXPECTED_CALLS,returned=model.EXPECTED_CALLS,entries=report["model"]["entries"])
 report["flows"]=flows

def replay_observations(report):
 output=Path(report["output"]);store=host.Store(output);count=0;entries=Counter();flows=[];sources=[]
 with (output/"observations.jsonl").open() as observations,(output/"calls.jsonl").open() as journal:
  for step in model.capture_cases():
   count+=1;observed=host.read_line(observations)
   code,after=verify_observation(observed,"capture",step,count,store)
   assert host.read_line(journal)==event("begin",observed)
   assert host.read_line(journal)==event("return",observed,code)
   entries[CAPTURE]+=1;sources.append(observed["source"])
  for spec in model.specs():
   previous,allocation=None,None
   for step in model.trace(spec):
    count+=1;observed=host.read_line(observations)
    code,after=verify_observation(observed,"filesystem",step,count,store,previous=previous,allocation=allocation)
    assert host.read_line(journal)==event("begin",observed)
    assert host.read_line(journal)==event("return",observed,code)
    allocation=observed["allocations"];previous=after;entries[step["exported"]]+=1
    if observed["source"] is not None:sources.append(observed["source"])
   flows.append(flow_receipt(spec,allocation,previous))
  assert observations.read(1)==journal.read(1)=="","Extra call or observation"
 assert report["calls"]==dict(attempted=count,returned=count,entries=dict(entries))
 assert count==model.EXPECTED_CALLS and dict(entries)==model.summary()["entries"]
 assert report["flows"]==flows
 assert host.read_json(output/"call-progress.json")==dict(status="RETURNED",calls=report["calls"],pending=None)
 assert report["source_mapping_count"]==len(sources)
 protections=memory.verify_runtime(report["memory_runtime"],sources,host.identity)
 return dict(status="SAVED_OBSERVATIONS_PASS",original_native_returns=count,
  original_source_mappings=len(sources),original_mprotect_calls=protections,
  complete_buffers_and_source_pages=True,exact_readonly_and_noaccess_maps=True,
  original_actual_state_flows=3,new_subject_calls=0,new_hia_compiles=0,new_gate_calls=0,
  new_library_requests=0,new_memory_protection_calls=0)

def qualification():
 return dict(expected_calls=model.EXPECTED_CALLS,isolated_capture_cases=model.CAPTURE_CASES,
  filesystem_flows=3,filesystem_steps_per_flow=model.FS_STEPS,
  retained_231_calls_and_77_step_order=True,complete_original_filesystem_state_preserved=True,
  previous_105_call_prefix_preserved=True,
  native_init_required=True,caller_owner_resets=0,complete_root_comparison=True,
  capture_admission_failure_preserves_complete_workspace=True,capture_only_writes_through_first_nul=True,
  unexpected_copy_return_is_not_a_rollback_guarantee=True,
  readonly_source_and_noaccess_boundaries=True,whole_source_pages_unchanged=True,
  exact_three_root_subborrow_contract=True,ordinary_process_buffers_only=True,
  workspace_bytes=TOTAL,workspace_pages=328,old_327_page_lease_inherited=False,
  user_pointer_access_qualified=False,current_mm_permissions_qualified=False,
  syscall_or_default_runtime_integrated=False,physical_page_accesses=0,guest_executions=0,
  full_linux_acceptance="HOLD")

def verify_original(report):
 assert report["schema"]==SCHEMA and report["mode"]=="native" and report["status"]=="PASS"
 assert report.get("synthetic",False) is False and report["calls_finalized"] is True
 assert report["qualification"]==qualification() and report["model"]==model.summary()
 assert report["calls"]==dict(attempted=model.EXPECTED_CALLS,returned=model.EXPECTED_CALLS,entries=report["model"]["entries"])
 assert report["new_native_calls"]==model.EXPECTED_CALLS and report["native_call_count_bounds"]==[model.EXPECTED_CALLS]*2
 assert (report["library_load_attempts"],report["new_library_loads"],report["admitted_library_loads"])==(1,1,1)
 for key in ("new_hia_compiles","new_gate_calls","privileged_calls","guest_executions"):assert report[key]==0
 audit=report["source_audit"]
 assert len(audit["library_events"])==2 and audit["new_decoder_processes"]==len(audit["processes"])==2
 subject,transport=audit["library_events"]
 assert subject["phase"]=="native" and subject["path"].startswith("/proc/self/fd/")
 fd=subject["path"].removeprefix("/proc/self/fd/");assert fd.isdecimal() and str(int(fd))==fd
 assert transport==dict(path=report["memory_runtime"]["library"]["path"],phase="native")
 host.checked(audit["decoder"])
 for process in audit["processes"]:
  assert process["phase"]=="graph-verification" and process["executable"]==audit["decoder"]["path"]

def run(args):
 input_path=Path(args.verify_only or args.graph_report).resolve() if not args.source_only else None
 protected=[] if input_path is None else [input_path.parent]
 if args.verify_only:protected.append(Path(host.read_json(input_path)["graph_report"]["path"]).parent)
 output=host.fresh_output(args.output,*protected)
 report=dict(schema=SCHEMA,status="RUNNING",output=str(output),
  mode="saved" if args.verify_only else "source-only" if args.source_only else "native",
  qualification=qualification(),calls=dict(attempted=0,returned=0,entries={}),calls_finalized=False,
  library_load_attempts=0,new_library_loads=0,admitted_library_loads=0,new_hia_compiles=0,new_gate_calls=0,
  privileged_calls=0,guest_executions=0,physical_page_accesses=0,default_runtime_adopted=False,
  full_linux_acceptance="HOLD",argv=sys.argv,python=sys.version,started_unix_ns=time.time_ns())
 audit=host.ExecutionAudit();graph=None
 try:
  with audit:
   report["private_temporary_directory"]=host.private_temporary_directory()
   report["source_inputs"]=snapshot_sources(output);report["model"]=model.summary()
   if args.verify_only:
    old_id=host.identity(input_path);old=json.loads(host.checked(old_id));verify_original(old)
    host.verify_artifacts(old);host.checked(old["graph_report"])
    graph,graph_id=verify_graph(old["graph_report"]["path"],audit)
    assert graph_id==old["graph_report"] and old["abi"]==validate_abi(graph)
    assert set(old["source_audit"]["project_reads"])<=set(old["source_inputs"])|set(graph["source_inputs"])
    assert report["source_inputs"]==old["source_inputs"] and report["model"]==old["model"]
    verify_sources(old["source_inputs"],Path(old["output"]));verify_loaded_binding(graph,Path(old["output"]))
    report["replay"]=replay_observations(old)
    report.update(original_report=old_id,graph_report=graph_id,abi=validate_abi(graph))
    verify_graph(graph_id["path"],audit);host.checked(old_id);host.verify_artifacts(old)
    assert not audit.loads and len(audit.processes)==2
   elif args.graph_report:
    graph,graph_id=verify_graph(input_path,audit)
    report.update(graph_report=graph_id,abi=validate_abi(graph));host.save(output/"report.json",report)
    with frozen_functions(graph,output,report,audit) as (functions,check_text):
     run_calls(functions,check_text,output,report,audit)
    report["replay"]=replay_observations(report);verify_loaded_binding(graph,output)
    verify_graph(input_path,audit);host.checked(graph_id)
    assert len(audit.loads)==2 and len(audit.processes)==2
   else:assert not audit.loads and not audit.processes
   verify_sources(report["source_inputs"],output)
   allowed=set(report["source_inputs"])|set(host.MODEL_PINS)
   if graph is not None:allowed.update(graph["source_inputs"]);assert validate_abi(graph)==report["abi"]
   assert not audit.project_reads-allowed,sorted(audit.project_reads-allowed)
   report.update(status="PASS",calls_finalized=True)
 except BaseException as error:
  report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc());raise
 finally:
  report.update(finished_unix_ns=time.time_ns(),source_audit=audit.receipt())
  returned,attempted=report["calls"]["returned"],report["calls"]["attempted"]
  report.update(new_native_calls=returned if returned==attempted else None,
   native_call_count_bounds=[returned,attempted],output_files=host.artifact_inventory(output))
  host.save(output/"report.json",report)
  print(json.dumps({k:report.get(k) for k in ("status","mode","calls","new_native_calls","new_library_loads","error")},sort_keys=True))
 return report

def main():
 p=argparse.ArgumentParser(description=__doc__);m=p.add_mutually_exclusive_group(required=True)
 m.add_argument("--graph-report");m.add_argument("--verify-only");m.add_argument("--source-only",action="store_true")
 p.add_argument("--output",required=True);a=p.parse_args()
 assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
 run(a)
if __name__=="__main__":main()
