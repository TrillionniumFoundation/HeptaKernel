#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete ordinary memory/frame observations without loading native payloads."""
from pathlib import Path, PurePosixPath
import argparse, ast, copy, ctypes, gzip, hashlib, importlib, json, re, sys, tarfile, tempfile, types
assert __debug__ and not sys.flags.optimize
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gzip_stream_factor import restore as restore_gzip
SCHEMA="heptakernel.memory-frame-native-evidence.v1"
NAMES=("memory-admit","memory-start","frame-bridge")
COUNTS={"memory-admit":191,"memory-start":625,"frame-bridge":7004}
SOURCES={
 "memory-admit":("tests/test_disk_init_memory_admit.py","e2430b1736b60105b4ce2050393a10e70139da9e22730bb28a0836f26e1bc06b"),
 "memory-start":("tests/test_disk_init_memory_start.py","876f234fa59d27c75710e4eb925262885c22eac960f8b58b4743cda6f8802c22"),
 "frame-bridge":("tests/test_vfs_frame_bridge.py","9c414d1189f147832fd5f78398307b258d88919dfb65fb7978f376fe5dc6927f")}
SCOPE=dict(guest_executions=0,privileged_executions=0,default_runtime_adopted=False,
           runtime_qualified=False,full_linux_acceptance="HOLD")

def strict(pairs):
    result={}
    for key,value in pairs:
        assert key not in result,("duplicate JSON key",key)
        result[key]=value
    return result

def read_json(raw):return json.loads(raw,object_pairs_hook=strict)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def normal(value):return read_json(json.dumps(value))
def identity(path):
    digest,size=hashlib.sha256(),0
    with Path(path).open("rb") as stream:
        while chunk:=stream.read(1<<20):digest.update(chunk);size+=len(chunk)
    return dict(bytes=size,sha256=digest.hexdigest())

def safe(name):
    p=PurePosixPath(name)
    assert name and not name.startswith("/") and "\\" not in name
    assert str(p)==name and all(x not in ("",".","..") for x in p.parts)
    return name

def unpack(archive,expected,work):
    before=identity(archive)
    assert re.fullmatch("[0-9a-f]{64}",expected) and before["sha256"]==expected
    observed,total={},0
    with tarfile.open(archive,"r:xz") as stream:
        for member in stream:
            name=safe(member.name)
            assert name not in observed and member.isfile() and not member.issparse()
            assert not member.linkname and member.mode==0o644
            assert len(observed)<6000 and 0<=member.size<=1024**3
            total+=member.size;assert total<=2*1024**3
            target=work/name;target.parent.mkdir(parents=True,exist_ok=True)
            digest,count=hashlib.sha256(),0
            with stream.extractfile(member) as incoming,target.open("xb") as output:
                while chunk:=incoming.read(1<<20):
                    digest.update(chunk);count+=len(chunk);output.write(chunk)
            assert count==member.size
            observed[name]=dict(bytes=count,sha256=digest.hexdigest(),mode=member.mode)
    manifest=read_json((work/"MANIFEST.json").read_bytes())
    assert manifest["schema"]==SCHEMA+".manifest"
    assert set(observed)==set(manifest["files"])|{"MANIFEST.json"}
    assert all(observed[name]==row for name,row in manifest["files"].items())
    assert identity(archive)==before
    return manifest,dict(archive=before,members=len(observed),uncompressed_bytes=total,
        all_members_read_back=True,no_links_duplicates_missing_extra_or_traversal=True)

def checked(work,manifest,name,row=None):
    path=work/safe(name);got=identity(path);expected=manifest["files"][name]
    assert got=={key:expected[key] for key in ("bytes","sha256")}
    if row is not None:assert got=={key:row[key] for key in ("bytes","sha256")}
    return path

def check_package(p):
    assert p["schema"]==SCHEMA and p["scope"]==SCOPE
    assert p["trace_calls"]==COUNTS and p["trace_records"]==7820
    assert p["direct_provider_calls"]==51 and p["total_original_hia_entries"]==7871
    assert p["real_coordinator_or_frame_calls"]==7290 and p["controlled_coordinator_calls"]==530
    assert set(p["reports"])==set(NAMES) and p["old_tests_or_gates_changed"] is False
    assert p["new_native_calls"]==p["new_compilations"]==0

def check_report(name,r):
    assert r["status"]=="PASS" and r["runtime_qualified"] is False
    assert r["full_linux_acceptance"]=="HOLD"
    key="actual_cpl3_entries" if name=="frame-bridge" else "guest_executions"
    assert r[key]==0 and len(r["results" if name=="frame-bridge" else "cases"])==COUNTS[name]
    fixed={
      "memory-admit":dict(coordinator_calls=191,real_coordinator_calls=61,controlled_coordinator_calls=130,
        direct_original_provider_calls=51,explicit_hia_entry_invocations=242,successful_real_cases=12,
        real_provider_refusals=39,real_shape_refusals=10,replay_refusals=2,
        controlled_instrumented_provider_entries=120,exact_coordinator_root_bytes=803546192,
        exact_provider_work_bytes=835584,exact_guard_bytes=46464,exact_untouched_startup_bytes=32055912),
      "memory-start":dict(native_calls=625,real_coordinator_calls=225,controlled_coordinator_calls=400,
        successful_real_cases=159,real_pmm_refusals=32,real_claim_refusals=23,shape_refusals=11,replay_refusals=3,
        observed_root_bytes=48650880,exact_root_bytes_compared=48592360,
        allowed_private_scratch_bytes_not_counted=58520,complete_gap_bytes_compared=20520000,
        complete_guard_bytes_compared=120000,real_expected_provider_entries=dict(pmm=214,claim=182),
        controlled_instrumented_provider_entries=dict(pmm=400,claim=40)),
      "frame-bridge":dict(ordinary_calls=50,identity_calls=71,exit_calls=56,cleanup_refusals=3,
        stopped_refusals=71,shape_refusals=6,frame_refusals=40,fstat_calls=200,path_stat_calls=316,
        newfstatat_calls=5310,getcwd_calls=415,complete_root_bytes_compared=125811936)}
    for key,value in fixed[name].items():assert r[key]==value,(name,key,r[key],value)

def restore_paths(work,manifest,package):
    recipe=read_json(checked(work,manifest,package["factored_gzip"]["recipe"]).read_bytes())
    payload=checked(work,manifest,package["factored_gzip"]["payload"],recipe["payload"])
    target=work/safe(package["factored_gzip"]["original_member"])
    assert restore_gzip(payload,recipe,target)==recipe["original"]
    binding=read_json(checked(work,manifest,"PATH_BINDINGS.json").read_bytes())
    assert binding["schema"]==SCHEMA+".paths"
    aliases=binding["files"]
    for absolute,row in aliases.items():
        assert Path(absolute).is_absolute()
        path=work/safe(row["member"])
        assert identity(path)=={key:row[key] for key in ("bytes","sha256")}
    def resolve(path):
        absolute=str(path);assert absolute in aliases,("unretained path",absolute)
        return work/safe(aliases[absolute]["member"])
    def mapped_identity(path):
        return dict(path=str(path),**identity(resolve(path)))
    sources=read_json(checked(work,manifest,"SOURCE_BINDINGS.json").read_bytes())
    assert sources["schema"]==SCHEMA+".sources" and len(sources["files"])==package["source_files"]
    for relative,row in sources["files"].items():
        assert row["original"]["path"]==package["source_root"]+"/"+safe(relative)
        assert identity(work/"frozen"/relative)=={key:row["original"][key] for key in ("bytes","sha256")}
        for member in row["copies"]:
            assert identity(work/safe(member))=={key:row["original"][key] for key in ("bytes","sha256")}
    return resolve,mapped_identity,sources,recipe

def check_receipts(work,manifest,package,resolve,mapped_identity):
    receipt=read_json(checked(work,manifest,"runs/acquisition/processes.json").read_bytes())
    assert set(receipt["processes"])==set(NAMES)
    jobs={}
    for name in NAMES:
        item=receipt["processes"][name];launch,status,logs=item["launch"],item["status"],item["read"]
        job=launch["job"]
        assert job["id"]==status["job_id"]==logs["job_id"]
        assert launch["launch"]["ok"] and job["launch_state"]=="launched"
        assert job["executable"]=="/usr/bin/python3" and job["args"][:3]==["-I","-S","-B"]
        driver="validation/native-memory-frame-frontier-v1-20261228/run_original.py"
        assert job["args"][3] in (driver,package["source_root"]+"/"+driver)
        assert job["args"][4:6]==["--kind",name] and job["cwd"]==package["source_root"]
        assert status["state"]=="succeeded" and status["exit_code"]==0
        assert not status["cancelled"] and not status["timed_out"]
        assert status["output_complete"] and status["output_durable"] and status["terminal_publication_confirmed"]
        for channel in ("stdout","stderr"):
            row=logs[channel];raw=bytes.fromhex(row["bytes_hex"])
            assert row["offset"]==0 and row["eof"]
            assert raw==row["text"].encode() and len(raw)==row["size"]==row["next_offset"]
            assert len(raw)==status["log_bytes"][channel]["stored"] and not status["log_truncated"][channel]
        assert logs["stderr"]["text"]==""
        summary=read_json(logs["stdout"]["text"])
        assert summary==dict(kind=name,output=package["run_root"]+"/"+name,status="PASS")
        orchestration=read_json(checked(work,manifest,f"runs/{name}/orchestration.json").read_bytes())
        assert orchestration["status"]=="PASS" and orchestration["kind"]==name
        assert orchestration["guest_executions"]==orchestration["privileged_executions"]==0
        assert orchestration["old_tests_or_gates_changed"] is False and orchestration["original_sources_and_runtime_reread"]
        assert mapped_identity(orchestration["host_report"]["path"])==orchestration["host_report"]
        assert mapped_identity(orchestration["runtime_report"]["path"])==orchestration["runtime_report"]
        wanted=["host"] if name=="frame-bridge" else ["build","host"]
        assert [x["label"] for x in orchestration["steps"]]==wanted
        for step in orchestration["steps"]:
            assert step["returncode"]==0 and step["argv"][1:4]==["-I","-S","-B"]
            script=step["argv"][4]
            assert script.startswith(package["source_root"]+"/tests/")
            assert mapped_identity(script)==orchestration["source_inputs"][script[len(package["source_root"])+1:]]
            for channel in ("stdout","stderr"):
                assert mapped_identity(step[channel]["path"])==step[channel]
            assert resolve(step["stderr"]["path"]).read_bytes()==b""
        jobs[name]=job["id"]
    return jobs

def cohort_nodes(module,name):
    source=Path(module.__file__).read_bytes()
    assert sha(source)==SOURCES[name][1]
    tree=ast.parse(source,filename=str(module.__file__))
    main=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="main")
    attempt=next(x for x in main.body if isinstance(x,ast.Try))
    if name!="frame-bridge":
        choices=[x for x in attempt.body if isinstance(x,ast.With) and
            any(isinstance(y,ast.Constant) and y.value=="calls.jsonl.gz" for y in ast.walk(x.items[0].context_expr))]
        assert len(choices)==1
        nodes=choices[0].body
    else:
        start=next(i for i,x in enumerate(attempt.body) if isinstance(x,ast.Assign) and
                   any(isinstance(t,ast.Name) and t.id=="rng" for t in x.targets))
        stop=next(i for i,x in enumerate(attempt.body[start:],start) if isinstance(x,ast.Expr) and
            isinstance(x.value,ast.Call) and isinstance(x.value.func,ast.Attribute) and
            isinstance(x.value.func.value,ast.Name) and x.value.func.value.id=="trace" and x.value.func.attr=="close")
        nodes=[x for x in attempt.body[start:stop] if not isinstance(x,ast.FunctionDef) and
               not (isinstance(x,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="trace" for t in x.targets))]
        assert isinstance(nodes[0],ast.Assign)
    for node in nodes:
        assert not any(isinstance(x,(ast.Import,ast.ImportFrom,ast.With,ast.Try)) for x in ast.walk(node))
    return compile(ast.Module(body=nodes,type_ignores=[]),str(module.__file__),"exec")

def guarded_root(data,role):
    assert len(data)>=64 and data[:32]==bytes([0x51+role])*32 and data[-32:]==bytes([0xa1+role])*32
    return data[32:-32]

def admit_replay(module,report,resolve,mapped_identity):
    index=read_json(resolve(report["blobs"]["index"]["path"]).read_bytes())
    cache={}
    def payload(ref,role):
        digest=ref["sha256"]
        if digest not in cache:
            row=index["blobs"][digest]
            data=gzip.decompress(resolve(row["compressed"]["path"]).read_bytes())
            assert sha(data)==digest and len(data)==row["bytes"]
            cache[digest]=data
        data=cache[digest]
        assert len(data)==ref["bytes"]
        return guarded_root(data,role)
    current=[0];first=[]
    with gzip.open(resolve(report["trace"]["path"]),"rt",encoding="utf-8") as trace:
        def invoke(unused,unused_provider,case,unused_stream,unused_blobs,unused_control=None):
            line=trace.readline();assert line,("missing admission trace",current[0])
            row=read_json(line)
            before=[payload(x["before"],i) for i,x in enumerate(row["roots"])]
            after=[payload(x["after"],i) for i,x in enumerate(row["roots"])]
            assert before==list(case["before"]) and row["label"]==case["label"]
            assert row["declared_lengths"]==case.get("lengths",list(map(len,before)))
            assert row["controlled_provider_status"]==case.get("control")
            metadata={k:v for k,v in row.items() if k not in ("roots","direct_provider_roots")}
            assert metadata==report["cases"][current[0]]
            if not first:first.append((copy.deepcopy(row),copy.deepcopy(case)))
            current[0]+=1
            return metadata,after
        ns=dict(module.__dict__,invoke=invoke,function=None,provider=None,control_function=None,controlled=None,
                stream=None,blobs=None,rows=[])
        exec(cohort_nodes(module,"memory-admit"),ns)
        assert not trace.readline() and current[0]==COUNTS["memory-admit"]
        assert ns["rows"]==report["cases"]
    old=(module.Path,module.identity,module.gzip)
    try:
        module.Path=lambda path:resolve(path)
        module.identity=mapped_identity
        module.gzip=types.SimpleNamespace(open=lambda path,*a,**k:gzip.open(resolve(path),*a,**k),decompress=gzip.decompress)
        result=module.verify_saved(report)
    finally:
        module.Path,module.identity,module.gzip=old
    assert result==report["retained_observations_readback"]
    return dict(result,records=current[0],authored_case_order_and_inputs_checked=True,
        same_original_saved_reader=True,
        full_provider_scratch_expected_from_saved_direct_provider=True,
        receipt_and_canonical_intervals_checked_by_original_reference=True),first[0]

def start_row(module,row,case,index):
    if "before" in case:before=list(case["before"])
    else:
        pmm_count,claim_count=case.get("counts",(index+9,module.MASK-index))
        before=[case["boot"],case["memory"],module.struct.pack("<4Q",pmm_count,
                0xdeadbeef00000000|index,claim_count,0xcafef00d00000000|index)]
    lengths=case.get("lengths",list(map(len,before)));control=case.get("control")
    wanted=module.predict(before,lengths,control)
    assert [bytes.fromhex(x) for x in row["before_hex"]]==before
    after=[bytes.fromhex(x) for x in row["after_hex"]]
    assert len(after)==3 and list(map(len,after))==list(map(len,before))
    assert after[0]==before[0]==wanted["after"][0] and after[2]==wanted["after"][2]
    allowed=bytearray(len(after[1]))
    for at,size in wanted["unconstrained_memory_ranges"]:
        assert 0<=at<=at+size<=len(allowed);allowed[at:at+size]=bytes([1])*size
    assert all(ok or a==b for ok,a,b in zip(allowed,after[1],wanted["after"][1]))
    for at,size in module.GAPS:assert after[1][at:at+size]==before[1][at:at+size]
    metadata=dict(label=case["label"],status="PASS",actual=wanted["status"],expected=wanted["status"],
        controlled_providers=control,expected_calls=wanted["calls"],
        instrumented_calls=wanted["calls"] if control is not None else None,
        pmm_status=wanted["pmm_status"],claim_status=wanted["claim_status"],physical_pages=wanted["physical_pages"],
        declared_lengths=lengths,unconstrained_memory_ranges=wanted["unconstrained_memory_ranges"],
        observed_root_bytes=sum(map(len,after)),exact_compared_bytes=sum(map(len,after))-sum(allowed),
        allowed_private_scratch_bytes_not_counted=sum(allowed),full_memory_compared=not any(allowed),
        gap_bytes_compared=sum(size for _,size in module.GAPS),guard_bytes_compared=192)
    metadata=normal(metadata)
    assert {k:v for k,v in row.items() if k not in ("before_hex","after_hex")}==metadata
    assert set(row)==set(metadata)|{"before_hex","after_hex"}
    return metadata,wanted["after"]

def start_replay(module,report,resolve):
    current=[0];first=[]
    with gzip.open(resolve(report["trace"]["path"]),"rt",encoding="utf-8") as trace:
        def invoke(unused,case,index,unused_stream,unused_library=None):
            assert index==current[0]
            line=trace.readline();assert line,("missing memory-start trace",index)
            row=read_json(line)
            metadata,after=start_row(module,row,case,index)
            assert metadata==report["cases"][index]
            if not first:first.append((copy.deepcopy(row),copy.deepcopy(case),index))
            current[0]+=1
            return metadata,after
        ns=dict(module.__dict__,invoke=invoke,function=None,control_function=None,controlled=None,stream=None,rows=[])
        exec(cohort_nodes(module,"memory-start"),ns)
        assert not trace.readline() and current[0]==COUNTS["memory-start"]
        assert ns["rows"]==report["cases"]
    rows=ns["rows"];real=[r for r in rows if r["controlled_providers"] is None]
    controls=[r for r in rows if r["controlled_providers"] is not None]
    result=dict(records=len(rows),real_coordinator_calls=len(real),controlled_coordinator_calls=len(controls),
        successful_real_cases=sum(r["actual"]==0 for r in real),
        real_pmm_refusals=sum(r["pmm_status"] not in (None,0) for r in real),
        real_claim_refusals=sum(r["claim_status"] not in (None,0) for r in real),
        shape_refusals=sum(not r["expected_calls"] for r in real),replay_refusals=sum(r["label"].endswith("-replay") for r in real),
        real_expected_provider_entries={name:sum(name in r["expected_calls"] for r in real) for name in ("pmm","claim")},
        controlled_instrumented_provider_entries={name:sum(name in r["instrumented_calls"] for r in controls) for name in ("pmm","claim")},
        observed_root_bytes=sum(r["observed_root_bytes"] for r in rows),
        exact_root_bytes_compared=sum(r["exact_compared_bytes"] for r in rows),
        allowed_private_scratch_bytes_not_counted=sum(r["allowed_private_scratch_bytes_not_counted"] for r in rows),
        complete_gap_bytes_compared=sum(r["gap_bytes_compared"] for r in rows),
        complete_guard_bytes_compared=sum(r["guard_bytes_compared"] for r in rows))
    for key,value in result.items():
        if key!="records":assert report[key]==value,(key,value)
    result.update(status="PASS",authored_case_order_and_inputs_checked=True,
        stage_two_uses_only_modeled_stage_one=True,
        real_internal_provider_entries_are_modeled=True,
        saved_canary_bytes=0,guard_preservation_is_original_runtime_assertion=True,new_native_executions=0)
    return result,first[0]

def frame_row(row,label,before,expected_status,expected,lengths):
    assert set(row)=={"label","status","lengths","before","after"}
    assert row["label"]==label and row["status"]==expected_status and row["lengths"]==list(lengths)
    assert tuple(bytes.fromhex(x) for x in row["before"])==before
    after=tuple(bytes.fromhex(x) for x in row["after"])
    assert after==expected
    return after

def relocate_oracle_identity(binding,frozen_root,source_inputs):
    """Relocate only an identity-proven frozen source path; preserve every other field."""
    observed=normal(binding);path=Path(observed["path"]).resolve();root=Path(frozen_root).resolve()
    assert path.is_relative_to(root)
    relative=str(path.relative_to(root));original=source_inputs[relative]
    actual=identity(path)
    assert actual=={key:original[key] for key in ("bytes","sha256")}
    assert actual=={key:observed[key] for key in ("bytes","sha256")}
    observed["path"]=original["path"]
    return observed,relative

def frame_replay(module,report,resolve):
    working=dict(ordinary_calls=0,shape_refusals=0,frame_refusals=0,identity_calls=0,exit_calls=0,
                 cleanup_refusals=0,stopped_refusals=0,complete_root_bytes_compared=0,results=[])
    current=[0];first=[]
    with gzip.open(resolve(report["trace"]["path"]),"rt",encoding="utf-8") as trace:
        def execute(label,frame,user,context,status,expected,lengths=(160,4096,13712)):
            line=trace.readline();assert line,("missing frame trace",current[0])
            row=read_json(line);before=(frame,user,context)
            after=frame_row(row,label,before,status,expected,lengths)
            if not first:first.append((copy.deepcopy(row),label,before,status,expected,lengths))
            result=dict(label=label,status=status,after_sha256=list(map(sha,after)))
            assert result==report["results"][current[0]]
            working["results"].append(result);working["complete_root_bytes_compared"]+=sum(map(len,after))
            current[0]+=1
            return after
        ns=dict(module.__dict__,report=working,execute=execute)
        exec(cohort_nodes(module,"frame-bridge"),ns)
        assert not trace.readline() and current[0]==COUNTS["frame-bridge"]
    relocated=[]
    for key in ("newfstatat","getcwd"):
        oracle,relative=relocate_oracle_identity(working[key]["component_oracle"],module.ROOT,report["source_inputs"])
        working[key]["component_oracle"]=oracle;relocated.append(relative)
    for key,value in working.items():assert normal(value)==report[key],("frame aggregate",key)
    result={key:value for key,value in working.items() if key!="results"}
    result.update(status="PASS",records=current[0],authored_case_order_and_inputs_checked=True,
        frozen_oracle_paths_verified_and_relocated=relocated,
        saved_canary_bytes=0,guard_preservation_is_original_runtime_assertion=True,new_native_executions=0)
    return result,first[0]

def check_objects(reports,modules,resolve,mapped_identity):
    result={}
    def object_row(row,parse):
        raw=resolve(row["path"]).read_bytes()
        assert sha(raw)==row["object_sha256"]
        text=parse(raw)["sections"][".text"]["data"]
        assert len(text)==row["text_bytes"] and sha(text)==row["text_sha256"]
        return dict(object_sha256=sha(raw),source_sha256=row["source_sha256"],
                    text_bytes=len(text),text_sha256=sha(text))
    for name in ("memory-admit","memory-start"):
        host=reports[name];native_id=host["native_report"]
        assert mapped_identity(native_id["path"])==native_id
        built=read_json(resolve(native_id["path"]).read_bytes());module=modules[name]
        assert built["status"]=="COMPILED" and built["native_object_count"]==5
        assert built["retained_provider_count"]==4 and built["original_provider_objects_byte_identical"]
        assert built["runtime_qualified"] is False and built["guest_executions"]==0
        rows=[("caller",built["caller"]),*((symbol,built["providers"][symbol]) for symbol in module.native.PROVIDERS)]
        details={label:object_row(row,module.native.elf) for label,row in rows}
        graph=built["graph"]
        assert graph["object_paths"]==[row["path"] for _,row in rows]
        assert graph["object_sha256"]==[row["object_sha256"] for _,row in rows]
        gate=graph["prelink"];wanted=(5,9,4,24,0) if name=="memory-admit" else (5,10,5,24,0)
        assert tuple(gate[key] for key in ("objects","records","relocations","object_capacity","code"))==wanted
        assert gate["admitted_object_sha256"]==graph["object_sha256"]
        for filename,field in (("bundle.bin","input_sha256"),("gate-output.bin","output_sha256"),("gate-workspace.bin","workspace_sha256")):
            row=built["gate_files"][filename]
            assert mapped_identity(row["path"])==row and row["sha256"]==gate[field]
        assert mapped_identity(built["shared_library"]["path"])==built["shared_library"]
        assert graph["linked"]["shared_sha256"]==built["shared_library"]["sha256"]
        for filename,row in built["compile_files"].items():assert mapped_identity(row["path"])==row
        for label,row in rows:
            stem=name if label=="caller" else label
            assert row["empty_PATH_identical_compiles"]==2
            source_file=Path(row["path"]).with_suffix(".hepta")
            assert sha(resolve(source_file).read_bytes())==row["source_sha256"]
            for generation in range(2):
                stdout=built["compile_files"][f"{stem}.compile-{generation}.stdout"]
                stderr=built["compile_files"][f"{stem}.compile-{generation}.stderr"]
                assert resolve(stdout["path"]).read_bytes()==resolve(row["path"]).read_bytes()
                assert stderr["bytes"]==0
        for symbol,row in built["providers"].items():
            old=built["predecessor"]["providers"][symbol]
            assert mapped_identity(old["object"]["path"])==old["object"]
            assert mapped_identity(old["source"]["path"])==old["source"]
            assert row["object_sha256"]==old["object"]["sha256"] and row["source_sha256"]==old["source"]["sha256"]
        for key in ("controlled_library","controlled_source"):
            assert mapped_identity(host[key]["path"])==host[key]
        assert resolve(host["controlled_source"]["path"]).read_text()==module.DOUBLES
        result[name]=dict(objects=details,complete_objects_and_text_checked=True,
            two_saved_compile_outputs_identical=True,original_gate_receipts_bound=True,
            original_provider_objects_preserved=True,gate_reexecutions=0)
    host=reports["frame-bridge"];native=host["native_frame_bridge"]
    result["frame-bridge"]=dict(caller=object_row(native["native"],modules["frame-bridge"].runtime.elf),
        actual_ordinary_library=mapped_identity(host["native_graph"]["path"]),
        loaded_memory_text_preservation_is_original_runtime_assertion=True)
    assert result["frame-bridge"]["actual_ordinary_library"]["sha256"]==host["native_graph"]["shared_sha256"]
    return result

def check_candidate(binding,reports,resolve,mapped_identity):
    assert binding["schema"]=="heptakernel.memory-frame-runtime102-binding.v1" and binding["status"]=="BOUND"
    assert binding["binding_only"] and binding["default_runtime_adopted_by_this_batch"] is False
    assert binding["new_native_calls"]==binding["guest_executions"]==binding["privileged_executions"]==0
    candidate_id,base_id=binding["candidate_report"],binding["baseline_report"]
    assert mapped_identity(candidate_id["path"])==candidate_id and mapped_identity(base_id["path"])==base_id
    candidate=read_json(resolve(candidate_id["path"]).read_bytes());base=read_json(resolve(base_id["path"]).read_bytes())
    assert candidate["status"]==base["status"]=="BUILT"
    assert candidate["native_linked_object_count"]==102 and base["native_linked_object_count"]==101
    inv=candidate["inventory_extension"];objects=binding["candidate_objects"]
    assert len(objects)==len(inv["object_paths"])==102 and binding["native_objects_checked"]==102
    assert [x["path"] for x in objects]==inv["object_paths"]
    assert [x["sha256"] for x in objects]==inv["object_sha256"]
    assert base["native"]["object_paths"]==inv["object_paths"][:101]
    assert base["native"]["object_sha256"]==inv["object_sha256"][:101]
    for row in objects:assert mapped_identity(row["path"])==row
    for key,row in binding["images"].items():
        assert candidate["executable"][key]==row and mapped_identity(row["path"])==row
    expected_indexes={"memory-admit":[80],"memory-start":[79],"frame-bridge":[26]}
    for name,subject in binding["subjects"].items():
        assert mapped_identity(subject["component_report"]["path"])==subject["component_report"]
        assert read_json(resolve(subject["component_report"]["path"]).read_bytes())==reports[name]
        relative=subject["source_relative"];source=subject["source"]
        assert candidate["source_inputs"][relative]==base["source_inputs"][relative]==source
        assert mapped_identity(source["path"])==source
        assert mapped_identity(subject["candidate_source_snapshot"]["path"])==subject["candidate_source_snapshot"]
        assert subject["candidate_source_snapshot"]["sha256"]==source["sha256"]
        for symbol,row in [("caller",subject["caller"]),*subject["original_providers"].items()]:
            obj=row["component_object"];assert mapped_identity(obj["path"])==obj
            matches=[dict(index=i,**x) for i,x in enumerate(objects) if x["sha256"]==obj["sha256"]]
            assert row["exact_complete_object_matches"]==matches and row["complete_object_member_of_runtime"]==bool(matches)
            assert matches,("subject not in retained candidate",name,symbol)
        assert [x["index"] for x in subject["caller"]["exact_complete_object_matches"]]==expected_indexes[name]
        assert subject["caller"]["source_sha256"]==source["sha256"]
    assert reports["frame-bridge"]["runtime_report"]==base_id
    assert reports["frame-bridge"]["native_graph"]==base["native"]["ordinary_graph"]["linked"]
    return dict(status="BOUND",candidate_report=candidate_id,baseline_report=base_id,
        native_objects_checked=102,caller_inventory_indexes=expected_indexes,
        original_provider_objects_checked=8,candidate_image_executions=0,
        default_runtime_adopted_by_this_batch=False,original_runtime_verifier_rerun=False)

def negative_controls(package,first_start,first_frame,first_admit,reports,modules,resolve):
    rejected=[]
    def rejects(label,action):
        try:action()
        except (AssertionError,KeyError,ValueError,IndexError):
            rejected.append(label)
        else:raise AssertionError(("saved replay control accepted",label))
    row,label,before,status,after,lengths=first_frame
    trials={
        "frame-wrong-label":lambda x:x.update(label="changed"),
        "frame-wrong-status":lambda x:x.update(status=x["status"]^1),
        "frame-wrong-length":lambda x:x["lengths"].__setitem__(0,x["lengths"][0]+1),
        "frame-missing-root":lambda x:x["after"].pop(),
        "frame-changed-output-byte":lambda x:x["after"].__setitem__(1,("%02x"%(int(x["after"][1][:2],16)^1))+x["after"][1][2:])}
    for name,change in trials.items():
        altered=copy.deepcopy(row);change(altered)
        rejects(name,lambda x=altered:frame_row(x,label,before,status,after,lengths))
    row,case,index=first_start
    trials={
        "memory-start-wrong-u64-result":lambda x:x.update(actual=x["actual"]^(1<<32)),
        "memory-start-invented-scratch-exclusion":lambda x:x.update(unconstrained_memory_ranges=[[0,61504]]),
        "memory-start-changed-gap-byte":lambda x:x["after_hex"].__setitem__(1,
            x["after_hex"][1][:8192]+("%02x"%(int(x["after_hex"][1][8192:8194],16)^1))+x["after_hex"][1][8194:])}
    for name,change in trials.items():
        altered=copy.deepcopy(row);change(altered)
        rejects(name,lambda x=altered:start_row(modules["memory-start"],x,case,index))
    admit_row,_=first_admit
    index=read_json(resolve(reports["memory-admit"]["blobs"]["index"]["path"]).read_bytes())
    ref=admit_row["roots"][0]["after"]
    raw=bytearray(gzip.decompress(resolve(index["blobs"][ref["sha256"]]["compressed"]["path"]).read_bytes()))
    raw[0]^=1
    rejects("memory-admit-changed-saved-canary",lambda:guarded_root(raw,0))
    frame_module=modules["frame-bridge"];relative="tests/test_x86_vfs_newfstatat.py"
    source=reports["frame-bridge"]["source_inputs"][relative]
    altered_oracle=dict(path=str(frame_module.ROOT/relative),bytes=source["bytes"],sha256="0"*64)
    rejects("changed-frozen-oracle-identity",lambda:relocate_oracle_identity(
        altered_oracle,frame_module.ROOT,reports["frame-bridge"]["source_inputs"]))
    for name,change in {
        "inflated-record-count":lambda x:x["trace_calls"].__setitem__("frame-bridge",7005),
        "invented-guest":lambda x:x["scope"].__setitem__("guest_executions",1),
        "invented-default-adoption":lambda x:x["scope"].__setitem__("default_runtime_adopted",True)}.items():
        altered=copy.deepcopy(package);change(altered)
        rejects(name,lambda x=altered:check_package(x))
    assert len(rejected)==13
    return rejected

def replay(work,manifest,package,controls):
    check_package(package)
    for script in ("verify_saved.py","gzip_stream_factor.py"):
        retained=checked(work,manifest,"readers/"+script)
        assert identity(Path(__file__).resolve().parent/script)==identity(retained),("reader differs from archived version",script)
    resolve,mapped_identity,sources,recipe=restore_paths(work,manifest,package)
    reports={name:read_json(checked(work,manifest,package["reports"][name]["member"],
                                   package["reports"][name]).read_bytes()) for name in NAMES}
    for name,report in reports.items():check_report(name,report)
    jobs=check_receipts(work,manifest,package,resolve,mapped_identity)
    events=[]
    def audit(event,args):
        if event=="ctypes.dlopen":
            events.append(dict(event=event,library=args[0]))
            raise AssertionError("Saved replay may not open a native library")
        assert event not in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","os.fork","os.forkpty"),event
    sys.addaudithook(audit)
    frozen=work/"frozen";sys.path[:0]=[str(frozen/"tests"),str(frozen/"tools")]
    modules={}
    for name,(relative,digest) in SOURCES.items():
        path=frozen/relative;assert identity(path)["sha256"]==digest
        module=importlib.import_module(path.stem);assert Path(module.__file__).resolve()==path.resolve()
        modules[name]=module
    objects=check_objects(reports,modules,resolve,mapped_identity)
    binding=read_json(checked(work,manifest,"runs/acquisition/candidate-binding.json").read_bytes())
    candidate=check_candidate(binding,reports,resolve,mapped_identity)
    results={}
    results["memory-admit"],first_admit=admit_replay(modules["memory-admit"],reports["memory-admit"],resolve,mapped_identity)
    results["memory-start"],first_start=start_replay(modules["memory-start"],reports["memory-start"],resolve)
    results["frame-bridge"],first_frame=frame_replay(modules["frame-bridge"],reports["frame-bridge"],resolve)
    rejected=negative_controls(package,first_start,first_frame,first_admit,reports,modules,resolve) if controls else []
    origins={}
    for name,module in tuple(sys.modules.items()):
        filename=getattr(module,"__file__",None)
        if not filename:continue
        path=Path(filename).resolve()
        if path in (Path(__file__).resolve(),Path(restore_gzip.__code__.co_filename).resolve()):continue
        assert not path.is_relative_to(Path(package["source_root"])),("live repository import",filename)
        if path.is_relative_to(frozen):
            relative=str(path.relative_to(frozen));row=sources["files"][relative]["original"]
            assert identity(path)=={key:row[key] for key in ("bytes","sha256")}
            origins[name]=relative
    for relative,row in sources["files"].items():
        assert identity(frozen/relative)=={key:row["original"][key] for key in ("bytes","sha256")}
    assert not events
    return dict(status="PASS",campaigns=results,objects=objects,candidate_binding=candidate,jobs=jobs,
        trace_records=sum(x["records"] for x in results.values()),direct_provider_records=51,
        original_hia_entries_observed=7871,real_coordinator_or_frame_calls=7290,controlled_coordinator_calls=530,
        complete_original_gzip_restored=recipe["original"],complete_uncompressed_frame_trace=recipe["payload"],
        module_origins=origins,restored_source_files=len(sources["files"]),loader_events=events,
        rejected_controls=rejected,same_original_oracle_replay=True,independent_semantic_oracle=False,
        additional_native_calls=0,new_compilations=0,guest_executions=0,privileged_executions=0,
        original_producer_verifier_rerun=False,default_runtime_adopted=False,
        runtime_qualified=False,full_linux_acceptance="HOLD",
        saved_canary_bytes_checked=46464,
        memory_start_and_frame_canary_preservation_is_original_runtime_assertion=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--sha256",required=True)
    p.add_argument("--output",type=Path,required=True);p.add_argument("--controls",action="store_true")
    a=p.parse_args();a.output.parent.mkdir(parents=True,exist_ok=True);assert not a.output.exists()
    result=dict(schema=SCHEMA+".replay",status="FAIL")
    try:
        with tempfile.TemporaryDirectory(prefix="memory-frame-replay-",dir=a.output.parent) as temporary:
            work=Path(temporary);manifest,proof=unpack(a.archive,a.sha256,work)
            package=read_json(checked(work,manifest,"PACKAGE.json").read_bytes())
            result["archive_readback"]=proof
            result["saved_replay"]=replay(work,manifest,package,a.controls)
            result.update(status="PASS",additional_native_calls=0,new_compilations=0,guest_executions=0,
                          privileged_executions=0,full_linux_acceptance="HOLD")
    except BaseException as error:
        result["error"]=repr(error);raise
    finally:
        with a.output.open("x") as output:
            json.dump(result,output,indent=2,sort_keys=True);output.write("\n")
    print(json.dumps(dict(status=result["status"],output=str(a.output),
        trace_records=result.get("saved_replay",{}).get("trace_records"),additional_native_calls=0),sort_keys=True))

if __name__=="__main__":main()
