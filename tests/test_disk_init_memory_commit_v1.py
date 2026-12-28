#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify real cold memory publication and replay complete saved roots."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory-publication assertions must remain enabled")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import disk_init_memory_commit_build_support_v1 as native
import test_disk_init_memory_admit as prior
import author_disk_init_memory_commit_v1 as author

MASK=prior.MASK
LOW_BYTES,STARTUP_BYTES,WORK_AT,WORK_BYTES=prior.LOW_BYTES,prior.STARTUP_BYTES,prior.WORK_AT,prior.WORK_BYTES
PHASE_AT,COUNT_AT,STATUS_AT,RSP_AT=prior.PHASE_AT,prior.COUNT_AT,prior.STATUS_AT,prior.RSP_AT
UNTOUCHED=prior.UNTOUCHED
sha,identity=native.sha,native.identity
word,put=prior.word,prior.put
roots_for,arguments=prior.roots_for,prior.arguments
reference=prior.reference
ORIGINAL_TEST_SHA256="e2430b1736b60105b4ce2050393a10e70139da9e22730bb28a0836f26e1bc06b"
SCHEMA="heptakernel.disk-init-memory-commit-host.v1"

def invoke(function, provider, case, stream, blobs, control_library=None):
    before = list(case["before"])
    lengths = case.get("lengths", list(map(len, before)))
    shape_ok = lengths[0] == LOW_BYTES and lengths[2] == STARTUP_BYTES
    control = case.get("control")
    expected = [before[0], before[1], bytearray(before[2])]
    baseline_records = baseline_status = independent_status = None
    direct_calls = 0
    if shape_ok:
        put(expected[2], PHASE_AT, 1)
        put(expected[2], COUNT_AT, word(before[2], COUNT_AT) + 1)
        copied = bytearray(before[2][WORK_AT:])
        copied[:32] = before[2][:32]
        if control is None:
            if lengths[1] != len(before[1]):
                # Declared extra size is rejected before reads, after the
                # receipt-empty check. Full-width lengths need no giant buffer.
                independent_status = (-16 if any(copied[32:160]) else -22) & MASK
                receipt = canonical = None
            else:
                independent_status, receipt, canonical = reference.reference(before[0], before[1], bytes(copied))
            direct = roots_for((before[0], before[1], copied))
            baseline_status = int(provider(*arguments(direct, (LOW_BYTES, lengths[1], WORK_BYTES))))
            direct_calls = 1
            assert baseline_status == independent_status, (case["label"], "provider oracle", baseline_status, independent_status)
            assert direct[0].read() == before[0] and direct[1].read() == before[1]
            work_after = direct[2].read()
            assert work_after[:32] == bytes(copied[:32])
            if baseline_status == 0:
                assert work_after[32:160] == receipt
                assert work_after[3800:3800 + len(canonical)] == canonical
                assert work_after[6896:6896 + len(canonical)] == canonical
            elif not any(copied[32:160]):
                assert work_after[32:160] == bytes(128)
            if any(copied[32:160]):
                assert work_after == bytes(copied)
            baseline_records = [root.record(blobs) for root in direct]
            expected[2][WORK_AT:] = work_after
            code = baseline_status
        else:
            copied[160], copied[16383] = 0xa1, 0xb2
            expected[2][WORK_AT:] = copied
            code = control
        put(expected[2], STATUS_AT, code)
    else:
        code = (-22) & MASK
    if shape_ok and code == 0:
        put(expected[2], PHASE_AT, 2)
    roots = roots_for(before)
    if control_library is not None:
        control_library.configure(*(root.pointer for root in roots), lengths[1], control)
    actual = int(function(*arguments(roots, lengths)))
    after = [root.read() for root in roots]
    assert actual == code, (case["label"], actual, code)
    assert after == list(map(bytes, expected)), (case["label"], "complete roots")
    for at, size in UNTOUCHED:
        assert after[2][at:at + size] == before[2][at:at + size]
    entries = None
    if control_library is not None:
        observations = int(control_library.observations())
        assert observations >> 32 == 0, (case["label"], "entry order/views", observations)
        entries = observations & 0xffffffff
        assert entries == int(shape_ok)
    row = dict(label=case["label"], status="PASS", actual=actual, expected=code,
        controlled_provider_status=control, declared_lengths=lengths,
        independent_status=independent_status, direct_provider_status=baseline_status,
        direct_provider_calls=direct_calls, expected_provider_entries=int(shape_ok),
        instrumented_provider_entries=entries, exact_root_bytes=sum(map(len, after)),
        exact_guard_bytes=192 + 192 * direct_calls,
        untouched_startup_bytes=sum(size for _, size in UNTOUCHED),
        copied_request_before_provider=shape_ok, complete_provider_work_compared=bool(direct_calls),
        roots=[root.record(blobs) for root in roots], direct_provider_roots=baseline_records)
    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    return {k: v for k, v in row.items() if k not in ("roots", "direct_provider_roots")}, after


def verify_saved(report):
    """Read back every complete allocation and every saved actual observation."""
    assert report["status"] == "PASS"
    assert identity(report["trace"]["path"]) == report["trace"]
    index_id = report["blobs"]["index"]
    assert identity(index_id["path"]) == index_id
    index = json.loads(Path(index_id["path"]).read_bytes())
    assert index["schema"] == "heptakernel.complete-guarded-root-blobs.v1"
    assert len(index["blobs"]) == report["blobs"]["objects"]
    assert sum(v["bytes"] for v in index["blobs"].values()) == report["blobs"]["original_bytes"]
    assert sum(v["compressed"]["bytes"] for v in index["blobs"].values()) == report["blobs"]["compressed_bytes"]
    for digest, entry in index["blobs"].items():
        item = entry["compressed"]
        assert identity(item["path"]) == item
        raw = gzip.decompress(Path(item["path"]).read_bytes())
        assert len(raw) == entry["bytes"] and sha(raw) == digest

    def payload(ref, role):
        item = index["blobs"][ref["sha256"]]
        raw = gzip.decompress(Path(item["compressed"]["path"]).read_bytes())
        assert len(raw) == ref["bytes"] == item["bytes"] and sha(raw) == ref["sha256"]
        assert raw[:32] == bytes([0x51 + role]) * 32 and raw[-32:] == bytes([0xa1 + role]) * 32
        return raw[32:-32]

    calls = direct_calls = root_bytes = guard_bytes = 0
    with gzip.open(report["trace"]["path"], "rt") as stream:
        for i, line in enumerate(stream):
            row = json.loads(line)
            roots, baseline = row.pop("roots"), row.pop("direct_provider_roots")
            assert row == report["cases"][i]
            before = [payload(root["before"], role) for role, root in enumerate(roots)]
            after = [payload(root["after"], role) for role, root in enumerate(roots)]
            assert [len(raw) for raw in before] == [len(raw) for raw in after] == [root["payload_bytes"] for root in roots]
            expected = [before[0], before[1], bytearray(before[2])]
            shape_ok = row["declared_lengths"][0] == LOW_BYTES and row["declared_lengths"][2] == STARTUP_BYTES
            assert row["expected_provider_entries"] == int(shape_ok)
            if shape_ok:
                put(expected[2], PHASE_AT, 1)
                put(expected[2], COUNT_AT, word(before[2], COUNT_AT) + 1)
                copied = bytearray(before[2][WORK_AT:])
                copied[:32] = before[2][:32]
                if row["controlled_provider_status"] is None:
                    assert baseline is not None
                    baseline_before = [payload(root["before"], role) for role, root in enumerate(baseline)]
                    baseline_after = [payload(root["after"], role) for role, root in enumerate(baseline)]
                    assert baseline_before == [before[0], before[1], bytes(copied)]
                    assert baseline_after[:2] == before[:2] and baseline_after[2][:32] == copied[:32]
                    if row["declared_lengths"][1] == len(before[1]):
                        code, receipt, canonical = reference.reference(before[0], before[1], bytes(copied))
                        if code == 0:
                            assert baseline_after[2][32:160] == receipt
                            assert baseline_after[2][3800:3800 + len(canonical)] == canonical
                            assert baseline_after[2][6896:6896 + len(canonical)] == canonical
                    else:
                        code = (-16 if any(copied[32:160]) else -22) & MASK
                    assert code == row["independent_status"] == row["direct_provider_status"]
                    if any(copied[32:160]):
                        assert baseline_after[2] == bytes(copied)
                    elif code:
                        assert baseline_after[2][32:160] == bytes(128)
                    expected[2][WORK_AT:] = baseline_after[2]
                    direct_calls += 1
                else:
                    assert baseline is None and row["instrumented_provider_entries"] == 1
                    code = row["controlled_provider_status"]
                    copied[160], copied[16383] = 0xa1, 0xb2
                    expected[2][WORK_AT:] = copied
                put(expected[2], STATUS_AT, code)
            else:
                assert baseline is None and row["direct_provider_calls"] == 0
                if row["controlled_provider_status"] is not None:
                    assert row["instrumented_provider_entries"] == 0
                code = (-22) & MASK
            if shape_ok and code == 0:
                put(expected[2], PHASE_AT, 2)
            assert row["actual"] == row["expected"] == code
            assert after == list(map(bytes, expected))
            assert row["exact_root_bytes"] == sum(map(len, after))
            assert row["direct_provider_calls"] == int(baseline is not None)
            assert row["exact_guard_bytes"] == 192 * (1 + int(baseline is not None))
            for at, size in UNTOUCHED:
                assert before[2][at:at + size] == after[2][at:at + size]
            calls += 1
            root_bytes += row["exact_root_bytes"]
            guard_bytes += row["exact_guard_bytes"]
    assert calls == len(report["cases"]) == report["coordinator_calls"]
    assert direct_calls == report["direct_original_provider_calls"]
    assert root_bytes == report["exact_coordinator_root_bytes"] and guard_bytes == report["exact_guard_bytes"]
    return dict(status="PASS", coordinator_observations=calls, direct_provider_observations=direct_calls,
                complete_root_bytes=root_bytes, complete_guard_bytes=guard_bytes,
                new_native_executions=0, new_guest_executions=0, every_blob_hash_read_back=True)


def derivation_check():
    original=Path(prior.__file__).read_bytes()
    assert sha(original)==ORIGINAL_TEST_SHA256
    text=original.decode()
    own=Path(__file__).read_text()
    old_invoke=text[text.index("def invoke("):text.index("def verify_saved(")].rstrip()
    old_replay=text[text.index("def verify_saved("):text.index("def main():")].rstrip()
    new_invoke=own[own.index("def invoke("):own.index("def verify_saved(")].rstrip()
    new_replay=own[own.index("def verify_saved("):own.index("def derivation_check(")].rstrip()
    invoke_added="    if shape_ok and code == 0:\n        put(expected[2], PHASE_AT, 2)\n"
    replay_added="            if shape_ok and code == 0:\n                put(expected[2], PHASE_AT, 2)\n"
    assert new_invoke.count(invoke_added)==1 and new_replay.count(replay_added)==1
    assert new_invoke.replace(invoke_added,"")==old_invoke
    assert new_replay.replace(replay_added,"")==old_replay
    return dict(original_test=identity(Path(prior.__file__)),inverse_functions=["invoke","verify_saved"],
                only_semantic_change="on full-width zero, final startup phase is 2")

def variants(raw):
    def change(old,new):
        old,new=old.encode(),new.encode()
        assert raw.count(old)==1,(old,raw.count(old))
        result=raw.replace(old,new)
        assert result!=raw
        return result
    publish='  phase_written:u32 = call(state,phase_at,phase_two) {"function":"memory_commit_write_word"}\n'
    rows={}
    rows["missing-publication"]=change(publish,"")
    rows["inverted-success"]=change(
        "  branch admitted publish(startup,status) complete(status)\n",
        "  branch admitted complete(status) publish(startup,status)\n")
    rows["wrong-phase"]=change('  phase_two:u64 = const() {"value":2}\n',
                               '  phase_two:u64 = const() {"value":3}\n')
    rows["wrong-offset"]=change('  phase_at:usize = const() {"value":48}\n',
                                '  phase_at:usize = const() {"value":56}\n')
    rows["truncated-decision"]=change("  admitted:bool = compare.eq(status,zero)\n",
        '  decision_low:u32 = int.cast(status) {"mode":"wrap"}\n'
        '  decision_wide:u64 = int.cast(decision_low) {"mode":"wrap"}\n'
        "  admitted:bool = compare.eq(decision_wide,zero)\n")
    rows["truncated-return"]=change(
        '  status:u64 = call(low,extra,startup) {"function":"native_disk_init_memory_admit"}\n',
        '  observed:u64 = call(low,extra,startup) {"function":"native_disk_init_memory_admit"}\n'
        '  narrow:u32 = int.cast(observed) {"mode":"wrap"}\n'
        '  status:u64 = int.cast(narrow) {"mode":"wrap"}\n')
    rows["early-publication"]=change(
        '  status:u64 = call(low,extra,startup) {"function":"native_disk_init_memory_admit"}\n',
        '  before_at:usize = const() {"value":48}\n'
        '  before_two:u64 = const() {"value":2}\n'
        '  before_written:u32 = call(startup,before_at,before_two) {"function":"memory_commit_write_word"}\n'
        '  status:u64 = call(low,extra,startup) {"function":"native_disk_init_memory_admit"}\n')
    rows["cleared-counter"]=change(publish,publish+
        '  count_at:usize = const() {"value":160}\n'
        '  count_zero:u64 = const() {"value":0}\n'
        '  counter_written:u32 = call(state,count_at,count_zero) {"function":"memory_commit_write_word"}\n')
    return rows

def controlled_link(built,output,obj):
    output.mkdir()
    ld=Path(shutil.which("ld")).resolve()
    shared=output/"controlled.so"
    inputs=[built["native"]["path"],built["retained"][0]["object"]["path"],str(obj)]
    hashes=[built["native"]["object_sha256"],built["retained"][0]["object"]["sha256"],sha(obj.read_bytes())]
    with native.original.prior.sealed_objects(inputs,hashes) as sealed:
        argv=[str(ld),"-shared","-Bsymbolic","-z","noexecstack","-o",str(shared),*sealed["paths"]]
        done=subprocess.run(argv,capture_output=True,timeout=60,pass_fds=sealed["descriptors"])
        native.original.prior.verify_originals(inputs,sealed["payloads"])
        seal_record=dict(object_sha256=sealed["sha256"],seals=sealed["seals"])
    for channel in ("stdout","stderr"):(output/channel).write_bytes(getattr(done,channel))
    assert done.returncode==0,done.stderr
    library,function,reread=prior.load_function(shared,author.EXPORT)
    library.configure.argtypes=[C.c_void_p,C.c_void_p,C.c_void_p,C.c_size_t,C.c_uint64]
    library.configure.restype=None
    library.observations.argtypes,library.observations.restype=[],C.c_uint64
    receipt=dict(library=identity(shared),ld=identity(ld),argv=list(map(str,argv)),returncode=done.returncode,
                 stdout=identity(output/"stdout"),stderr=identity(output/"stderr"),sealed_inputs=seal_record,
                 scope="two real HIA owners and an instrumented lower-provider C test double")
    return library,function,reread,receipt

def negative_replay(report):
    index=json.loads(Path(report["blobs"]["index"]["path"]).read_bytes())
    def payload(ref,role):
        item=index["blobs"][ref["sha256"]]
        packed=item["compressed"];assert identity(packed["path"])==packed
        raw=gzip.decompress(Path(packed["path"]).read_bytes())
        assert len(raw)==ref["bytes"]==item["bytes"] and sha(raw)==ref["sha256"]
        assert raw[:32]==bytes([0x51+role])*32 and raw[-32:]==bytes([0xa1+role])*32
        return raw[32:-32]
    with gzip.open(report["trace"]["path"],"rt") as stream:
        refs={row["label"]:row for row in map(json.loads,stream)}
    assert {row["variant"] for row in report["mutations"]}==set(variants(author.module()))
    for row in report["mutations"]:
        reference_row=refs[row["reference_label"]]
        before=[payload(x["before"],i) for i,x in enumerate(row["roots"])]
        after=[payload(x["after"],i) for i,x in enumerate(row["roots"])]
        expected_before=[payload(x["before"],i) for i,x in enumerate(reference_row["roots"])]
        expected_after=[payload(x["after"],i) for i,x in enumerate(reference_row["roots"])]
        assert before==expected_before
        assert row["expected_return"]==reference_row["actual"]==reference_row["expected"]
        changed=row["actual"]!=row["expected_return"] or after!=expected_after
        assert changed and row["detected"] is True
        assert row["declared_lengths"]==reference_row["declared_lengths"]
        assert row["guard_bytes"]==192 and row["loaded_text_unchanged"] is True
        assert row["instrumented_provider_entries"]==reference_row["expected_provider_entries"]
    return dict(status="PASS",compiled_incorrect_owners=len(report["mutations"]),new_native_executions=0)

def replay_all(report):
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    assert report["source_derivation"]==derivation_check()
    assert report["runtime_qualified"] is False and report["guest_executions"]==0
    assert report["full_linux_acceptance"]=="HOLD"
    for name,row in report["source_inputs"].items():
        assert identity(ROOT/name)==row
        assert sha((Path(report["output"])/"inputs"/name).read_bytes())==row["sha256"]
    for row in report["tools"].values():assert identity(row["path"])==row
    for row in report["artifacts"].values():assert identity(row["path"])==row
    for name,row in report["native_reports"].items():
        assert identity(row["path"])==row
        value=json.loads(Path(row["path"]).read_bytes())
        native.verify(value)
        assert value["variant"]==name and value["status"]=="COMPILED"
        raw=Path(value["variant_source"]["path"]).read_bytes()
        expected=author.module() if name=="production" else variants(author.module())[name]
        assert raw==expected and sha(raw)==value["native"]["source_sha256"]
        for obj,digest in zip(value["graph"]["object_paths"],value["graph"]["object_sha256"],strict=True):
            assert sha(Path(obj).read_bytes())==digest
        assert identity(value["shared_library"]["path"])==value["shared_library"]
    positive=verify_saved(report);negative=negative_replay(report)
    assert report["new_hia_compiler_invocations"]==2*len(report["native_reports"])
    assert report["new_native_prelink_invocations"]==len(report["native_reports"])
    return dict(status="PASS",positive=positive,negative=negative,
                new_native_executions=0,new_guest_executions=0)

def deny_execution(event,args):
    if event in ("ctypes.dlopen","ctypes.dlsym","subprocess.Popen","os.system","os.exec","os.posix_spawn"):
        raise RuntimeError("Saved replay cannot execute native or external code: "+event)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-report",type=Path)
    for name in ("original-report","core-compiler","disjoint-compiler-dir","output"):
        parser.add_argument("--"+name,type=Path)
    args=parser.parse_args()
    if args.verify_report is not None:
        assert all(getattr(args,k) is None for k in ("original_report","core_compiler","disjoint_compiler_dir","output"))
        sys.addaudithook(deny_execution)
        result=replay_all(json.loads(args.verify_report.read_bytes()))
        print(json.dumps(result,sort_keys=True));return
    assert all(getattr(args,k) is not None for k in ("original_report","core_compiler","disjoint_compiler_dir","output"))
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),runtime_qualified=False,
                guest_executions=0,full_linux_acceptance="HOLD",mutations=[],native_reports={})
    try:
        report["source_derivation"]=derivation_check()
        paths=set(native.source_paths())|{Path(__file__).resolve(),Path(prior.__file__).resolve()}
        report["source_inputs"]={str(p.relative_to(ROOT)):identity(p) for p in sorted(paths)}
        for name,row in report["source_inputs"].items():
            target=output/"inputs"/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((ROOT/name).read_bytes());assert sha(target.read_bytes())==row["sha256"]
        report["tools"]={name:identity(Path(shutil.which(name)).resolve()) for name in ("cc","ld")}
        report["tools"]["python"]=identity(Path(sys.executable).resolve())
        built=native.build(output/"production",original_report=args.original_report,
                           core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir)
        report["native_reports"]["production"]=identity(output/"production"/"report.json")
        real,function,reread_real=prior.load_function(built["shared_library"]["path"],author.EXPORT)
        provider_library,provider,reread_provider=prior.load_function(built["shared_library"]["path"],native.original.memory.MEMORY_EXPORT)
        src=output/"provider-control.c";obj=output/"provider-control.o";src.write_text(prior.DOUBLES)
        argv=[report["tools"]["cc"]["path"],"-O2","-Wall","-Wextra","-Werror","-fPIC","-fno-stack-protector","-c",str(src),"-o",str(obj)]
        done=subprocess.run(argv,capture_output=True,timeout=60)
        (output/"cc.stdout").write_bytes(done.stdout);(output/"cc.stderr").write_bytes(done.stderr)
        assert done.returncode==0,done.stderr
        report["control_compile"]=dict(argv=argv,returncode=done.returncode,source=identity(src),object=identity(obj),
            stdout=identity(output/"cc.stdout"),stderr=identity(output/"cc.stderr"))
        controlled,control,reread_control,control_receipt=controlled_link(built,output/"control-production",obj)
        report["control_libraries"]={"production":control_receipt}
        rows=[];blobs=prior.BlobStore(output);rereads=[reread_real,reread_provider,reread_control]
        keepalive=[real,provider_library,controlled]
        with gzip.open(output/"calls.jsonl.gz","wt",encoding="utf-8") as stream:
            for case in prior.real_cases():
                row,after=invoke(function,provider,case,stream,blobs);rows.append(row)
                if case.get("replay"):
                    assert row["actual"]==0
                    row,_=invoke(function,provider,dict(label=case["label"]+"-replay",before=after),stream,blobs)
                    assert row["actual"]==(-16)&MASK;rows.append(row)
            base=prior.fixture("control-base")
            statuses=(0,1,8,0xffffffff,0x100000000,0x8000000000000000,0xdeadbeef01234567,MASK-21,MASK-15,MASK)
            for status in statuses:
                for count in (0,7,MASK):
                    for extra_size in (0,1,len(base["before"][1]),MASK):
                        case=prior.changed(base,f"controlled-{status}-{count}-{extra_size}",2,COUNT_AT,count)
                        case.update(control=status,lengths=[LOW_BYTES,extra_size,STARTUP_BYTES])
                        row,_=invoke(control,None,case,stream,blobs,controlled);rows.append(row)
            for root,wanted in ((0,LOW_BYTES),(2,STARTUP_BYTES)):
                for length in (0,wanted-1,wanted+1,wanted+(1<<32),MASK):
                    lengths=list(map(len,base["before"]));lengths[root]=length
                    case=dict(label=f"controlled-shape-{root}-{length}",before=base["before"],lengths=lengths,control=0)
                    row,_=invoke(control,None,case,stream,blobs,controlled);rows.append(row)
            for name,raw in variants(author.module()).items():
                altered=native.build(output/("mutant-"+name),original_report=args.original_report,
                    core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir,raw=raw,variant=name)
                report["native_reports"][name]=identity(output/("mutant-"+name)/"report.json")
                library,subject,reread,receipt=controlled_link(altered,output/("control-"+name),obj)
                report["control_libraries"][name]=receipt;keepalive.append(library);rereads.append(reread)
                status=0x100000000 if name in ("truncated-decision","truncated-return") else 0
                lengths=list(map(len,base["before"]))
                if name=="early-publication":lengths[0]=0
                case=dict(label="mutation-reference-"+name,before=base["before"],lengths=lengths,control=status)
                row,expected=invoke(control,None,case,stream,blobs,controlled);rows.append(row)
                roots=roots_for(case["before"])
                library.configure(*(r.pointer for r in roots),lengths[1],status)
                actual=int(subject(*arguments(roots,lengths)))
                after=[r.read() for r in roots]
                observations=int(library.observations())
                assert observations>>32==0
                entries=observations&0xffffffff
                assert entries==row["expected_provider_entries"]
                detected=actual!=row["actual"] or after!=expected
                assert detected,name
                reread()
                report["mutations"].append(dict(variant=name,reference_label=case["label"],
                    detected=True,actual=actual,expected_return=row["actual"],declared_lengths=lengths,
                    roots=[r.record(blobs) for r in roots],guard_bytes=192,
                    instrumented_provider_entries=entries,loaded_text_unchanged=True))
        for reread in rereads:reread()
        for name,item in report["native_reports"].items():
            native.verify(json.loads(Path(item["path"]).read_bytes()))
            assert identity(item["path"])==item
        real_rows=[row for row in rows if row["controlled_provider_status"] is None]
        control_rows=[row for row in rows if row["controlled_provider_status"] is not None]
        direct=sum(row["direct_provider_calls"] for row in rows)
        report.update(status="PASS",coordinator_calls=len(rows),real_coordinator_calls=len(real_rows),
            controlled_coordinator_calls=len(control_rows),direct_original_provider_calls=direct,
            explicit_hia_entry_invocations=len(rows)+direct+len(report["mutations"]),
            successful_real_cases=sum(row["actual"]==0 for row in real_rows),
            real_provider_refusals=sum(row["direct_provider_status"] not in (None,0) for row in real_rows),
            real_shape_refusals=sum(row["expected_provider_entries"]==0 for row in real_rows),
            replay_refusals=sum(row["label"].endswith("-replay") for row in real_rows),
            exact_coordinator_root_bytes=sum(row["exact_root_bytes"] for row in rows),
            exact_guard_bytes=sum(row["exact_guard_bytes"] for row in rows),
            trace=identity(output/"calls.jsonl.gz"),blobs=blobs.finish(),cases=rows,
            new_hia_compiler_invocations=2*len(report["native_reports"]),
            new_native_prelink_invocations=len(report["native_reports"]),
            compiled_incorrect_owners_detected=len(report["mutations"]),
            original_five_objects_preserved=True,complete_loaded_text_unchanged=True)
        files=[src,obj,output/"cc.stdout",output/"cc.stderr"]
        for receipt in report["control_libraries"].values():
            files.extend(Path(receipt[k]["path"]) for k in ("library","stdout","stderr"))
        report["artifacts"]={str(p.relative_to(output)):identity(p) for p in files}
        report["saved_replay"]=replay_all(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:
        native.write_json(output/"report.json",report)
    keys=("status","coordinator_calls","real_coordinator_calls","controlled_coordinator_calls",
          "direct_original_provider_calls","explicit_hia_entry_invocations","successful_real_cases",
          "real_provider_refusals","real_shape_refusals","replay_refusals",
          "compiled_incorrect_owners_detected","new_hia_compiler_invocations","new_native_prelink_invocations")
    print(json.dumps({k:report[k] for k in keys},sort_keys=True))

if __name__=="__main__":
    main()
