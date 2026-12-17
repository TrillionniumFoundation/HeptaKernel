
import ast,builtins,copy,hashlib,json,struct,sys,tempfile,time,types
from pathlib import Path
source=json.loads("\"#!/usr/bin/env python3\\n# SPDX-License-Identifier: GPL-2.0-only\\n\\\"\\\"\\\"Recheck saved NONBLOCK guest observations and replay their exact Linux inputs.\\n\\nThis runs four pinned Linux reference boots against the unchanged observer\\nELFs and input bytes from an already completed four-boot HeptaKernel campaign.\\nThe original guest reports, disks, memory dumps and sources are read only.\\n\\\"\\\"\\\"\\nfrom __future__ import annotations\\nimport argparse, json, sys, tempfile, time\\nfrom pathlib import Path\\nif sys.flags.optimize or not __debug__:\\n    raise SystemExit(\\\"Exact history qualification requires assertions\\\")\\nROOT = Path(__file__).resolve().parents[1]\\nsys.path[:0] = [str(ROOT / \\\"tests\\\"), str(ROOT / \\\"tools\\\")]\\nimport linux_nonblock_pinned_history_reference as pinned\\nimport test_disk_init_nonblock_runtime as guest\\nsha, identity, save = pinned.sha, pinned.identity, pinned.save\\nSCHEMA = \\\"heptakernel.disk-init-nonblock-pinned-histories.v1\\\"\\n\\n\\ndef verify_original_artifacts(report):\\n    output = Path(report[\\\"output\\\"]).resolve()\\n    item = report[\\\"artifact_manifest\\\"]\\n    path = Path(item[\\\"path\\\"]).resolve()\\n    assert path == output / \\\"artifact-manifest.json\\\"\\n    raw = path.read_bytes()\\n    assert sha(raw) == item[\\\"sha256\\\"] and item[\\\"all_artifacts_reread\\\"] is True\\n    records = json.loads(raw)\\n    assert len(records) == item[\\\"files\\\"]\\n    actual_names = set()\\n    total = 0\\n    for current in sorted(output.rglob(\\\"*\\\")):\\n        assert not current.is_symlink(), str(current)\\n        if not current.is_file() or current.name in (\\\"report.json\\\", \\\"artifact-manifest.json\\\"):\\n            continue\\n        name = current.relative_to(output).as_posix()\\n        data = current.read_bytes()\\n        assert records[name] == dict(bytes=len(data), sha256=sha(data)), name\\n        actual_names.add(name)\\n        total += len(data)\\n    assert actual_names == set(records)\\n    return dict(status=\\\"VERIFIED\\\", manifest=identity(path), files=len(records),\\n                complete_artifact_bytes_reread=total, original_files_modified=False)\\n\\n\\ndef checked_guest(path):\\n    path = Path(path).resolve()\\n    report = json.loads(path.read_bytes())\\n    assert report[\\\"schema\\\"] == guest.SCHEMA and report[\\\"status\\\"] == \\\"PASS\\\"\\n    assert report[\\\"nonblock_guest_qualified\\\"] is True\\n    assert report[\\\"runtime_qualified\\\"] is False and report[\\\"full_linux_acceptance\\\"] == \\\"HOLD\\\"\\n    assert report[\\\"guest_boots\\\"] == 4 and report[\\\"actual_syscalls\\\"] == 158\\n    assert report[\\\"completed_returns\\\"] == 154 and report[\\\"real_terminal_syscalls\\\"] == 4\\n    assert report[\\\"new_pinned_reference_boots\\\"] == 0\\n    cases = report[\\\"results\\\"]\\n    assert len(cases) == 4\\n    assert {(item[\\\"case\\\"][\\\"board\\\"], item[\\\"case\\\"][\\\"variant\\\"]) for item in cases} == {\\n        (\\\"pc\\\", \\\"a\\\"), (\\\"pc\\\", \\\"b\\\"), (\\\"q35\\\", \\\"a\\\"), (\\\"q35\\\", \\\"b\\\")}\\n    assert all(item[\\\"status\\\"] == \\\"PASS\\\" and item[\\\"disk_unchanged\\\"] is True for item in cases)\\n    assert all(item[\\\"runtime_image\\\"] == report[\\\"runtime_image\\\"] for item in cases)\\n    assert report[\\\"guest_memory_or_register_injection\\\"] is False\\n    built = guest.verify_inputs(report)\\n    guest.require_candidate(built)\\n    artifacts = verify_original_artifacts(report)\\n    return report, built, artifacts\\n\\n\\ndef bind_original_history(case):\\n    linux = case[\\\"linux\\\"]\\n    path = Path(linux[\\\"output\\\"]).resolve() / \\\"report.json\\\"\\n    saved = json.loads(path.read_bytes())\\n    assert saved == linux\\n    pinned.history.verify_saved(saved)\\n    rows = json.loads(Path(saved[\\\"plan\\\"][\\\"path\\\"]).read_bytes())\\n    program = case[\\\"program\\\"]\\n    assert rows == program[\\\"plan\\\"]\\n    assert len(rows) == {\\\"a\\\": 38, \\\"b\\\": 41}[case[\\\"case\\\"][\\\"variant\\\"]]\\n    packed = b\\\"\\\".join(pinned.history.encoded_row(row) for row in rows)\\n    assert Path(program[\\\"syscall_plan\\\"][\\\"path\\\"]).read_bytes() == packed\\n    linked = guest.support.elf(Path(program[\\\"linked\\\"][\\\"path\\\"]).read_bytes())\\n    code = linked[\\\"sections\\\"][\\\".text\\\"][\\\"data\\\"]\\n    symbols = linked[\\\"symbols\\\"]\\n    assert linked[\\\"sections\\\"][\\\".text\\\"][\\\"address\\\"] == linked[\\\"entry\\\"] == symbols[\\\"_start\\\"][\\\"value\\\"] == program[\\\"entry\\\"]\\n    first = symbols[\\\"user_plan\\\"][\\\"value\\\"] - program[\\\"entry\\\"]\\n    last = symbols[\\\"user_plan_end\\\"][\\\"value\\\"] - program[\\\"entry\\\"]\\n    assert 0 <= first < last <= len(code) and last - first == len(packed)\\n    assert code[first:last] == packed\\n    assert len(code) == program[\\\"code_bytes\\\"] and sha(code) == program[\\\"code_sha256\\\"]\\n    image = Path(program[\\\"path\\\"]).read_bytes()\\n    entry = program[\\\"entry_offset\\\"]\\n    assert image[entry:entry + len(code)] == code\\n    payloads = []\\n    for name, record in zip((\\\"/vfs/alpha.bin\\\", \\\"/vfs/beta.bin\\\"), saved[\\\"files\\\"], strict=True):\\n        original = case[\\\"fixture\\\"][\\\"files\\\"][name]\\n        data = Path(original[\\\"payload_path\\\"]).read_bytes()\\n        assert len(data) == original[\\\"size\\\"] and sha(data) == original[\\\"sha256\\\"]\\n        assert data == Path(record[\\\"initial\\\"][\\\"path\\\"]).read_bytes()\\n        payloads.append(data)\\n    assert Path(saved[\\\"inputs\\\"][\\\"path\\\"]).read_bytes() == pinned.history.encode(rows, payloads)\\n    assert saved[\\\"actual_process_returncode\\\"] == case[\\\"observations\\\"][\\\"actual_exit_status\\\"] == rows[-1][\\\"rdi\\\"]\\n    return path, saved\\n\\n\\ndef replay_saved_guest(output, case, built, original_output):\\n    \\\"\\\"\\\"Re-evaluate the original immutable QMP bytes in a separate directory.\\\"\\\"\\\"\\n    output = Path(output)\\n    output.mkdir()\\n    original = Path(original_output) / case[\\\"case\\\"][\\\"name\\\"]\\n    logs = {}\\n    for name in (\\\"debug.log\\\", \\\"hardware.log\\\"):\\n        source, destination = original / name, output / name\\n        raw = source.read_bytes()\\n        destination.write_bytes(raw)\\n        assert destination.read_bytes() == raw\\n        logs[name] = dict(original=identity(source), replay=identity(destination))\\n    observed = guest.observe(output, built, case[\\\"fixture\\\"], case[\\\"machine\\\"], case[\\\"linux\\\"])\\n    assert json.loads(json.dumps(observed)) == case[\\\"observations\\\"]\\n    return dict(status=\\\"MATCH\\\", output=str(output), logs=logs,\\n                observations=identity(output / \\\"observations.json\\\"),\\n                buffer_comparisons=identity(output / \\\"full-buffer-comparisons.json\\\"),\\n                semantic_witnesses=identity(output / \\\"semantic-witnesses.json\\\"),\\n                original_qmp_dumps_reread=True, original_guest_executions_added=0)\\n\\n\\ndef extra_source_paths():\\n    return {Path(__file__).resolve(), Path(pinned.__file__).resolve(), pinned.SOURCE.resolve()}\\n\\n\\ndef verify_saved(report):\\n    if isinstance(report, (str, Path)):\\n        report = json.loads(Path(report).read_bytes())\\n    assert report[\\\"schema\\\"] == SCHEMA and report[\\\"status\\\"] == \\\"PASS\\\"\\n    assert report[\\\"same_history_pinned_linux_qualified\\\"] is True\\n    assert report[\\\"new_heptakernel_guest_executions\\\"] == report[\\\"new_host_history_executions\\\"] == 0\\n    assert report[\\\"pinned_linux_boots\\\"] == 4 and report[\\\"pinned_history_syscalls\\\"] == 158\\n    assert report[\\\"completed_pinned_returns\\\"] == 154 and report[\\\"exact_non_mmap_returns\\\"] == 150\\n    assert report[\\\"runtime_qualified\\\"] is False and report[\\\"full_linux_acceptance\\\"] == \\\"HOLD\\\"\\n    assert identity(report[\\\"original_guest_report\\\"][\\\"path\\\"]) == report[\\\"original_guest_report\\\"]\\n    original, built, artifacts = checked_guest(report[\\\"original_guest_report\\\"][\\\"path\\\"])\\n    assert original[\\\"runtime_report\\\"] == report[\\\"original_runtime_report\\\"]\\n    assert original[\\\"runtime_image\\\"] == report[\\\"original_runtime_image\\\"]\\n    assert artifacts == report[\\\"original_artifacts_readback\\\"]\\n    original_output = Path(original[\\\"output\\\"]).resolve()\\n    assert not Path(report[\\\"output\\\"]).resolve().is_relative_to(original_output)\\n    assert set(report[\\\"extra_source_inputs\\\"]) == {str(p) for p in extra_source_paths()}\\n    for path, item in report[\\\"extra_source_inputs\\\"].items():\\n        assert identity(path) == {key:item[key] for key in (\\\"path\\\", \\\"bytes\\\", \\\"sha256\\\")}\\n        assert identity(item[\\\"snapshot\\\"][\\\"path\\\"]) == item[\\\"snapshot\\\"]\\n        assert item[\\\"snapshot\\\"][\\\"sha256\\\"] == item[\\\"sha256\\\"]\\n        assert item[\\\"snapshot\\\"][\\\"bytes\\\"] == item[\\\"bytes\\\"]\\n    assert set(report[\\\"tools\\\"]) == {\\\"python\\\", \\\"qemu\\\", \\\"qemu_binary\\\"}\\n    for item in report[\\\"tools\\\"].values():\\n        assert identity(item[\\\"path\\\"]) == item\\n    assert report[\\\"tools\\\"][\\\"qemu_binary\\\"][\\\"sha256\\\"] == pinned.QEMU_SHA256\\n    assert len(report[\\\"cases\\\"]) == len(original[\\\"results\\\"]) == 4\\n    normalized, buffer_bytes, exact_returns = 0, 0, 0\\n    for record, case in zip(report[\\\"cases\\\"], original[\\\"results\\\"], strict=True):\\n        assert record[\\\"case\\\"] == case[\\\"case\\\"]\\n        host_path, host = bind_original_history(case)\\n        assert identity(host_path) == record[\\\"original_host_history_report\\\"]\\n        assert host[\\\"init\\\"] == record[\\\"unchanged_observer\\\"]\\n        assert host[\\\"inputs\\\"] == record[\\\"unchanged_inputs\\\"]\\n        replay = record[\\\"saved_guest_replay\\\"]\\n        name = case[\\\"case\\\"][\\\"name\\\"]\\n        assert name == case[\\\"case\\\"][\\\"board\\\"] + \\\"-\\\" + case[\\\"case\\\"][\\\"variant\\\"]\\n        expected_output = Path(report[\\\"output\\\"]).resolve() / (\\\"saved-\\\" + name)\\n        assert Path(replay[\\\"output\\\"]).resolve() == expected_output\\n        assert replay[\\\"status\\\"] == \\\"MATCH\\\" and replay[\\\"original_guest_executions_added\\\"] == 0\\n        assert replay[\\\"original_qmp_dumps_reread\\\"] is True\\n        assert set(replay[\\\"logs\\\"]) == {\\\"debug.log\\\", \\\"hardware.log\\\"}\\n        for log_name, item in replay[\\\"logs\\\"].items():\\n            assert Path(item[\\\"original\\\"][\\\"path\\\"]).resolve() == original_output / name / log_name\\n            assert Path(item[\\\"replay\\\"][\\\"path\\\"]).resolve() == expected_output / log_name\\n            assert identity(item[\\\"original\\\"][\\\"path\\\"]) == item[\\\"original\\\"]\\n            assert identity(item[\\\"replay\\\"][\\\"path\\\"]) == item[\\\"replay\\\"]\\n            assert item[\\\"original\\\"][\\\"sha256\\\"] == item[\\\"replay\\\"][\\\"sha256\\\"]\\n            assert item[\\\"original\\\"][\\\"bytes\\\"] == item[\\\"replay\\\"][\\\"bytes\\\"]\\n        derived = dict(observations=\\\"observations.json\\\",\\n                       buffer_comparisons=\\\"full-buffer-comparisons.json\\\",\\n                       semantic_witnesses=\\\"semantic-witnesses.json\\\")\\n        for key, filename in derived.items():\\n            assert Path(replay[key][\\\"path\\\"]).resolve() == expected_output / filename\\n            assert identity(replay[key][\\\"path\\\"]) == replay[key]\\n        assert json.loads(Path(replay[\\\"observations\\\"][\\\"path\\\"]).read_bytes()) == case[\\\"observations\\\"]\\n        # Recompute from the original immutable QMP bytes on every saved read.\\n        # Scratch files stay outside both original and saved artifact trees.\\n        temporary_parent = Path(tempfile.gettempdir()).resolve()\\n        assert not temporary_parent.is_relative_to(original_output)\\n        assert not temporary_parent.is_relative_to(Path(report[\\\"output\\\"]).resolve())\\n        with tempfile.TemporaryDirectory(prefix=\\\"heptakernel-nonblock-readback-\\\") as scratch:\\n            recomputed = replay_saved_guest(Path(scratch) / name, case, built, original_output)\\n            for key in derived:\\n                assert Path(recomputed[key][\\\"path\\\"]).read_bytes() == Path(replay[key][\\\"path\\\"]).read_bytes()\\n        assert identity(record[\\\"pinned_report\\\"][\\\"path\\\"]) == record[\\\"pinned_report\\\"]\\n        reference = json.loads(Path(record[\\\"pinned_report\\\"][\\\"path\\\"]).read_bytes())\\n        verified = pinned.verify_saved(reference)\\n        assert verified == record[\\\"pinned_saved_readback\\\"]\\n        assert reference[\\\"board\\\"] == case[\\\"case\\\"][\\\"board\\\"]\\n        assert reference[\\\"host_history_report\\\"] == record[\\\"original_host_history_report\\\"]\\n        assert reference[\\\"observer\\\"] == host[\\\"init\\\"] and reference[\\\"inputs\\\"] == host[\\\"inputs\\\"]\\n        assert reference[\\\"selected_reference\\\"] == original[\\\"linux_reference\\\"]\\n        assert reference[\\\"tools\\\"][\\\"qemu\\\"] == report[\\\"tools\\\"][\\\"qemu\\\"]\\n        assert reference[\\\"tools\\\"][\\\"qemu_binary\\\"] == report[\\\"tools\\\"][\\\"qemu_binary\\\"]\\n        assert reference[\\\"comparison\\\"][\\\"actual_exit_status\\\"] == case[\\\"observations\\\"][\\\"actual_exit_status\\\"]\\n        assert reference[\\\"comparison\\\"][\\\"normalized_return_indices\\\"] == [0]\\n        normalized += 1\\n        buffer_bytes += verified[\\\"complete_buffer_bytes\\\"]\\n        exact_returns += verified[\\\"exact_return_values\\\"]\\n    assert (normalized, buffer_bytes, exact_returns) == (4, 158 * 4096, 150)\\n    assert report[\\\"complete_reference_buffer_bytes\\\"] == buffer_bytes\\n    assert report[\\\"normalized_mmap_returns\\\"] == normalized\\n    assert report[\\\"metadata_rejections\\\"] == 64 and report[\\\"raw_corruption_rejections\\\"] == 40\\n    assert report[\\\"started_monotonic_ns\\\"] < report[\\\"finished_monotonic_ns\\\"]\\n    return dict(status=\\\"VERIFIED\\\", original_heptakernel_boots_rechecked=4,\\n                pinned_linux_boots=4, matched_target_history_syscalls=158,\\n                exact_non_mmap_returns=150, independently_checked_mmap_returns=4,\\n                complete_reference_buffer_bytes=buffer_bytes, actual_child_exits=4,\\n                full_original_guest_artifact_set_reread=True,\\n                new_executions_during_readback=0, runtime_qualified=False)\\n\\n\\ndef run(output, guest_report, qemu, qemu_binary):\\n    output = Path(output).resolve()\\n    guest_report = Path(guest_report).resolve()\\n    original, built, artifacts = checked_guest(guest_report)\\n    original_output = Path(original[\\\"output\\\"]).resolve()\\n    assert not output.is_relative_to(original_output), \\\"output must be outside original guest artifacts\\\"\\n    assert not output.exists() and not output.is_symlink()\\n    qemu, qemu_binary = Path(qemu).resolve(), Path(qemu_binary).resolve()\\n    output.mkdir(parents=True, exist_ok=False)\\n    report = dict(schema=SCHEMA, status=\\\"FAIL\\\", output=str(output),\\n                  same_history_pinned_linux_qualified=False, cases=[],\\n                  new_heptakernel_guest_executions=0, new_host_history_executions=0,\\n                  pinned_linux_boots=0, runtime_qualified=False, full_linux_acceptance=\\\"HOLD\\\",\\n                  started_monotonic_ns=time.monotonic_ns())\\n    def checkpoint():\\n        save(output / \\\"report.json\\\", report)\\n    checkpoint()\\n    try:\\n        sources = {}\\n        for index, path in enumerate(sorted(extra_source_paths())):\\n            item = identity(path)\\n            snapshot = output / \\\"sources\\\" / (\\\"%02d-\\\" % index + path.name)\\n            snapshot.parent.mkdir(exist_ok=True)\\n            snapshot.write_bytes(path.read_bytes())\\n            sources[str(path)] = dict(item, snapshot=identity(snapshot))\\n        report.update(original_guest_report=identity(guest_report),\\n            original_runtime_report=original[\\\"runtime_report\\\"],\\n            original_runtime_image=original[\\\"runtime_image\\\"],\\n            original_artifacts_readback=artifacts, extra_source_inputs=sources,\\n            tools=dict(python=identity(sys.executable), qemu=identity(qemu),\\n                       qemu_binary=identity(qemu_binary)))\\n        assert report[\\\"tools\\\"][\\\"qemu_binary\\\"][\\\"sha256\\\"] == pinned.QEMU_SHA256\\n        checkpoint()\\n        for case in original[\\\"results\\\"]:\\n            name = case[\\\"case\\\"][\\\"name\\\"]\\n            assert name == case[\\\"case\\\"][\\\"board\\\"] + \\\"-\\\" + case[\\\"case\\\"][\\\"variant\\\"]\\n            host_path, host = bind_original_history(case)\\n            replay = replay_saved_guest(output / (\\\"saved-\\\" + name), case, built, original[\\\"output\\\"])\\n            pinned_output = output / (\\\"pinned-\\\" + name)\\n            observed = pinned.run(pinned_output, host_path, qemu, qemu_binary, case[\\\"case\\\"][\\\"board\\\"])\\n            verified = pinned.verify_saved(observed)\\n            report[\\\"cases\\\"].append(dict(case=case[\\\"case\\\"],\\n                original_host_history_report=identity(host_path),\\n                unchanged_observer=host[\\\"init\\\"], unchanged_inputs=host[\\\"inputs\\\"],\\n                saved_guest_replay=replay, pinned_report=identity(pinned_output / \\\"report.json\\\"),\\n                pinned_saved_readback=verified))\\n            report[\\\"pinned_linux_boots\\\"] = len(report[\\\"cases\\\"])\\n            checkpoint()\\n        assert identity(guest_report) == report[\\\"original_guest_report\\\"]\\n        assert verify_original_artifacts(original) == artifacts\\n        report.update(status=\\\"PASS\\\", same_history_pinned_linux_qualified=True,\\n            pinned_history_syscalls=158, completed_pinned_returns=154, exact_non_mmap_returns=150,\\n            complete_reference_buffer_bytes=158 * 4096, normalized_mmap_returns=4,\\n            raw_corruption_rejections=40, metadata_rejections=64,\\n            finished_monotonic_ns=time.monotonic_ns())\\n        checkpoint()\\n        report[\\\"complete_saved_readback\\\"] = verify_saved(report)\\n    except BaseException as error:\\n        report.update(status=\\\"FAIL\\\", same_history_pinned_linux_qualified=False, error=repr(error))\\n        raise\\n    finally:\\n        checkpoint()\\n    return report\\n\\n\\ndef main():\\n    parser = argparse.ArgumentParser(description=__doc__)\\n    for name in (\\\"output\\\", \\\"guest-report\\\", \\\"qemu\\\", \\\"qemu-binary\\\"):\\n        parser.add_argument(\\\"--\\\" + name, type=Path, required=True)\\n    args = parser.parse_args()\\n    report = run(args.output, args.guest_report, args.qemu, args.qemu_binary)\\n    print(json.dumps({key:report[key] for key in (\\n        \\\"schema\\\", \\\"status\\\", \\\"same_history_pinned_linux_qualified\\\", \\\"pinned_linux_boots\\\",\\n        \\\"pinned_history_syscalls\\\", \\\"exact_non_mmap_returns\\\", \\\"complete_saved_readback\\\")}, sort_keys=True))\\n\\n\\nif __name__ == \\\"__main__\\\":\\n    main()\\n\"")
tree=ast.parse(source,filename="tests/test_disk_init_nonblock_pinned_history.py")
compile(tree,"tests/test_disk_init_nonblock_pinned_history.py","exec")
raw=source.encode()
assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="25047350f26d0e49e018dc7d96e8ec4dda991d74"
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
writes=[]
def save(path,obj):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,sort_keys=True,indent=2)+"\n");writes.append(str(path))
def strict_zip(*values,strict=False):
    # Harness-only compatibility for Mac Python3.9; source remains unchanged.
    if strict:
        values=tuple(tuple(value) for value in values)
        if len({len(value) for value in values})>1:raise ValueError("zip lengths differ")
    return builtins.zip(*values)
def snapshot(root):
    return {str(path.relative_to(root)):("directory" if path.is_dir() else identity(path))
        for path in sorted(root.rglob("*"))}
def fn(name):return next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
observer_calls=[];pinned_calls=[];refusals=[]
def rejected(name,callback):
    before=len(observer_calls)
    try:callback()
    except AssertionError:pass
    else:raise AssertionError(("malformed metadata accepted",name))
    refusals.append(dict(name=name,observer_stub_calls=len(observer_calls)-before))
with tempfile.TemporaryDirectory(prefix="hepta-pinned-readback-control-") as temp:
    root=Path(temp).resolve();old=root/"original";out=root/"new";extra=root/"extra"
    old.mkdir();out.mkdir();extra.mkdir()
    wrapper=extra/"test_disk_init_nonblock_pinned_history.py";wrapper.write_text(source)
    helper=extra/"linux_nonblock_pinned_history_reference.py";helper.write_text("# Controlled source leaf only; not imported.\n")
    supervisor=extra/"nonblock_history_supervisor.c";supervisor.write_text("/* Controlled uncompiled leaf. */\n")
    qemu=extra/"unexecuted-qemu";qemu.write_bytes(b"QEMU TOOL IDENTITY FIXTURE ONLY")
    rt=old/"runtime-report.json";rt.write_bytes(b"RUNTIME METADATA FIXTURE ONLY")
    image=old/"runtime-image.bin";image.write_bytes(b"UNEXECUTED IMAGE FIXTURE")
    baseline=old/"selected-reference.json";baseline.write_bytes(b"SELECTED REFERENCE FIXTURE ONLY")
    original=dict(output=str(old),runtime_report=identity(rt),runtime_image=identity(image),
        linux_reference=identity(baseline),results=[])
    report=dict(schema="heptakernel.disk-init-nonblock-pinned-histories.v1",status="PASS",
        output=str(out),same_history_pinned_linux_qualified=True,
        new_heptakernel_guest_executions=0,new_host_history_executions=0,
        pinned_linux_boots=4,pinned_history_syscalls=158,completed_pinned_returns=154,
        exact_non_mmap_returns=150,runtime_qualified=False,full_linux_acceptance="HOLD",
        normalized_mmap_returns=4,metadata_rejections=64,raw_corruption_rejections=40,
        started_monotonic_ns=1,finished_monotonic_ns=2,
        complete_reference_buffer_bytes=158*4096,cases=[])
    tools=dict(python=identity(sys.executable),qemu=identity(qemu),qemu_binary=identity(qemu))
    report["tools"]=tools
    def observe(output,built,fixture,machine,linux):
        output=Path(output);assert built=={"controlled_fixture":True}
        payload=Path(machine["fixture_dump"]).read_bytes()
        value=dict(actual_exit_status=linux["terminal"],controlled_dump_sha256=sha(payload),
            observed_bytes=len(payload),case=linux["name"])
        observer_calls.append(dict(output=str(output),input=str(machine["fixture_dump"])))
        save(output/"observations.json",value)
        save(output/"full-buffer-comparisons.json",[dict(index=0,bytes=len(payload),sha256=sha(payload))])
        save(output/"semantic-witnesses.json",dict(case=linux["name"],digest=sha(payload)))
        return value
    def pinned_verify(reference):
        pinned_calls.append(reference["board"])
        return dict(complete_buffer_bytes=reference["controlled_calls"]*4096,
            exact_return_values=reference["controlled_calls"]-2)
    def forbidden(*a,**kw):raise AssertionError("Actual execution not permitted by controlled harness")
    pin=types.SimpleNamespace(__file__=str(helper),SOURCE=supervisor,QEMU_SHA256=sha(qemu.read_bytes()),
        verify_saved=pinned_verify,run=forbidden)
    guest=types.SimpleNamespace(observe=observe)
    artifacts={"status":"CONTROLLED_TEST_SENTINEL"}
    original_report_path=old/"report.json"
    def checked(path):
        assert Path(path).resolve()==original_report_path and Path(path).exists()
        return original,{"controlled_fixture":True},artifacts
    def bind(case):
        path=Path(case["linux"]["output"])/"report.json"
        host=json.loads(path.read_bytes());assert host==case["linux"]
        return path,host
    ns=dict(Path=Path,json=json,sys=sys,tempfile=tempfile,time=time,sha=sha,identity=identity,
        save=save,guest=guest,pinned=pin,__file__=str(wrapper),
        SCHEMA=report["schema"],checked_guest=checked,bind_original_history=bind,
        zip=strict_zip)
    selected=[fn(name) for name in ("replay_saved_guest","extra_source_paths","verify_saved","run")]
    exec(compile(ast.Module(body=selected,type_ignores=[]),"actual-repaired-wrapper-functions","exec"),ns)
    for board,variant in (("pc","a"),("pc","b"),("q35","a"),("q35","b")):
        name=board+"-"+variant;n=38 if variant=="a" else 41;exit_status=61 if variant=="a" else 73
        case_dir=old/name;case_dir.mkdir()
        (case_dir/"debug.log").write_bytes(b"")
        (case_dir/"hardware.log").write_bytes(("controlled hardware "+name+"\n").encode())
        dump=case_dir/"dump.bin";dump.write_bytes(("controlled memory "+name).encode())
        linux_dir=case_dir/"linux";linux_dir.mkdir()
        observer=linux_dir/"unexecuted-observer";observer.write_bytes(b"UNEXECUTED OBSERVER")
        inputs=linux_dir/"inputs.bin";inputs.write_bytes(("input only "+name).encode())
        host=dict(output=str(linux_dir),init=identity(observer),inputs=identity(inputs),terminal=exit_status,name=name)
        host_path=linux_dir/"report.json";save(host_path,host)
        case=dict(case=dict(name=name,board=board,variant=variant),linux=host,
            fixture={"controlled":True},machine=dict(fixture_dump=str(dump)),
            observations=dict(actual_exit_status=exit_status,controlled_dump_sha256=sha(dump.read_bytes()),
                observed_bytes=dump.stat().st_size,case=name))
        original["results"].append(case)
        replay=ns["replay_saved_guest"](out/("saved-"+name),case,{"controlled_fixture":True},old)
        reference=dict(board=board,controlled_calls=n,host_history_report=identity(host_path),
            observer=host["init"],inputs=host["inputs"],selected_reference=original["linux_reference"],
            tools=tools,comparison=dict(actual_exit_status=exit_status,normalized_return_indices=[0]))
        ref_dir=out/("pinned-"+name);ref_dir.mkdir();ref_path=ref_dir/"report.json";save(ref_path,reference)
        record=dict(case=case["case"],original_host_history_report=identity(host_path),
            unchanged_observer=host["init"],unchanged_inputs=host["inputs"],saved_guest_replay=replay,
            pinned_report=identity(ref_path),pinned_saved_readback=dict(complete_buffer_bytes=n*4096,
                exact_return_values=n-2))
        report["cases"].append(record)
    save(original_report_path,original)
    report.update(original_guest_report=identity(original_report_path),
        original_runtime_report=original["runtime_report"],original_runtime_image=original["runtime_image"],
        original_artifacts_readback=artifacts,extra_source_inputs={})
    for i,path in enumerate(sorted(ns["extra_source_paths"]())):
        target=out/"sources"/(str(i)+"-"+path.name);target.parent.mkdir(exist_ok=True)
        target.write_bytes(path.read_bytes())
        report["extra_source_inputs"][str(path)]=dict(identity(path),snapshot=identity(target))
    original_before=snapshot(old)
    writes_before=len(writes)
    nested=old/"forbidden-new-output"
    rejected("nested-output-rejected-before-any-write",
        lambda:ns["run"](nested,original_report_path,qemu,qemu))
    assert not nested.exists() and len(writes)==writes_before and snapshot(old)==original_before
    observed_before=len(observer_calls)
    checked_result=ns["verify_saved"](report)
    positive_calls=len(observer_calls)-observed_before
    assert positive_calls==4 and checked_result["new_executions_during_readback"]==0
    assert all(not Path(item["output"]).is_relative_to(old) and not Path(item["output"]).is_relative_to(out)
        for item in observer_calls[-4:])
    changed=copy.deepcopy(report);changed["cases"][0]["saved_guest_replay"]["logs"]={}
    rejected("empty-logs",lambda:ns["verify_saved"](changed))
    changed=copy.deepcopy(report);changed["cases"][0]["saved_guest_replay"]["logs"].pop("hardware.log")
    rejected("missing-hardware-log",lambda:ns["verify_saved"](changed))
    changed=copy.deepcopy(report)
    changed["cases"][0]["saved_guest_replay"]["logs"]["extra.log"]=copy.deepcopy(
        changed["cases"][0]["saved_guest_replay"]["logs"]["debug.log"])
    rejected("extra-log",lambda:ns["verify_saved"](changed))
    relocated=extra/"relocated-debug.log";relocated.write_bytes(b"")
    changed=copy.deepcopy(report)
    changed["cases"][0]["saved_guest_replay"]["logs"]["debug.log"]["original"]=identity(relocated)
    rejected("wrong-original-log-path-with-equal-content",lambda:ns["verify_saved"](changed))
    for key in ("buffer_comparisons","semantic_witnesses"):
        target=Path(report["cases"][0]["saved_guest_replay"][key]["path"]);raw=target.read_bytes()
        target.write_bytes(raw+b" ")
        changed=copy.deepcopy(report);changed["cases"][0]["saved_guest_replay"][key]=identity(target)
        rejected(key+"-fresh-identity-but-not-recomputed-bytes",lambda:ns["verify_saved"](changed))
        assert refusals[-1]["observer_stub_calls"]==1
        target.write_bytes(raw)
    assert snapshot(old)==original_before
    assert ns["verify_saved"](report)==checked_result and snapshot(old)==original_before
    assert len(refusals)==7
    assert all(row["observer_stub_calls"]==0 for row in refusals[:5])
    result=dict(schema="heptakernel.nonblock-pinned-aggregate-repair-control-check.v1",status="PASS",
        source_blob="25047350f26d0e49e018dc7d96e8ec4dda991d74",source_bytes=len(source.encode()),
        python=sys.version,AST_and_compile=True,repaired_functions_executed_with_controlled_dependencies=True,
        actual_native_executions=0,actual_host_Linux_histories=0,actual_pinned_Linux_boots=0,actual_HIA_guests=0,
        dependency_stubs=["checked_guest","bind_original_history","guest.observe","pinned.verify_saved"],
        strict_zip_harness_compatibility="Finite exact-length shim for Mac Python3.9 only; source unchanged",
        valid_four_case_saved_readback_accepted=True,positive_readback_observer_stub_calls=positive_calls,
        original_artifact_tree_unchanged=True,nested_output_created=False,
        refusals=refusals,refusal_count=len(refusals),no_original_or_saved_artifact_tree_used_for_temporary_recompute=True,
        full_original_proof_or_guest_qualification_not_executed=True)
    print(json.dumps(result,sort_keys=True))
