#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify native preadv2/pwritev composition, exact scratch bytes and Linux order."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
import mmap
import os
from pathlib import Path
import platform
import resource
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_vfs_preadv2 as build
import vfs_native_preadv2_support as support
from hia_link_subviews_support import ExactGuardedView
from hia_link_scalar_support import sha
from vfs_native_preadv2_support import cases

RECORD = struct.Struct("<QI6Q")


class RecordedCall:
    """Preserve actual native before/after bytes, without modeling the result."""
    def __init__(self, function, path):
        self.function = function
        self.count = 0
        self.file = Path(path).open("xb")
        self.stream = gzip.GzipFile(fileobj=self.file, mode="wb", filename="", mtime=0)
        self.stream.write(b"HIAP2C01")
    def __call__(self, *arguments):
        assert len(arguments) == 6
        before = [C.string_at(arguments[i], arguments[i + 1]) for i in (0, 2, 4)]
        value = int(self.function(*arguments))
        after = [C.string_at(arguments[i], arguments[i + 1]) for i in (0, 2, 4)]
        payloads = before + after
        self.stream.write(RECORD.pack(self.count, value, *(len(raw) for raw in payloads)))
        for raw in payloads:
            self.stream.write(raw)
        self.count += 1
        return value
    def close(self):
        self.stream.close()
        self.file.close()


def json_file(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def verify_recording(path, expected_count):
    count = 0
    with gzip.open(path, "rb") as stream:
        assert stream.read(8) == b"HIAP2C01"
        while True:
            header = stream.read(RECORD.size)
            if not header:
                break
            assert len(header) == RECORD.size
            index, result, *lengths = RECORD.unpack(header)
            assert index == count
            for size in lengths:
                assert len(stream.read(size)) == size
            count += 1
    assert count == expected_count
    return dict(records=count, compressed_bytes=Path(path).stat().st_size,
                sha256=sha(Path(path).read_bytes()),
                schema="HIAP2C01; little-endian index:u64/result:u32/six lengths:u64; three before then three after roots")


def guard_worker(fixture_path):
    fixture = json.loads(Path(fixture_path).read_text())
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    library, function, loaded = support.load_checked(Path(fixture["library"]), fixture["exported"])
    before = [bytes.fromhex(raw) for raw in fixture["before"]]
    expected = [bytes.fromhex(raw) for raw in fixture["after"]]
    views = []
    for index, raw in enumerate(before):
        prefix = bytes([0xA7]) * 3328 if index == 2 and fixture.get("fd_ofd_readonly") else b""
        view = ExactGuardedView(prefix + raw,
            readonly=(index == 0 or (index == 2 and fixture.get("state_readonly", False))),
            side="start" if prefix else fixture.get("side", "end"), salt=41 + index * 67)
        if prefix:
            view.address += len(prefix)
            view.offset += len(prefix)
            view.length = len(raw)
            view.side = "canonical-FD-OFD-boundary"
        views.append(view)
    changed = []
    def protect(index, address, size, mode):
        view = views[index]
        assert view.system.mprotect(address, size, mode) == 0
        changed.append((index, address, size))
    try:
        if fixture.get("fd_ofd_readonly"):
            assert (views[2].address + 768) % mmap.PAGESIZE == 0
            protect(2, views[2].accessible, mmap.PAGESIZE, mmap.PROT_READ)
        if fixture.get("arena_readonly"):
            protect(1, views[1].accessible, views[1].size, mmap.PROT_READ)
        if fixture.get("user_none") or fixture.get("user_readonly"):
            assert views[1].address % mmap.PAGESIZE == 0
            protect(1, views[1].address, 4096, 0 if fixture.get("user_none") else mmap.PROT_READ)
        for index in fixture.get("inaccessible_roots", []):
            protect(index, views[index].accessible, views[index].size, 0)
        arguments = [word for view in views for word in (view.address, view.length)]
        result = support.signed(function(*arguments))
        assert result == fixture["result"], (fixture["name"], result, fixture["result"])
        for index, address, size in reversed(changed):
            assert views[index].system.mprotect(address, size, mmap.PROT_READ | mmap.PROT_WRITE) == 0
        changed.clear()
        observations = [view.check(raw) for view, raw in zip(views, expected)]
        print(json.dumps(dict(status="PASS", name=fixture["name"], result=result,
                              observations=observations, loaded=loaded)))
    finally:
        for view in views:
            view.close()


def protected(function, library, exported, output):
    output.mkdir()
    specifications = [
        ("read-positive", dict(op=0, offset=1, vectors=[(support.rel(768), 2), (support.rel(1024), 3)]), {"state_readonly": True}),
        ("write-positive-user-readonly", dict(op=1, vectors=[(support.rel(768), 2), (support.rel(1024), 3)]), {"user_readonly": True}),
        ("read-table-alias", dict(op=0, vectors=[(support.rel(16), 16), (support.rel(768), 5)], size=64), {}),
        ("write-prefix", dict(op=1, vectors=[(support.rel(4094), 4)], size=64), {"user_readonly": True}),
        ("invalid-fd-no-user-access", dict(op=0, fd=-1, pointer=support.U64, count=1025), {"user_none": True, "state_readonly": True}),
        ("zero-vectors-no-user-access", dict(op=0, pointer=support.U64, count=0), {"user_none": True, "state_readonly": True}),
        ("bad-count-no-user-access", dict(op=1, pointer=support.U64, count=1025), {"user_none": True, "state_readonly": True}),
        ("pread-shared-alias-all-state-readonly", dict(op=0, offset=1, fd=1, shared_graph=True,
            vectors=[(support.rel(768), 2), (support.rel(1024), 3)]), {"state_readonly": True, "fd_ofd_readonly": True}),
        ("pwrite-shared-alias-fd-ofd-readonly", dict(op=1, offset=1, fd=1, shared_graph=True,
            vectors=[(support.rel(768), 2), (support.rel(1024), 3)]), {"user_readonly": True, "fd_ofd_readonly": True}),
        ("pwrite-second-inode-fd-ofd-readonly", dict(op=1, offset=1, inode=2,
            vectors=[(support.rel(768), 2), (support.rel(1024), 3)]), {"user_readonly": True, "fd_ofd_readonly": True}),
        ("pwrite-append-huge-offset-fd-ofd-readonly", dict(op=1, offset=(1 << 63) - 6, flags=1024,
            vectors=[(support.rel(768), 2), (support.rel(1024), 3)]), {"user_readonly": True, "fd_ofd_readonly": True}),
    ]
    specifications += [
        ("explicit-noappend-ofd-readonly", dict(op=1,offset=1,flags=1024,rw_flags=32,
             vectors=[(support.rel(768),2),(support.rel(1024),3)]), {"user_readonly":True,"fd_ofd_readonly":True}),
        ("explicit-force-append-ofd-readonly", dict(op=1,offset=1,rw_flags=16,
             vectors=[(support.rel(768),2),(support.rel(1024),3)]), {"user_readonly":True,"fd_ofd_readonly":True}),
        ("current-read-shared-alias", dict(op=0,offset=support.U64,fd=1,shared_graph=True,size=32,
             vectors=[(support.rel(768),2),(support.rel(1024),3)]), {}),
        ("current-write-force-append", dict(op=1,offset=support.U64,rw_flags=16,
             vectors=[(support.rel(768),2),(support.rel(1024),3)]), {"user_readonly":True}),
        ("current-write-noappend", dict(op=1,offset=support.U64,flags=1024,rw_flags=32,
             vectors=[(support.rel(768),2),(support.rel(1024),3)]), {"user_readonly":True}),
        ("empty-conflicting-flags-no-user-access", dict(op=1,offset=support.U64,rw_flags=48,pointer=support.U64,count=0),
             {"user_none":True,"state_readonly":True}),
        ("empty-unknown-flags-no-user-access", dict(op=0,offset=1,rw_flags=512,pointer=support.U64,count=0),
             {"user_none":True,"state_readonly":True}),
        ("flags-before-data-fault", dict(op=1,offset=support.U64,rw_flags=512,vectors=[(support.rel(4096),3)]),
             {"user_readonly":True,"state_readonly":True}),
    ]
    rows = []
    for side in ("start", "end"):
        for name, spec, settings in specifications:
            if side != "start" and (settings.get("user_none") or settings.get("user_readonly")):
                continue
            _, q, a, s = support.spec_case(spec, len(rows))
            wanted = support.invoke(function, q, a, s)
            fixture = dict(name=name + "-" + side, library=str(library), exported=exported,
                           before=[raw.hex() for raw in (q, a, s)],
                           result=wanted[0], after=[raw.hex() for raw in wanted[1:]],
                           side=side, **settings)
            path = output / (fixture["name"] + ".json")
            json_file(path, fixture)
            result = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                                     "--guard-worker", str(path)], capture_output=True, timeout=30)
            (output / (fixture["name"] + ".stdout")).write_bytes(result.stdout)
            (output / (fixture["name"] + ".stderr")).write_bytes(result.stderr)
            assert result.returncode == 0, (fixture["name"], result.returncode, result.stderr)
            observed = json.loads(result.stdout)
            assert observed["status"] == "PASS"
            rows.append(observed)
    for name, sizes, nr, expected, inaccessible in (
        ("short-views-before-read", (223, support.ARENA_SIZE, 9024), 327, -5, [0, 1, 2]),
        ("unknown-before-arena-state", build.ROOT_SIZES, 71, -38, [1, 2]),
        ("negative-before-fd-arena-state", build.ROOT_SIZES, 327, -22, [1, 2]),
    ):
        _, q, a, s = support.spec_case(dict(op=0, vectors=[]))
        q = support.request(nr, support.U64, support.U64, 1025, support.U64 - 1 if name.startswith("negative-") else 0)[:sizes[0]]
        payloads = [q, a[:sizes[1]], s[:sizes[2]]]
        fixture = dict(name=name, library=str(library), exported=exported,
                       before=[raw.hex() for raw in payloads], after=[raw.hex() for raw in payloads],
                       result=expected, side="start", inaccessible_roots=inaccessible)
        path = output / (name + ".json")
        json_file(path, fixture)
        result = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                                 "--guard-worker", str(path)], capture_output=True, timeout=30)
        (output / (name + ".stdout")).write_bytes(result.stdout)
        (output / (name + ".stderr")).write_bytes(result.stderr)
        assert result.returncode == 0, (name, result.returncode, result.stderr)
        rows.append(json.loads(result.stdout))
    return dict(calls=len(rows), every_probe_in_separate_bounded_process=True,
                full_accessible_storage_and_canaries=True, rows=rows)


def linux_worker(library_path, exported, output):
    """Pair HIA snapshots with a PIE Linux-only process at exact address0x600000."""
    import shutil
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    output = Path(output)
    output.mkdir()
    library, function, loaded = support.load_checked(Path(library_path), exported)
    subject = RecordedCall(function, output / "native-calls.bin.gz")
    selected = [spec for spec in cases() if spec.get("oracle", True)]
    payload = bytearray(b"HIA2REQ1" + struct.pack("<Q", len(selected)))
    native = []
    rows = []
    report = dict(status="FAIL", kernel=" ".join(os.uname()), loaded=loaded,
                  fixed_user_base=support.BASE, actual_PROT_NONE_guards=True,
                  subject_uses_raw_syscall_instruction=True, offset_register="r10", pos_h_register="r8", flags_register="r9", flags_low32=True,
                  byte_identical_native_and_linux_pages=True, translated_only_valid_fd_number=True,
                  pinned_kernel_execution_claimed=False, oracle_is_host_reference_only=True, rows=rows)
    try:
        for index, spec in enumerate(selected):
            model, q, a, state = support.spec_case(spec, index)
            result = support.invoke(subject, q, a, state)
            expected, expected_page = support.expected(model, q, a, state)
            assert (result[0], result[2][:4096], result[3]) == (
                expected, expected_page, model.encode() + state[8992:]), spec["name"]
            original = support.initial(spec)
            inode = original.inodes[0]
            payload += struct.pack("<11Q", 327 + spec["op"], spec.get("fd", 0) & support.U64,
                                   support.get(q, 32), support.get(q, 40), spec.get("mode", 3),
                                   spec.get("flags", 0), spec.get("cursor", 3), inode[1],
                                   support.get(q, 64), support.get(q, 48), support.get(q, 56))
            payload += bytes(inode[2])
            payload += a[:4096]
            native.append(result)
        source = ROOT / "tests/linux_reference/native_preadv2_oracle.c"
        compiler = Path(shutil.which("cc")).resolve()
        oracle = output / "linux-preadv2-oracle"
        command = [str(compiler), "-std=c11", "-O2", "-fPIE", "-pie", "-Wall", "-Wextra", "-Werror",
                   str(source), "-o", str(oracle)]
        compile_result = subprocess.run(command, capture_output=True, timeout=30)
        (output / "compile.stdout").write_bytes(compile_result.stdout)
        (output / "compile.stderr").write_bytes(compile_result.stderr)
        assert compile_result.returncode == 0, compile_result.stderr
        binary = oracle.read_bytes()
        assert binary[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", binary, 16)[0] == 3
        compiler_version = subprocess.check_output([str(compiler), "--version"], timeout=10).decode()
        report["oracle"] = dict(source=str(source.relative_to(ROOT)), source_sha256=sha(source.read_bytes()),
                                compiler=str(compiler), compiler_sha256=sha(compiler.read_bytes()),
                                compiler_version=compiler_version, command=command,
                                executable_sha256=sha(binary), pie=True, kernel_target_code=False)
        with gzip.open(output / "linux-input.bin.gz", "xb") as stream:
            stream.write(payload)
        execution = subprocess.run([str(oracle)], input=payload, capture_output=True, timeout=60)
        (output / "oracle.stderr").write_bytes(execution.stderr)
        with gzip.open(output / "linux-output.bin.gz", "xb") as stream:
            stream.write(execution.stdout)
        assert execution.returncode == 0, (execution.returncode, execution.stderr)
        raw = execution.stdout
        assert raw[:8] == b"HIA2RES1" and struct.unpack_from("<Q", raw, 8)[0] == len(selected)
        offset = 16
        for index, (spec, result) in enumerate(zip(selected, native)):
            observed_index, value, cursor, size, alias_cursor, after_flags, alias_flags = struct.unpack_from("<QqQQQQQ", raw, offset)
            assert observed_index == index and size <= 8193
            offset += 56
            content = raw[offset:offset + size]
            offset += size
            user = raw[offset:offset + 4096]
            offset += 4096
            native_size = support.get(result[3], 776)
            native_file = result[3][784:784 + native_size]
            native_cursor = support.get(result[3], 400)
            assert (value, cursor, alias_cursor, content, user) == (
                result[0], native_cursor, native_cursor, native_file, result[2][:4096]), (
                spec["name"], value, result[0], cursor, native_cursor)
            if (spec.get("offset", 0) & support.U64) != support.U64:
                assert cursor == spec.get("cursor", 3), (spec["name"], "explicit-offset shared cursor moved")
            assert after_flags == alias_flags == spec.get("flags", 0), (spec["name"], "per-call flags changed OFD flags")
            rows.append(dict(name=spec["name"], result=value, cursor=cursor, alias_cursor=alias_cursor,
                             file_sha256=sha(content), user_sha256=sha(user),
                             ofd_flags=after_flags, alias_flags=alias_flags, raw_r9=spec.get("rw_flags",0),
                             native_result=support.digest_result(result)))
        assert offset == len(raw)
        report.update(status="PASS", calls=len(rows),
                      bounded_capacity_exclusions=[spec["name"] for spec in cases() if not spec.get("oracle", True)],
                      linux_raw={name: dict(bytes=(output / name).stat().st_size,
                                           sha256=sha((output / name).read_bytes()))
                                 for name in ("linux-input.bin.gz", "linux-output.bin.gz")})
    finally:
        subject.close()
        report["native_raw"] = verify_recording(output / "native-calls.bin.gz", subject.count)
        json_file(output / "report.json", report)
    print(json.dumps(dict(status=report["status"], calls=len(rows), kernel=report["kernel"])))


def control_witness(name):
    spec=dict(name="targeted-control-"+name,op=0,offset=1,size=32,
              vectors=[(support.rel(768),2),(support.rel(1024),3)])
    changes={
        "negative-after-fd":dict(offset=support.U64-1,fd=9,pointer=support.U64,count=1025),
        "reject-current-offset":dict(offset=support.U64),
        "truncate-r10":dict(offset=1<<32),
        "r8-as-flags":dict(pos_h=512),
        "r9-high-bits-used":dict(rw_flags=1<<32),
        "skip-failed-guard":dict(active=1),
        "data-prefix-before-flags":dict(op=1,rw_flags=512,vectors=[(support.rel(4096),3)]),
        "skip-flags":dict(rw_flags=512),
        "omit-gather":dict(op=1),
        "omit-final-owner-validation":dict(op=1),
    }
    spec.update(changes.get(name,{}))
    return spec


def owner_controls(args, functions):
    source=build.PROVIDERS["owner"][0].read_bytes()
    def change(old,new):
        old,new=old.encode(),new.encode();assert source.count(old)==1,old
        return source.replace(old,new)
    vectors=[(support.rel(768),2),(support.rel(1024),3)]
    mutants={
        "omit-current-cursor-publication":(change(
            "rwf_ofd_changes:bool = compare.eq(rwf_ofd_offset,rwf_ofd_current)",
            'rwf_ofd_changes:bool = const() {"value":false}'),dict(op=0,offset=support.U64,shared_graph=True,fd=1,size=32)),
        "publish-explicit-cursor":(change(
            "rwf_ofd_changes:bool = compare.eq(rwf_ofd_offset,rwf_ofd_current)",
            'rwf_ofd_changes:bool = const() {"value":true}'),dict(op=0,offset=1,size=32)),
        "ignore-force-append":(change("force:bool = compare.ne(force_bit,zero)",
            'force:bool = const() {"value":false}'),dict(op=1,offset=support.U64,rw_flags=16)),
        "ignore-noappend":(change("keep:bool = compare.eq(suppress_bit,zero)",
            'keep:bool = const() {"value":true}'),dict(op=1,offset=1,flags=1024,rw_flags=32)),
    }
    rows={}
    for name,(owner,spec) in mutants.items():
        directory=args.output/("control-owner-"+name)
        candidate=build.build_bundle(args.disjoint_compiler_dir/"compiler-rebuilt-2",
            args.views_compiler_dir/"compiler-rebuilt-2",args.core_compiler,directory,
            provider_sources={"owner":owner})
        lib,fn,loaded=support.load_checked(Path(candidate["linked"]["path"]),candidate["exported"])
        recording=RecordedCall(fn,directory/"native-calls.bin.gz")
        try:
            support.campaign(recording,functions,[dict(spec,name=name,vectors=vectors)])
        except AssertionError as error:
            rows[name]=dict(detected=True,mismatch=str(error),loaded=loaded)
        else:
            raise AssertionError(("undetected RWF owner control",name))
        finally:recording.close()
        rows[name]["raw"]=verify_recording(directory/"native-calls.bin.gz",recording.count)
    for name,old,poison in (
        ("omit-flags-binding","start_same_flags:bool = compare.eq(start_reserved,start_bind_flags)","bound-flags"),
        ("omit-mode-binding","start_same_offset:bool = compare.eq(start_offset,start_bind_offset)","request-mode-explicit"),
    ):
        owner=change(old,old.split(' = ')[0]+' = const() {"value":true}')
        directory=args.output/("control-owner-"+name)
        candidate=build.build_bundle(args.disjoint_compiler_dir/"compiler-rebuilt-2",
            args.views_compiler_dir/"compiler-rebuilt-2",args.core_compiler,directory,
            adapter_source=support.poisoned_sources()[poison],provider_sources={"owner":owner})
        lib,fn,loaded=support.load_checked(Path(candidate["linked"]["path"]),candidate["exported"])
        _,q,a,state=support.spec_case(dict(op=1,offset=support.U64,cursor=3,size=32,vectors=vectors))
        recording=RecordedCall(fn,directory/"native-calls.bin.gz")
        try:result=support.invoke(recording,q,a,state)
        finally:recording.close()
        assert result[0]==5 and result[3]!=state,(name,support.digest_result(result))
        rows[name]=dict(detected=True,production_same_damage_refused=True,
            mutant_canonical_publication=True,returned=result[0],loaded=loaded,
            raw=verify_recording(directory/"native-calls.bin.gz",recording.count))
    return rows


def owner_receipts(function, library, output):
    """Directly execute the new native owner against bound/stale receipts."""
    output.mkdir()
    lib,owner,loaded=support.load_checked(library,"open_owner_rwf")
    recording=RecordedCall(owner,output/"native-calls.bin.gz")
    rows=[]
    try:
        for op in (0,1):
            for offset in (1,support.U64):
                for flags in (0,16,32):
                    spec=dict(op=op,offset=offset,rw_flags=flags,flags=1024,size=32,cursor=3,
                        vectors=[(support.rel(768),2),(support.rel(1024),3)])
                    _,q,a,state=support.spec_case(spec)
                    produced=support.invoke(function,q,a,state)
                    assert produced[0]==5
                    tx_at,tx_len=build.LAYOUT["transaction"]
                    tx=produced[2][tx_at:tx_at+tx_len]
                    flat_at=build.LAYOUT["flat_payload"][0]
                    flat=produced[2][flat_at:flat_at+5]
                    canonical=state[:8992]
                    replay=support.invoke(recording,tx,flat,canonical)
                    assert replay[0]==5 and replay[3]==produced[3][:8992]
                    rows.append(dict(op=op,offset=offset,flags=flags,kind="valid-replay",result=5))
                    points=[0,8,16,24,32,40,48,56,64,72,80,88,96,104,112,120,128,136,
                            144,152,160,168,4263,4264,4272,4280,4288,4296,4304]
                    if not op:points.append(4312)
                    for at in points:
                        damaged=bytearray(tx);damaged[at]^=1
                        actual=support.invoke(recording,damaged,flat,canonical)
                        assert actual==(-5,bytes(damaged),flat,canonical),(op,offset,flags,at,support.digest_result(actual))
                        rows.append(dict(op=op,offset=offset,flags=flags,kind="damaged-receipt",byte=at,result=-5))
                    for field,at in (("ofd-epoch",384),("ofd-cursor",400),("original-ofd-flags",416),
                                     ("inode-epoch",768),("inode-size",776),("reference-count",424)):
                        stale=bytearray(canonical)
                        value=support.get(stale,at)
                        support.put(stale,at,(value^1024) if field=="original-ofd-flags" else value+1)
                        actual=support.invoke(recording,tx,flat,stale)
                        assert actual==(-5,tx,flat,bytes(stale)),(field,op,offset,flags)
                        rows.append(dict(op=op,offset=offset,flags=flags,kind="stale-canonical",field=field,result=-5))
                    if offset==support.U64:
                        damaged=bytearray(tx);support.put(damaged,32,3)
                        actual=support.invoke(recording,damaged,flat,canonical)
                        assert actual==(-5,bytes(damaged),flat,canonical)
                        rows.append(dict(op=op,offset=offset,flags=flags,kind="same-position-different-cursor-mode",result=-5))
                    for length in (0,8392,8407,8409):
                        damaged=tx[:length].ljust(length,b'?')
                        actual=support.invoke(recording,damaged,flat,canonical)
                        assert actual==(-5,damaged,flat,canonical)
                        rows.append(dict(op=op,offset=offset,flags=flags,kind="transaction-shape",length=length,result=-5))
    finally:recording.close()
    result=dict(status="PASS",calls=len(rows),rows=rows,loaded=loaded,
        raw=verify_recording(output/"native-calls.bin.gz",recording.count),
        original_flags_and_raw_offset_mode_independently_bound=True)
    json_file(output/"report.json",result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disjoint-compiler-dir", type=Path, required=True)
    parser.add_argument("--views-compiler-dir", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.native-vfs-preadv2-qualification.v1", status="FAIL",
                  full_linux_acceptance="HOLD", native_guest_executions=0,
                  stable_window=True, user_base=support.BASE, rows=[])
    recorded = None
    def save():
        json_file(args.output / "report.json", report)
    try:
        built = build.build_bundle(args.disjoint_compiler_dir / "compiler-rebuilt-2",
                                   args.views_compiler_dir / "compiler-rebuilt-2",
                                   args.core_compiler, args.output / "build")
        report["build"] = built
        library_path = Path(built["linked"]["path"])
        library, function, loaded = support.load_checked(library_path, built["exported"])
        report["loaded"] = loaded
        functions, libraries, receipts, counters = support.core_oracles(args.core_compiler, args.output / "oracles")
        report["core_provider_oracles"] = receipts
        report["core_oracle_scope"] = "new versioned RWF owner plus unchanged iovec/RAM/guard; independent Python import-only and visible model"
        paths = set(build.source_paths()) | {Path(__file__).resolve(), ROOT / "tests/vfs_native_preadv2_support.py",
                                           ROOT / "tests/linux_reference/native_preadv2_oracle.c"}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
        frozen = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        report["inputs"] = frozen
        for path in paths:
            target = args.output / "inputs" / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        save()
        recorded = RecordedCall(function, args.output / "native-calls.bin.gz")
        report["directed"] = support.campaign(recorded, functions, support.cases(), report["rows"])
        report["random"] = support.campaign(recorded, functions, support.random_cases(), report["rows"])
        report["pin"] = support.campaign(recorded, functions, support.pin_cases(), report["rows"])
        report["reused"] = support.reused_campaign(recorded, functions, report["rows"])
        for name, q, a, s in support.malformed_cases():
            support.check_case(recorded, functions, q, a, s, name, report["rows"])
        report["malformed"] = len(support.malformed_cases())
        report["core_provider_calls"] = dict(counters)
        report["raw_native"] = dict(path="native-calls.bin.gz", records=recorded.count)
        recorded.close()
        report["raw_native"].update(verify_recording(args.output / "native-calls.bin.gz", recorded.count))
        recorded = None
        save()
        report["protected"] = protected(function, library_path, built["exported"], args.output / "guards")
        save()
        linux = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                                "--linux-worker", str(library_path), built["exported"], str(args.output / "linux")],
                               capture_output=True, timeout=180)
        (args.output / "linux.stdout").write_bytes(linux.stdout)
        (args.output / "linux.stderr").write_bytes(linux.stderr)
        assert linux.returncode == 0, (linux.returncode, linux.stderr.decode(errors="replace"))
        report["linux"] = json.loads((args.output / "linux/report.json").read_text())
        assert report["linux"]["status"] == "PASS"
        save()

        controls = {}
        control_cases = support.cases() + support.pin_cases()
        for name, source in support.adapter_controls().items():
            directory = args.output / ("control-" + name)
            candidate = build.build_bundle(args.disjoint_compiler_dir / "compiler-rebuilt-2",
                                           args.views_compiler_dir / "compiler-rebuilt-2",
                                           args.core_compiler, directory, adapter_source=source)
            control_library, control_fn, observation = support.load_checked(
                Path(candidate["linked"]["path"]), candidate["exported"])
            recording = RecordedCall(control_fn, directory / "native-calls.bin.gz")
            try:
                support.campaign(recording, functions, [control_witness(name)] + control_cases)
            except AssertionError as error:
                controls[name] = dict(detected=True, mismatch=str(error), loaded=observation,
                                      build_report=str(directory / "standalone-report.json"))
            else:
                raise AssertionError(("undetected native adapter control", name))
            finally:
                recording.close()
            controls[name]["raw"] = verify_recording(directory / "native-calls.bin.gz", recording.count)
            report["controls"] = controls
            save()
        poisons = {}
        for name, source in support.poisoned_sources().items():
            directory = args.output / ("poison-" + name)
            candidate = build.build_bundle(args.disjoint_compiler_dir / "compiler-rebuilt-2",
                                           args.views_compiler_dir / "compiler-rebuilt-2",
                                           args.core_compiler, directory, adapter_source=source)
            control_library, control_fn, observation = support.load_checked(
                Path(candidate["linked"]["path"]), candidate["exported"])
            recording = RecordedCall(control_fn, directory / "native-calls.bin.gz")
            observations = []
            try:
                for op, offset in ((0,1),(1,1),(0,support.U64),(1,support.U64)):
                    spec = dict(op=op, offset=offset, cursor=3,
                                vectors=[(support.rel(768), 2), (support.rel(1024), 3)])
                    _, q, a, s = support.spec_case(spec)
                    result = support.invoke(recording, q, a, s)
                    if name == "actual-payload" and op == 1:
                        model, _, _, _ = support.spec_case(spec)
                        expected_value, expected_user = support.expected(model, q, a, s)
                        assert (result[0], result[1], result[2][:4192], result[3]) == (
                            expected_value, q, expected_user + a[4096:4192], model.encode() + s[8992:])
                        ordinary = support.reference(functions, q, a, s)
                        differences = [i for i, (left, right) in enumerate(zip(result[2], ordinary[2])) if left != right]
                        assert differences == [8504, 20968], differences
                        if offset != support.U64:
                            assert result[3][:768] == s[:768]
                        observations.append(dict(op=op, offset=offset, result=support.digest_result(result),
                            undefined_write_reply_tail_ignored=True, only_scratch_offsets_changed=differences,
                            full_visible_state_and_user_equal_independent_model=True))
                        continue
                    assert result[0] == -5 and result[1] == q and result[2][:4192] == a[:4192] and result[3] == s, (
                        name, op, support.digest_result(result))
                    fixture = dict(name=name + f"-op{op}-offset{offset}-readonly-publication", library=str(candidate["linked"]["path"]),
                        exported=candidate["exported"], before=[raw.hex() for raw in (q, a, s)],
                        result=-5, after=[raw.hex() for raw in result[1:]], side="start",
                        state_readonly=True, user_readonly=True)
                    path = directory / f"guard-op{op}-offset{offset}.json"
                    json_file(path, fixture)
                    guarded = subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                        "--guard-worker", str(path)], capture_output=True, timeout=30)
                    (directory / f"guard-op{op}-offset{offset}.stdout").write_bytes(guarded.stdout)
                    (directory / f"guard-op{op}-offset{offset}.stderr").write_bytes(guarded.stderr)
                    assert guarded.returncode == 0, (name, op, guarded.returncode, guarded.stderr)
                    observations.append(dict(op=op, offset=offset, result=support.digest_result(result),
                                             readonly_publication_guard=json.loads(guarded.stdout)))
            finally:
                recording.close()
            poisons[name] = dict(defined_fields_refused_before_canonical_or_user_publication=True,
                                 write_tail_is_undefined=(name == "actual-payload"),
                                 observations=observations, loaded=observation,
                                 raw=verify_recording(directory / "native-calls.bin.gz", recording.count))
            report["staged_byte_damage"] = poisons
            save()
        bypass = support.poisoned_sources()["actual-position"].replace(
            b'  result:u32 = call(transaction,exact,state) {"function":"open_owner_rwf"}',
            b'  result:u32 = int.cast(amount) {"mode":"wrap"}')
        directory = args.output / "control-damaged-receipt-without-owner-validation"
        candidate = build.build_bundle(args.disjoint_compiler_dir / "compiler-rebuilt-2",
            args.views_compiler_dir / "compiler-rebuilt-2", args.core_compiler, directory, adapter_source=bypass)
        bypass_library, bypass_fn, observation = support.load_checked(Path(candidate["linked"]["path"]), candidate["exported"])
        _, q, a, s = support.spec_case(dict(op=0, offset=1,
            vectors=[(support.rel(768), 2), (support.rel(1024), 3)]))
        recording = RecordedCall(bypass_fn, directory / "native-calls.bin.gz")
        try:
            result = support.invoke(recording, q, a, s)
            assert result[0] == 5 and result[1] == q and result[2][:4096] != a[:4096] and result[3] == s
        finally:
            recording.close()
        report["omitted_final_validation_control"] = dict(detected=True,
            production_damaged_receipt_refused=True, mutant_illicit_user_publication=True,
            mutant_returned=result[0], mutant_canonical_state_unchanged=True,
            loaded=observation, raw=verify_recording(directory / "native-calls.bin.gz", recording.count))
        report["owner_controls"] = owner_controls(args, functions)
        save()
        report["owner_receipt_refusals"] = owner_receipts(function, library_path, args.output / "owner-receipts")
        save()
        assert {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths} == frozen
        report.update(status="PASS", source_inputs_reread_unchanged=True,
                      full_request_arena_state_compared=True, original_request_read_only=True,
                      ordinary_reply_and_execution_pin_preserved=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        if recorded is not None:
            recorded.close()
        save()
    print(json.dumps(dict(status=report["status"], directed=report["directed"],
                          random=report["random"], pin=report["pin"], malformed=report["malformed"],
                          guards=report["protected"]["calls"], linux=report["linux"]["calls"],
                          controls=len(report["controls"]), staged_byte_damage=len(report["staged_byte_damage"]))))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--guard-worker":
        guard_worker(sys.argv[2])
    elif len(sys.argv) == 5 and sys.argv[1] == "--linux-worker":
        linux_worker(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        main()

