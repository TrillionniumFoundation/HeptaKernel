#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw shared O_NONBLOCK/O_APPEND observations with descriptor and I/O controls."""
from __future__ import annotations
import argparse, gzip, json, shutil, stat, struct, sys, time
from pathlib import Path
import linux_owned_fionread_reference as pinned
if sys.flags.optimize or not __debug__:
    raise SystemExit("Reference qualification requires assertions")
U64, INPUT_BYTES = (1 << 64) - 1, 96
FLAGS = (0, 1024, 2048, 3072)
FIELDS = ("mode", "initial_flags", "set_arg", "fd_high", "command_high", "kind",
          "operation", "offset", "cursor", "target_flags", "alias_flags")
SOURCE = Path(__file__).resolve().parent / "linux_reference/ofd_nonblock_init.c"
sha, identity, save, run = pinned.sha, pinned.identity, pinned.save, pinned.run

def row(label, **kw):
    value = dict(label=label, mode=2, initial_flags=2048, set_arg=2048,
                 fd_high=0, command_high=0, kind=0, operation=1, offset=2,
                 cursor=7, target_flags=1, alias_flags=0,
                 scope="regular-file-shared-ofd-flags-and-io")
    value.update(kw)
    return value

def cases():
    for initial in FLAGS:
        for argument in FLAGS:
            for mode in (0, 1, 2):
                for operation in range(4):
                    yield row(f"matrix-{initial}-{argument}-{mode}-{operation}",
                        initial_flags=initial, set_arg=argument, mode=mode, operation=operation,
                        target_flags=(mode+operation)&1, alias_flags=((initial>>10)+operation)&1)
    for high in (1<<32, 1<<63, 0xffffffff00000000):
        for field in ("fd_high", "command_high", "set_arg"):
            for initial in FLAGS:
                for operation in range(4):
                    options = {field: high | 2048 if field == "set_arg" else high}
                    yield row(f"high-{field}-{high}-{initial}-{operation}",
                        initial_flags=initial, operation=operation, alias_flags=1, **options)
    for kind in (1, 2):
        for initial in FLAGS:
            for argument in FLAGS:
                for operation in range(4):
                    yield row(f"badfd-{kind}-{initial}-{argument}-{operation}", kind=kind,
                        initial_flags=initial, set_arg=argument, operation=operation)
    for extra in (3, 512, 32768, 524288):
        for initial in FLAGS:
            for argument in FLAGS:
                for operation in (1, 3):
                    yield row(f"ignored-{extra}-{initial}-{argument}-{operation}",
                        initial_flags=initial, set_arg=argument|extra, operation=operation)
    for cursor in (0, 63, 64):
        for operation in range(4):
            yield row(f"cursor-{cursor}-{operation}", cursor=cursor, operation=operation)

def encode_one(value):
    words = [value[key] for key in FIELDS] + [0]
    assert all(type(word) is int and 0 <= word <= U64 for word in words)
    return struct.pack("<12Q", *words)

def encode(rows):
    return struct.pack("<8s4Q", b"NBREQ001", 1, len(rows), INPUT_BYTES, 0) + b"".join(encode_one(r) for r in rows)

def signed(word):
    return word - (1 << 64) if word >= 1 << 63 else word

def expected(value):
    before = value["initial_flags"]
    after = before if value["kind"] else value["set_arg"] & 3072
    mode, operation, cursor = value["mode"], value["operation"], value["cursor"]
    file_bytes = bytearray((97+13*i)&255 for i in range(64))
    memory = bytearray((0xa5+29*i)&255 for i in range(256))
    memory[128:131] = b"HIA"
    positional, write = operation >= 2, operation in (1, 3)
    allowed = mode != (0 if write else 1)
    position = value["offset"] if positional else cursor
    result = -9
    final_cursor = cursor
    if allowed:
        if write:
            if after & 1024:
                position = len(file_bytes)
            end = position + 3
            if end > len(file_bytes):
                file_bytes.extend(bytes(end-len(file_bytes)))
            file_bytes[position:end] = b"HIA"
            result = 3
        else:
            block = file_bytes[position:position+3]
            memory[128:128+len(block)] = block
            result = len(block)
        if not positional:
            final_cursor = position + result
    closed = value["kind"] == 2
    fl = [32768 | mode | before, 32768 | mode | after, 32768 | mode | after]
    observed = dict(set_result=-9 if value["kind"] else 0, io_result=result,
        target_fl=[-9]*3 if closed else fl[:], alias_fl=fl,
        target_fd=[-9 if closed else value["target_flags"]]*3,
        alias_fd=[value["alias_flags"]]*3, shared_cursor=[cursor, cursor, final_cursor],
        control_cursor=[64]*3, filesystem_magic=0x01021994, initial_size=64,
        final_size=len(file_bytes))
    return dict(observed=observed, memory=bytes(memory), file=bytes(file_bytes))

def decode(data, rows):
    assert len(data) >= 462
    head = struct.unpack_from("<8s7Q", data)
    assert head == (b"NBOBS001", 1, len(rows), INPUT_BYTES, 256, 256, 144, 390), head
    uts = data[64:454]
    kernel = {key:uts[i*65:(i+1)*65].split(b"\0",1)[0].decode("ascii", "replace")
              for i,key in enumerate(("sysname","nodename","release","version","machine","domainname"))}
    assert kernel["sysname"] == "Linux" and kernel["machine"] == "x86_64"
    offset, decoded = 454, []
    for index, value in enumerate(rows):
        start = offset
        assert data[offset:offset+INPUT_BYTES] == encode_one(value), (index, "input")
        offset += INPUT_BYTES
        record_offset = offset
        record = struct.unpack_from("<32Q", data, offset)
        offset += 256
        assert record[0] == index and 0 <= record[2] < 1 << 31 and 0 <= record[3] < 1 << 31
        assert record[2] != record[3]
        target = U64 if value["kind"] == 1 else record[2] | value["fd_high"]
        assert record[1] == target
        assert record[27:29] == (256,144) and record[29] == record[26] and record[30:] == (0,0)
        assert record[26] <= 128
        stat_offset = offset
        stat_raw = [data[offset+i*144:offset+(i+1)*144] for i in range(3)]
        assert all(len(x) == 144 for x in stat_raw)
        stats = [struct.unpack("<18Q", raw) for raw in stat_raw]
        offset += 432
        memory_offset = offset
        memory = data[offset:offset+256]
        assert len(memory) == 256
        offset += 256
        file_offset = offset
        content = data[offset:offset+record[26]]
        assert len(content) == record[26]
        offset += record[26]
        observed = dict(set_result=signed(record[4]), io_result=signed(record[5]),
            target_fl=[signed(record[i]) for i in (6,8,10)],
            alias_fl=[signed(record[i]) for i in (7,9,11)],
            target_fd=[signed(record[i]) for i in (12,14,16)],
            alias_fd=[signed(record[i]) for i in (13,15,17)],
            shared_cursor=[signed(x) for x in record[18:21]],
            control_cursor=[signed(x) for x in record[21:24]],
            filesystem_magic=record[24], initial_size=record[25], final_size=record[26])
        model = expected(value)
        stable = (0,1,2,3,4,5,7,8,15,16,17)
        checks = dict(observed=observed == model["observed"], full_memory=memory == model["memory"],
            full_file=content == model["file"], fcntl_full_stat_unchanged=stat_raw[0] == stat_raw[1],
            sizes=[s[6] for s in stats] == [64,64,len(model["file"])],
            io_stable_stat_fields=all(stats[0][i] == stats[2][i] for i in stable))
        decoded.append(dict(index=index, label=value["label"], status="PASS" if all(checks.values()) else "FAIL",
            observed=observed, expected=model["observed"], checks=checks, file_bytes=len(content),
            memory_sha256=sha(memory), file_sha256=sha(content), stat_sha256=[sha(x) for x in stat_raw],
            raw_offsets=dict(input=start, record=record_offset, stat=stat_offset,
                             memory=memory_offset, file=file_offset, end=offset)))
    assert data[offset:] == b"NBEND001", (offset, len(data), "footer")
    return dict(status="PASS" if all(r["status"] == "PASS" for r in decoded) else "FAIL",
        kernel=kernel, cases=len(rows), tested_calls=2*len(rows), rows=decoded,
        raw_bytes=len(data), raw_sha256=sha(data),
        scope="F_SETFL plus one read/write/pread64/pwrite64 per fixture; setup and observations counted separately",
        stat_timestamp_scope="Full snapshots retained; F_SETFL must preserve all bytes; post-I/O timestamps have no equality oracle")

def reject_corrupted(data, rows):
    decoded = decode(data, rows)
    assert decoded["status"] == "PASS"
    offsets = decoded["rows"][0]["raw_offsets"]
    record, stats = offsets["record"], offsets["stat"]
    variants = [("set-result",record+4*8), ("io-result",record+5*8),
        ("target-fl",record+8*8), ("alias-fl",record+9*8),
        ("target-fd",record+14*8), ("alias-fd",record+15*8),
        ("shared-cursor",record+20*8), ("control-cursor",record+23*8),
        ("before-stat",stats), ("middle-stat",stats+144), ("after-stat",stats+288),
        ("memory",offsets["memory"]), ("file",offsets["file"]), ("input",offsets["input"])]
    results = []
    for label, position in variants:
        corrupt = bytearray(data);corrupt[position] ^= 1
        try:
            rejected = decode(bytes(corrupt), rows)["status"] != "PASS"
        except (AssertionError, ValueError, struct.error):
            rejected = True
        assert rejected, label
        results.append(dict(label=label, status="PASS", altered_offset=position, rejected=True))
    for label, corrupt in (("truncated",data[:-1]), ("trailing",data+b"\0")):
        try:
            rejected = decode(corrupt, rows)["status"] != "PASS"
        except (AssertionError, ValueError, struct.error):
            rejected = True
        assert rejected, label
        results.append(dict(label=label, status="PASS", rejected=True))
    return dict(status="PASS", controls=results, count=len(results))

def verify_saved(report):
    assert report["schema"] == "heptakernel.linux-ofd-nonblock-reference.v1"
    assert type(report["development_host_only"]) is bool
    development = report["development_host_only"]
    names = ("host",) if development else ("host", "pc", "q35")
    assert set(report["campaigns"]) == set(names)
    assert report["status"] == ("DEVELOPMENT_OBSERVED" if development else "PASS")
    assert report["selected_pinned_reference_qualified"] is (not development)
    assert report["full_linux_acceptance"] == "HOLD" and report["runtime_qualified"] is False
    assert report["native_hia_calls"] == report["heptakernel_guest_executions"] == 0
    assert report["expected_results_in_guest_inputs"] is False
    assert report["source_base"] == "94836897c4543f90962e6fd9d869991b81e90033"
    repository = Path(report["source_repository"]).resolve()
    assert repository == Path(__file__).resolve().parents[1]
    lock_path = repository / "compatibility/linux-shmem-reference-lock.json"
    required_sources = {str(p.resolve()) for p in [Path(__file__).resolve(), SOURCE,
        Path(pinned.__file__).resolve(), lock_path,
        *sorted(p for p in pinned.LOCKED.rglob("*") if p.is_file())]}
    assert set(report["source_inputs"]) == required_sources
    for path, item in report["source_inputs"].items():
        assert identity(path) == {k:item[k] for k in ("path", "bytes", "sha256")}
        assert identity(item["snapshot"]["path"]) == item["snapshot"]
        assert all(item["snapshot"][k] == item[k] for k in ("bytes", "sha256"))
    assert set(report["tools"]) == {"gcc", "nm", "readelf", "python", "qemu", "qemu_binary"}
    for item in report["tools"].values():
        assert identity(item["path"]) == item
    assert report["tools"]["qemu_binary"]["sha256"] == "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
    for key in ("reference_kernel", "reference_configuration", "reference_build_report",
                "init", "inputs", "controls", "initramfs"):
        assert identity(report[key]["path"]) == report[key]
    pinned.verify_sources()
    lock = json.loads(lock_path.read_bytes())
    built = json.loads(Path(report["reference_build_report"]["path"]).read_bytes())
    assert report["reference_kernel"]["sha256"] == lock["bzImage_sha256"] == built["bzImage"]["sha256"]
    assert report["reference_configuration"]["sha256"] == lock["configuration_sha256"] == built["resolved_config_sha256"]
    assert built["status"] == "PASS" and built["kernel_release"] == lock["kernel_release"] == "7.3.4"
    rows = json.loads(Path(report["controls"]["path"]).read_bytes())
    assert rows == list(cases()) and len(rows) == 604
    assert Path(report["inputs"]["path"]).read_bytes() == encode(rows)
    assert report["cases"] == 604 and report["tested_calls_per_execution"] == 1208
    assert report["host_tested_syscalls"] == 1208
    assert report["pinned_linux_boots"] == (0 if development else 2)
    assert report["pinned_tested_syscalls"] == (0 if development else 2416)
    count = 0
    host_raw = None
    for name in names:
        campaign = report["campaigns"][name]
        assert campaign["target_kernel_execution"] is (name != "host")
        assert identity(campaign["observation"]["path"]) == campaign["observation"]
        raw = Path(campaign["observation"]["path"]).read_bytes()
        decoded = decode(raw, rows)
        claimed = {k:v for k,v in campaign.items() if k not in ("observation", "target_kernel_execution")}
        assert json.loads(json.dumps(decoded)) == json.loads(json.dumps(claimed))
        assert decoded["status"] == "PASS" and decoded["tested_calls"] == 1208
        if name == "host":
            host_raw = raw
        else:
            assert decoded["kernel"]["release"] == lock["kernel_release"]
        count += decoded["tested_calls"]
    assert host_raw is not None
    assert report["observation_corruption_controls"] == reject_corrupted(host_raw, rows)
    assert report["observation_corruption_controls"]["count"] == 16
    if development:
        assert "host_effects_match_pinned" not in report
    else:
        fields = ("observed", "memory_sha256", "file_sha256", "file_bytes")
        select = lambda name:[{k:r[k] for k in fields} for r in report["campaigns"][name]["rows"]]
        assert select("pc") == select("q35")
        assert report["host_effects_match_pinned"] is (select("host") == select("pc"))
    assert count == (1208 if development else 3624)
    return dict(status="PASS", raw_tested_syscall_observations=count,
                new_native_hia_calls=0, new_linux_executions=0,
                source_inputs=len(report["source_inputs"]),
                input_snapshot_bindings=True, generated_case_inputs_bound=True,
                exact_campaign_metadata_bound=True, corruption_controls_replayed=16)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("repository","kernel-build","qemu","qemu-binary","output"):
        parser.add_argument("--"+name,type=Path)
    parser.add_argument("--host-only",action="store_true")
    parser.add_argument("--verify-report",type=Path)
    a=parser.parse_args()
    if a.verify_report is not None:
        print(json.dumps(verify_saved(json.loads(a.verify_report.read_bytes())),sort_keys=True))
        return
    for key,value in vars(a).items():
        if key not in ("host_only","verify_report"):
            assert value is not None,key
            setattr(a,key,value.resolve())
    assert a.repository == Path(__file__).resolve().parents[1]
    out=a.output;out.mkdir(parents=True,exist_ok=False)
    report=dict(schema="heptakernel.linux-ofd-nonblock-reference.v1",status="FAIL",
        full_linux_acceptance="HOLD",runtime_qualified=False,native_hia_calls=0,
        heptakernel_guest_executions=0,development_host_only=a.host_only,commands=[],campaigns={},
        source_base="94836897c4543f90962e6fd9d869991b81e90033",
        source_repository=str(a.repository),
        scope="Selected regular-file O_NONBLOCK/O_APPEND open and F_SETFL behavior; shared alias flags, independent descriptor flags, full file and buffer effects.",
        expected_results_in_guest_inputs=False)
    def checkpoint():save(out/"report.json",report)
    try:
        lock_path=a.repository/"compatibility/linux-shmem-reference-lock.json"
        lock=json.loads(lock_path.read_bytes())
        kernel,config=a.kernel_build/"bzImage",a.kernel_build/"config"
        build_path=a.kernel_build/"reference-build-report.json"
        built=json.loads(build_path.read_bytes())
        assert identity(kernel)["sha256"]==lock["bzImage_sha256"]==built["bzImage"]["sha256"]
        assert identity(config)["sha256"]==lock["configuration_sha256"]==built["resolved_config_sha256"]
        assert built["status"]=="PASS" and built["kernel_release"]==lock["kernel_release"]=="7.3.4"
        sources=[Path(__file__).resolve(),SOURCE,Path(pinned.__file__).resolve(),lock_path,
                 *sorted(p for p in pinned.LOCKED.rglob("*") if p.is_file())]
        report["source_inputs"]={}
        for i,path in enumerate(sources):
            snap=out/"sources"/f"{i:02d}-{path.name}";snap.parent.mkdir(exist_ok=True)
            snap.write_bytes(path.read_bytes())
            report["source_inputs"][str(path)]=dict(identity(path),snapshot=identity(snap))
        tools={name:identity(Path(shutil.which(name))) for name in ("gcc","nm","readelf")}
        tools.update(python=identity(Path(sys.executable)),qemu=identity(a.qemu),qemu_binary=identity(a.qemu_binary))
        assert tools["qemu_binary"]["sha256"]=="d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
        report.update(tools=tools,reference_kernel=identity(kernel),reference_configuration=identity(config),
                      reference_build_report=identity(build_path),reference_sources=pinned.verify_sources())
        proc,cmd=run([a.qemu,"--version"],out,"qemu-version");report["commands"].append(cmd)
        assert proc.returncode==0 and b"10.0.13" in proc.stdout
        init=out/"init"
        argv=[tools["gcc"]["path"],"-std=c11","-Os","-ffreestanding","-fno-builtin",
              "-fno-stack-protector","-fno-tree-loop-distribute-patterns","-fno-strict-aliasing",
              "-fno-pie","-no-pie","-nostdlib","-static","-Wl,--build-id=none","-Wl,-e,_start",SOURCE,"-o",init]
        proc,cmd=run(argv,out,"compile");report["commands"].append(cmd)
        assert proc.returncode==0,proc.stderr
        proc,cmd=run([tools["nm"]["path"],"-u",init],out,"undefined");report["commands"].append(cmd)
        assert proc.returncode==0 and not proc.stdout.strip()
        proc,cmd=run([tools["readelf"]["path"],"-l",init],out,"program-headers");report["commands"].append(cmd)
        assert proc.returncode==0 and b"INTERP" not in proc.stdout
        rows=list(cases())
        assert len(rows)==604 and len(rows)<=1024 and len({r["label"] for r in rows})==len(rows)
        payload=encode(rows);(out/"cases.bin").write_bytes(payload);save(out/"controls.json",rows)
        entries=[(name,stat.S_IFDIR|0o755,b"",0,0) for name in ("dev","proc")]
        entries+=[("dev/console",stat.S_IFCHR|0o600,b"",5,1),("init",stat.S_IFREG|0o755,init.read_bytes(),0,0),
                  ("cases.bin",stat.S_IFREG|0o400,payload,0,0)]
        initrd=out/"initramfs.cpio.gz";initrd.write_bytes(gzip.compress(pinned.newc(entries),mtime=0))
        report.update(init=identity(init),inputs=identity(out/"cases.bin"),controls=identity(out/"controls.json"),
            initramfs=identity(initrd),input_freeze_monotonic_ns=time.monotonic_ns(),
            cases=len(rows),tested_calls_per_execution=2*len(rows))
        checkpoint()
        proc,cmd=run([init],out,"host",input=payload);report["commands"].append(cmd)
        assert proc.returncode==0 and b"HEPTAKERNEL_NONBLOCK_REFERENCE COMPLETE" in proc.stderr
        host=decode(proc.stdout,rows)
        report["campaigns"]["host"]=dict(host,observation=identity(out/"host.stdout"),target_kernel_execution=False)
        assert host["status"]=="PASS",[r for r in host["rows"] if r["status"]!="PASS"][:4]
        report["observation_corruption_controls"]=reject_corrupted(proc.stdout,rows)
        checkpoint()
        if not a.host_only:
            for board in ("pc","q35"):
                records=out/(board+"-records.bin")
                argv=[a.qemu,"-machine",board,"-cpu","qemu64,la57=off","-m","128M","-smp","1","-accel","tcg",
                    "-nodefaults","-display","none","-serial","stdio","-monitor","none","-no-reboot",
                    "-device","isa-debug-exit,iobase=0xf4,iosize=0x4","-chardev","file,id=records,path="+str(records),
                    "-device","isa-debugcon,iobase=0xe8,chardev=records","-kernel",kernel,"-initrd",initrd,
                    "-append","console=ttyS0 panic=-1 rdinit=/init no5lvl"]
                proc,cmd=run(argv,out,"linux-"+board,timeout=55);report["commands"].append(cmd);checkpoint()
                assert proc.returncode==33 and b"HEPTAKERNEL_NONBLOCK_REFERENCE COMPLETE" in proc.stdout
                result=decode(records.read_bytes(),rows)
                assert result["kernel"]["release"]==lock["kernel_release"] and result["status"]=="PASS"
                report["campaigns"][board]=dict(result,observation=identity(records),target_kernel_execution=True)
                checkpoint()
            fields=("observed","memory_sha256","file_sha256","file_bytes")
            select=lambda name:[{k:r[k] for k in fields} for r in report["campaigns"][name]["rows"]]
            assert select("pc")==select("q35")
            report["host_effects_match_pinned"]=select("host")==select("pc")
        report.update(status="DEVELOPMENT_OBSERVED" if a.host_only else "PASS",
            selected_pinned_reference_qualified=not a.host_only,
            host_tested_syscalls=report["campaigns"]["host"]["tested_calls"],pinned_linux_boots=0 if a.host_only else 2,
            pinned_tested_syscalls=sum(report["campaigns"][b]["tested_calls"] for b in ("pc","q35") if b in report["campaigns"]))
        report["complete_saved_observation_readback"]=verify_saved(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error))
        raise
    finally:checkpoint()
    print(json.dumps({k:report[k] for k in ("status","cases","tested_calls_per_execution","host_tested_syscalls",
                     "pinned_linux_boots","pinned_tested_syscalls","complete_saved_observation_readback")},sort_keys=True))

if __name__=="__main__":
    main()

