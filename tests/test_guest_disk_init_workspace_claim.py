#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the explicit physical claim image on PC/Q35 with whole readback.

QEMU starts paused. A generic loader seeds the physical payload and guards.
Two negative input fixtures materialize the original BSS with generation
1 or 2^32; every machine-code byte and physical address is unchanged.
QMP reads physical bytes and later stops/quits this harness's own guest.
No live guest memory or machine code is patched.
"""
from __future__ import annotations
import argparse, ast, json, re, shutil, socket, struct, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Physical claim guest qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
import build_disk_init_workspace_claim_runtime as runtime
import disk_init_runtime_support as support
import default_task_workspace_memory_oracle as ram
import archive_qualified_qemu as qemu_archive
QMP, cpu_registers = support.QMP, support.cpu_registers
predict_live_user_pages, data_word_address = support.predict_live_user_pages, support.data_word_address
dump_allocated_user_memory = support.dump_allocated_user_memory
DONE_OFFSET, COUNTER_OFFSET = support.DONE_OFFSET, support.COUNTER_OFFSET
sha, identity, write_json = runtime.sha, runtime.identity, runtime.write_json
MASK = (1<<64)-1
LOW, HIGH = runtime.RESERVATION
GUEST_SCHEMA = "heptakernel.disk-init-workspace-claim-guests.v1"


def word(raw, at):
    return struct.unpack_from("<Q",raw,at)[0]


def seed_bytes():
    # Distinct guards and entirely nonzero payload; all are read back before
    # the first emulated instruction and after the actual HIA call.
    body = bytes((i % 255)+1 for i in range(4096))
    return bytes([0x57])*4096 + body*256 + bytes([0xa9])*4096


def check_qemu(wrapper, binary):
    wrapper,binary = Path(wrapper).resolve(),Path(binary).resolve()
    assert wrapper.read_bytes() == qemu_archive.WRAPPER.encode()
    manifest_path = wrapper.parent/"manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    assert manifest["schema"] == "heptakernel.qualified-qemu-runtime.v1"
    assert manifest["qemu_sha256"] == qemu_archive.QEMU_SHA256
    assert manifest["wrapper_sha256"] == sha(wrapper.read_bytes())
    assert binary == wrapper.parent/manifest["binary"]
    assert sha(binary.read_bytes()) == qemu_archive.QEMU_SHA256
    paths = set()
    for row in manifest["files"]:
        path = wrapper.parent/row["path"]
        assert row["path"] not in paths
        paths.add(row["path"])
        assert path.resolve().is_relative_to(wrapper.parent) and not path.is_symlink()
        assert path.stat().st_mode & 0o777 == row["mode"]
        raw = path.read_bytes()
        assert len(raw) == row["bytes"] and sha(raw) == row["sha256"]
    return dict(wrapper=identity(wrapper),binary=identity(binary),
        manifest=identity(manifest_path),files=len(paths),complete_runtime_manifest_verified=True)


def dump_workspace(monitor, machine, symbols, output):
    machine["dumps"]["workspace-reservation"] = monitor.dump(LOW,HIGH-LOW,
        Path(output)/"workspace-reservation.bin")
    memory = Path(machine["dumps"]["kernel-memory"]["file"]["path"]).read_bytes()
    at = symbols["workspace_claim_control"] - symbols["__kernel_start"]
    control = memory[at:at+24640]
    assert len(control) == 24640
    if word(control,0) == 3:
        machine["pmm_observation"] = support.dump_allocated_user_memory(monitor,machine,symbols,output)
    else:
        machine["pmm_observation"] = None


RUNNER_REPLACEMENTS = [["frame_dumper=None):","frame_dumper=None,seed=None,initial_generation=0):"],["    if module is not None:argv+=['-initrd',str(module)]\n","    assert seed is not None and Path(seed).read_bytes()==seed_bytes()\n    assert ',' not in str(seed)\n    assert initial_generation in (0,1,1<<32)\n    argv+=['-S','-device','loader,file='+str(seed)+',addr=0x61f000,force-raw=on']\n    if module is not None:argv+=['-initrd',str(module)]\n"],["record=dict(command=argv,readonly_media=readonly,","record=dict(command=argv,preboot_seed=identity(seed),initial_generation=initial_generation,readonly_media=readonly,"],["        monitor=QMP(parent,output/'qmp.jsonl');deadline=time.monotonic()+timeout\n","        monitor=QMP(parent,output/'qmp.jsonl')\n        assert monitor.command('query-status')['running'] is False\n        record['poweron_workspace']=monitor.dump(LOW,HIGH-LOW,output/'poweron-workspace.bin')\n        assert Path(record['poweron_workspace']['file']['path']).read_bytes()==seed_bytes()\n        record['poweron_control']=monitor.dump(symbols['workspace_claim_control'],24640,output/'poweron-control.bin')\n        initial_control=bytearray(24640)\n        struct.pack_into('<Q',initial_control,8,initial_generation)\n        assert Path(record['poweron_control']['file']['path']).read_bytes()==initial_control\n        record['poweron_pmm']=monitor.dump(symbols['pmm_metadata'],61504,output/'poweron-pmm.bin')\n        record['observed_before_first_guest_instruction']=True\n        monitor.command('cont')\n        deadline=time.monotonic()+timeout\n"]]

def derived_runner_source():
    raw = runtime.claim.ram.python_function_bytes(Path(support.__file__).read_bytes(),"run_machine")
    result = raw
    for before,after in RUNNER_REPLACEMENTS:
        assert result.count(before.encode()) == 1
        result = result.replace(before.encode(),after.encode(),1)
    inverse = result
    for before,after in reversed(RUNNER_REPLACEMENTS):
        assert inverse.count(after.encode()) == 1
        inverse = inverse.replace(after.encode(),before.encode(),1)
    assert inverse == raw
    return raw,result


def runner_binding():
    before,wanted = derived_runner_source()
    actual = runtime.claim.ram.python_function_bytes(Path(__file__).read_bytes(),"run_machine")
    assert actual == wanted
    return dict(original_file=identity(Path(support.__file__)),
        original_function=runtime.claim.ram.bytes_identity(before),
        derived_function=runtime.claim.ram.bytes_identity(actual),
        complete_forward_and_inverse_equal=True,
        retained_stop_dump_quit_and_error_cleanup=True,
        changes=["explicit preboot generic-loader inputs","paused start",
            "whole pre-instruction physical readback","resume after input verification"])

def run_machine(output,board,ram_mib,qemu,built,fixture,*,module=None,timeout=180,readonly=False,frame_dumper=None,seed=None,initial_generation=0):
    """Host-controlled stop/dump/quit; the kernel never sees observation goals."""
    import subprocess
    output=Path(output);symbols=built['physical_binding']['symbols']
    program=fixture['program'];parent,child=socket.socketpair()
    debug,hardware=output/'debug.log',output/'hardware.log'
    bus='pci.0' if board=='pc' else 'pcie.0'
    argv=[str(qemu),'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m',str(ram_mib)+'M',
      '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot',
      '-kernel',built['executable']['image']['path'],
      '-blockdev',json.dumps(dict(driver='file',filename=fixture['image'],**{'node-name':'ext2-file','read-only':readonly,'auto-read-only':False})),
      '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',**{'node-name':'ext2','read-only':readonly,'auto-read-only':False})),
      '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
      '-chardev','file,id=debug,path='+str(debug),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
      '-chardev','socket,id=qmp,fd='+str(child.fileno()),'-mon','chardev=qmp,mode=control',
      '-d','int','-D',str(hardware)]
    assert seed is not None and Path(seed).read_bytes()==seed_bytes()
    assert ',' not in str(seed)
    assert initial_generation in (0,1,1<<32)
    argv+=['-S','-device','loader,file='+str(seed)+',addr=0x61f000,force-raw=on']
    if module is not None:argv+=['-initrd',str(module)]
    record=dict(command=argv,preboot_seed=identity(seed),initial_generation=initial_generation,readonly_media=readonly,image=built['executable']['image'],started_monotonic_ns=time.monotonic_ns(),
                timeout_seconds=timeout,termination_method='external QMP stop, memory observation, then QMP quit',dumps={})
    write_json(output/'launch.json',record)
    stdout=(output/'qemu.stdout').open('wb');stderr=(output/'qemu.stderr').open('wb')
    process=None;monitor=None
    try:
        process=subprocess.Popen(argv,cwd=ROOT,stdout=stdout,stderr=stderr,pass_fds=(child.fileno(),));child.close()
        monitor=QMP(parent,output/'qmp.jsonl')
        assert monitor.command('query-status')['running'] is False
        record['poweron_workspace']=monitor.dump(LOW,HIGH-LOW,output/'poweron-workspace.bin')
        assert Path(record['poweron_workspace']['file']['path']).read_bytes()==seed_bytes()
        record['poweron_control']=monitor.dump(symbols['workspace_claim_control'],24640,output/'poweron-control.bin')
        initial_control=bytearray(24640)
        struct.pack_into('<Q',initial_control,8,initial_generation)
        assert Path(record['poweron_control']['file']['path']).read_bytes()==initial_control
        record['poweron_pmm']=monitor.dump(symbols['pmm_metadata'],61504,output/'poweron-pmm.bin')
        record['observed_before_first_guest_instruction']=True
        monitor.command('cont')
        deadline=time.monotonic()+timeout
        stopped_reason=None;live_user_stop_retries=0;predicted_pages=None
        while time.monotonic()<deadline:
            assert process.poll() is None,('QEMU ended before external observation',process.returncode)
            state=monitor.physical(symbols['runtime_state'],32)
            if state[15]:stopped_reason='runtime-fail-stop'
            elif state[2]==16:stopped_reason='process-exited'
            elif state[13]:
                if predicted_pages is None:predicted_pages=predict_live_user_pages(monitor,symbols,output)
                if monitor.physical(data_word_address(predicted_pages,DONE_OFFSET))[0]==program['token']:
                    assert monitor.physical(data_word_address(predicted_pages,COUNTER_OFFSET))[0]==program['actual_syscall_goal']
                    stopped_reason='user-owned-pause-loop'
            if stopped_reason:
                monitor.command('stop');text=monitor.human('info registers')
                # Preserve the exact QMP/HMP string before any parser can fail.
                # write_bytes retains CRLF; the QMP log also retains the reply.
                snapshot=output/'cpu-registers.txt';snapshot.write_bytes(text.encode('utf-8'))
                record['cpu_registers_snapshot']=identity(snapshot)
                registers=cpu_registers(text)
                live_user_in_kernel=stopped_reason=='user-owned-pause-loop' and registers['cpl']!=3
                if live_user_in_kernel:live_user_stop_retries+=1
                if registers['smm'] or live_user_in_kernel or (stopped_reason in ('runtime-fail-stop','process-exited') and not registers['hlt']):
                    monitor.command('cont');stopped_reason=None
                else:break
            time.sleep(0.05)
        assert stopped_reason,'external observation timeout'
        assert monitor.command('query-status')['running'] is False
        pic_snapshot=output/'pic-registers.txt'
        pic_snapshot.write_bytes(monitor.human('info pic').encode('utf-8'))
        record['pic_registers_snapshot']=identity(pic_snapshot)
        record.update(stopped_reason=stopped_reason,cpu=registers,stopped_monotonic_ns=time.monotonic_ns(),
                      live_user_observed_at_cpl3=stopped_reason=='user-owned-pause-loop',
                      live_user_stop_retries=live_user_stop_retries)
        ranges=[('low-memory',0,1048576),('kernel-memory',symbols['__kernel_start'],symbols['__kernel_end']-symbols['__kernel_start']),
                ('extra-metadata',symbols['__kernel_end'],0x5df000-symbols['__kernel_end']),
                ('dma-reservation',0x5df000,0xb000),('context-reservation',0x5ef000,0x2000)]
        if ram_mib*1048576>=0xc01000:ranges.append(('snapshot-reservation',0x7ff000,0x402000))
        else:ranges.append(('snapshot-left-page',0x7ff000,4096))
        for name,address,size in ranges:record['dumps'][name]=monitor.dump(address,size,output/(name+'.bin'))
        (dump_allocated_user_memory if frame_dumper is None else frame_dumper)(monitor,record,symbols,output)
        low=Path(record['dumps']['low-memory']['file']['path']).read_bytes()
        info=struct.unpack_from('<Q',Path(record['dumps']['kernel-memory']['file']['path']).read_bytes(),symbols['boot_request']-symbols['__kernel_start']+8)[0]
        flags=struct.unpack_from('<I',low,info)[0]
        if flags&8:
            count,table=struct.unpack_from('<II',low,info+20)
            extra=Path(record['dumps']['extra-metadata']['file']['path']).read_bytes()
            for index in range(count):
                address=table+16*index
                if address+16<=len(low):entry=low[address:address+16]
                else:
                    offset=address-symbols['__kernel_end'];assert 0<=offset and offset+16<=len(extra)
                    entry=extra[offset:offset+16]
                start,end=struct.unpack_from('<II',entry)
                record['dumps']['module-'+str(index)]=monitor.dump(start,end-start,output/('module-'+str(index)+'.bin'))
        monitor.command('quit');process.wait(timeout=10)
        assert process.returncode==0
        record.update(returncode=process.returncode,finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        record['error']=repr(error)
        if process is not None and process.poll() is None:
            try:
                if monitor is not None:monitor.command('quit')
                process.wait(timeout=5)
            except BaseException:process.kill();process.wait(timeout=5)
        raise
    finally:
        if monitor is not None:monitor.close()
        else:parent.close();child.close()
        stdout.close();stderr.close();write_json(output/'machine.json',record)
    return record


def observe_case(output, built, fixture, machine, case):
    symbols = built["physical_binding"]["symbols"]
    start = symbols["__kernel_start"]
    memory = Path(machine["dumps"]["kernel-memory"]["file"]["path"]).read_bytes()
    def get(name,size):
        offset = symbols[name]-start
        assert 0 <= offset and offset+size <= len(memory)
        return memory[offset:offset+size]
    def saved(row):
        assert identity(row["file"]["path"]) == row["file"]
        return Path(row["file"]["path"]).read_bytes()
    boot = get("boot_work",16384)
    control = get("workspace_claim_control",24640)
    observed = saved(machine["dumps"]["workspace-reservation"])
    seed = seed_bytes()
    assert saved(machine["poweron_workspace"]) == seed
    initial_control = saved(machine["poweron_control"])
    assert len(initial_control) == 24640
    expected_initial = bytearray(24640)
    struct.pack_into("<Q",expected_initial,8,case["initial_generation"])
    assert initial_control == bytes(expected_initial)
    assert observed[:4096] == seed[:4096] and observed[-4096:] == seed[-4096:]
    low = saved(machine["dumps"]["low-memory"])
    extra = saved(machine["dumps"]["extra-metadata"])
    admission = support.handoff(low,extra,get("boot_request",32),boot)
    assert admission["result"] == 0
    state = struct.unpack("<32Q",get("runtime_state",256))
    assert state[16:18] == (1,0)
    if case["initial_generation"]:
        assert machine["stopped_reason"] == "runtime-fail-stop"
        expected = [0]*32
        expected[0] = int.from_bytes(b"HDKINIT1","little")
        expected[1] = expected[2] = expected[15] = expected[16] = 1
        expected[3] = -16 & MASK
        expected[29] = symbols["boot_top"]
        assert state == tuple(expected)
        assert get("exec_fetch_context",512) == struct.pack("<32Q",*expected)+bytes(256)
        stop_report = support.observe_stop_report(get,True)
        image = Path(built["executable"]["image"]["path"]).read_bytes()
        phoff = struct.unpack_from("<I",image,28)[0]
        rx = struct.unpack_from("<8I",image,phoff)
        assert rx[0] == 1 and rx[2] == start and rx[6] == 5
        assert memory[:rx[4]] == image[rx[1]:rx[1]+rx[4]]
        assert machine["cpu"]["cpl"] == 0 and machine["cpu"]["hlt"]
        assert control == initial_control and observed == seed
        assert get("pmm_init_state",32) == bytes(32)
        assert get("pmm_metadata",61504) == saved(machine["poweron_pmm"])
        assert machine["pmm_observation"] is None
        assert not any(name.startswith("allocated-user-") for name in machine["dumps"])
        outcome = dict(kind="preseeded-generation-refusal",native_claim_status=(-16 & MASK),
            control_unchanged=True,payload_unchanged=True,zero_completions=0,
            retained_publications=0,admit_calls=0,guest_reentry_after_prior_success=False,
            PMM_and_user_claim_not_started=True,physical_payload_initialized=False,
            full_runtime_context_bytes_compared=512,native_stop_report=stop_report,
            complete_immutable_runtime_bytes_compared=rx[4])
    else:
        assert machine["stopped_reason"] == "user-owned-pause-loop"
        assert machine["cpu"]["cpl"] == 3 and state[15] == 0
        value,after,info = ram.predict("admit",(boot,bytes(24576)))
        assert value == 0 and after[0] == boot
        header = struct.pack("<8Q",3,1,1,0,1048576,0x620000,1048576,1)
        assert control == header+after[1]
        assert observed[4096:-4096] == bytes(1048576)
        pmm = machine["pmm_observation"]
        assert pmm["status"] == "PASS" and pmm["allocator_window"] == [0xc01000,0x4000000]
        for row in pmm["arenas"]:
            assert HIGH <= row["base"] < row["end"]
        pages = pmm["physical_pages"]
        assert len(pages) == len(set(pages)) == 6
        assert all(HIGH <= page and page%4096 == 0 for page in pages)
        assert all(page+4096 <= start or symbols["__kernel_end"] <= page for page in pages)
        tables = get("pml4",24576)
        assert tables[1567*8:1825*8] == bytes(258*8)
        assert machine["cpu"]["cr3"] == symbols["pml4"]
        original = support.observe(output,built,fixture,machine,"positive")
        outcome = dict(kind="physical-zero-and-retain",native_claim_status=0,
            complete_payload_bytes_compared=1048576,zero_completions=1,retained_publications=1,
            admit_calls=1,complete_ram_record_bytes_compared=24576,
            actual_boot_snapshot_bytes_compared=16384,PMM=pmm,original_runtime_observations=original,
            physical_initial_user_pages=pages,physical_initial_user_stack=pages[0],
            workspace_and_guards_absent_after_original_user_paging=True,
            table_words_observed=[1567,1825],physical_payload_initialized=True)
    return dict(status="PASS",**outcome,complete_guard_bytes_compared=8192,
        complete_control_bytes_compared=24640,original_memory_admission=admission,
        actual_kernel_extent=[start,symbols["__kernel_end"]],
        actual_boot_snapshot_sha256=sha(boot),workspace_reservation_sha256=sha(observed),
        control_immutable_at_observed_boundary=True,source_runtime_qualified=False,
        activation_called=False,exclusive_task_lease_granted=False)


def source_paths(built):
    base = json.loads(Path(built["baseline"]["report"]["path"]).read_bytes())
    paths = set(runtime.source_paths(base)) | {Path(__file__).resolve(),
        Path(qemu_archive.__file__).resolve(),Path(ram.__file__).resolve(),
        Path(ram.boot_model.__file__).resolve(),support.disk.USER_PROGRAM_TEMPLATE}
    pending,seen = [Path(__file__).resolve()],set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node,ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names = [node.module,*[node.module+"."+a.name for a in node.names]]
            for name in names:
                suffix = Path(*name.split(".")).with_suffix(".py")
                for candidate in (ROOT/suffix,ROOT/"tests"/suffix,ROOT/"tools"/suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(paths | seen)

def input_image_bytes(raw, built, generation):
    """Only materialize the original NOBITS initial data; preserve all code."""
    assert type(generation) is int and generation in (1,1<<32)
    h = struct.unpack_from("<16sHHIIIIIHHHHHH",raw)
    assert h[0][:7] == b"\x7fELF\x01\x01\x01"
    assert h[1:4] == (2,3,1) and h[8:14] == (52,32,2,40,15,14)
    phoff,shoff = h[5:7]
    ph = [struct.unpack_from("<8I",raw,phoff+i*32) for i in range(2)]
    assert ph[0][0] == ph[1][0] == 1 and ph[0][6] == 5 and ph[1][6] == 6
    rw = ph[1]
    sh = [struct.unpack_from("<10I",raw,shoff+i*40) for i in range(15)]
    strings = raw[sh[14][4]:sh[14][4]+sh[14][5]]
    names = [strings[s[0]:].split(b"\0",1)[0].decode() for s in sh]
    assert names.count(".bss") == 1
    index = names.index(".bss");bss = sh[index]
    assert bss[1:4] == (8,3,rw[2]+rw[4])
    assert bss[4] == rw[1]+rw[4] and bss[5] == rw[5]-rw[4]
    assert rw[2] == rw[3] == 0x400000 and rw[7] == 4096
    at,size = bss[4],bss[5]
    control = built["physical_binding"]["symbols"]["workspace_claim_control"]
    offset = control+8-bss[3]
    assert 0 <= offset and offset+8 <= size
    data = bytearray(size);struct.pack_into("<Q",data,offset,generation)
    out = bytearray(raw[:at]+data+raw[at:])
    struct.pack_into("<I",out,32,shoff+size)
    struct.pack_into("<I",out,phoff+32+16,rw[5])
    for i,s in enumerate(sh):
        new = list(s)
        if i == index:
            new[1] = 1
        elif new[4] >= at:
            new[4] += size
        struct.pack_into("<10I",out,shoff+size+i*40,*new)
    # Every original byte is recovered, including all nonloaded metadata.
    inverse = bytearray(out[:at]+out[at+size:])
    inverse[:52] = raw[:52]
    inverse[phoff:phoff+64] = raw[phoff:phoff+64]
    inverse[shoff:shoff+600] = raw[shoff:shoff+600]
    assert inverse == raw
    assert out[at:at+size] == data
    # Compare complete physical PT_LOAD extents, including all old BSS.
    old_rw = raw[rw[1]:rw[1]+rw[4]]+bytes(rw[5]-rw[4])
    expected = bytearray(old_rw)
    struct.pack_into("<Q",expected,control+8-rw[2],generation)
    assert out[rw[1]:rw[1]+rw[5]] == expected
    rx = ph[0]
    assert out[rx[1]:rx[1]+rx[4]] == raw[rx[1]:rx[1]+rx[4]]
    return bytes(out),dict(initial_generation=generation,complete_inverse_equal=True,
        initialized_data_only=True,native_code_and_entry_unchanged=True,
        compared_read_execute_bytes=rx[4],compared_read_write_bytes=rw[5],
        physical_initialization=[control+8,control+16],
        original_bss_type=8,fixture_bss_type=1,original_image=identity(built["executable"]["image"]["path"]))


def input_image(output,built,generation):
    path = Path(output)/"generation-input.elf"
    raw = Path(built["executable"]["image"]["path"]).read_bytes()
    encoded,binding = input_image_bytes(raw,built,generation)
    path.write_bytes(encoded)
    assert path.read_bytes() == encoded
    return dict(binding,image=identity(path))


def run_case(output, case, args, built, frozen):
    output.mkdir()
    report = dict(status="FAIL",case=case,runtime_image=built["executable"]["image"])
    try:
        executed = built
        if case["initial_generation"]:
            binding = input_image(output,built,case["initial_generation"])
            executed = dict(built,executable=dict(built["executable"],image=binding["image"]))
            report["initial_image_binding"] = binding
        report["executed_image"] = executed["executable"]["image"]
        program = support.user_program(output/"program",frozen,case["variant"])
        fixture = support.make_disk(output/"disk",program,case["block_size"],frozen)
        initial_disk = Path(fixture["image"]).read_bytes()
        seed = output/"physical-input.bin"
        seed.write_bytes(seed_bytes())
        report.update(program=program,fixture=fixture,seed=identity(seed),
            disk_before_sha256=sha(initial_disk))
        write_json(output/"report.json",report)
        machine = run_machine(output,case["board"],case["ram_mib"],args.qemu,executed,fixture,
            readonly=True,frame_dumper=dump_workspace,seed=seed,
            initial_generation=case["initial_generation"])
        report["machine"] = machine
        write_json(output/"report.json",report)
        observations = observe_case(output,built,fixture,machine,case)
        assert Path(fixture["image"]).read_bytes() == initial_disk
        assert identity(seed) == report["seed"]
        assert identity(report["executed_image"]["path"]) == report["executed_image"]
        report.update(status="PASS",observations=observations,backing_disk_unchanged=True,
            complete_backing_disk_bytes_compared=len(initial_disk))
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        write_json(output/"report.json",report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-report","qemu","qemu-binary","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    for name,value in vars(args).items():
        setattr(args,name,value.resolve())
    built = runtime.verify(json.loads(args.runtime_report.read_bytes()))
    output = args.output
    output.mkdir(parents=True,exist_ok=False)
    report = dict(schema=GUEST_SCHEMA,status="FAIL",output=str(output),argv=sys.argv,
        runtime_report=identity(args.runtime_report),runtime_image=built["executable"]["image"],
        runtime_qualified=False,default_profile_changed=False,full_linux_acceptance="HOLD",
        results=[],activation_called=False,exclusive_task_lease_granted=False)
    try:
        qemu = check_qemu(args.qemu,args.qemu_binary)
        sources = {str(p.relative_to(ROOT)):identity(p) for p in source_paths(built)}
        for name,row in sources.items():
            path = output/"inputs"/name
            path.parent.mkdir(parents=True,exist_ok=True)
            data = (ROOT/name).read_bytes()
            assert sha(data) == row["sha256"]
            path.write_bytes(data)
        report.update(source_inputs=sources,qemu=qemu,runner_derivation=runner_binding(),
            fixture_tools={name:identity(Path(shutil.which(name)).resolve()) for name in
                ('as','ld','objdump','mke2fs','debugfs','e2fsck')},
            model_sources=ram.verify_source_files(ROOT))
        commands = []
        version = runtime.command(output,"qemu-version",[args.qemu,"--version"],commands).decode()
        assert "10.0.13" in version
        frozen = time.monotonic_ns()
        report.update(commands=commands,version=version,all_inputs_frozen_monotonic_ns=frozen)
        write_json(output/"report.json",report)
        cases = []
        for board in ("pc","q35"):
            for ram_mib,variant,block_size in ((32,"a",1024),(64,"b",4096)):
                cases.append(dict(name=f"{board}-ram{ram_mib}-fresh",board=board,
                    ram_mib=ram_mib,variant=variant,block_size=block_size,initial_generation=0))
            for generation in (1,1<<32):
                cases.append(dict(name=f"{board}-generation-{generation}",board=board,
                    ram_mib=64,variant="a",block_size=1024,initial_generation=generation))
        for case in cases:
            result = run_case(output/case["name"],case,args,built,frozen)
            report["results"].append(result)
            write_json(output/"report.json",report)
        runtime.verify(json.loads(args.runtime_report.read_bytes()))
        assert identity(args.runtime_report) == report["runtime_report"]
        assert qemu == check_qemu(args.qemu,args.qemu_binary)
        assert report["runner_derivation"] == runner_binding()
        assert set(sources) == {str(p.relative_to(ROOT)) for p in source_paths(built)}
        for name,row in sources.items():
            assert identity(ROOT/name) == row
            assert sha((output/"inputs"/name).read_bytes()) == row["sha256"]
        for row in report["fixture_tools"].values():
            assert identity(row["path"]) == row
        observations = [r["observations"] for r in report["results"]]
        assert len(observations) == 8
        clears = sum(r["zero_completions"] for r in observations)
        retained = sum(r["retained_publications"] for r in observations)
        assert clears == retained == 4
        report.update(status="PASS",guest_boots=8,completed_claim_calls=8,
            successful_physical_zero_and_retain=4,preseeded_generation_refusals=4,
            total_payload_bytes_compared=8*1048576,total_guard_bytes_compared=8*8192,
            total_control_bytes_compared=8*24640,
            completed_user_syscalls=sum(r.get("original_runtime_observations",{}).get("actual_syscalls",0)
                for r in observations),single_runtime_image=False,
            production_runtime_images=1,negative_initialized_data_variants=2,
            compiled_machine_code_unique=True,production_boots=4,initialized_data_refusal_boots=4,
            preboot_inputs_read_before_first_instruction=True,live_guest_memory_writes_by_observer=0,
            all_sources_tools_disks_and_runtime_reread=True,output_files=runtime.claim.ram.output_files(output))
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        report["output_files"] = runtime.claim.ram.output_files(output)
        write_json(output/"report.json",report)
    print(json.dumps({name:report[name] for name in ("status","guest_boots","completed_claim_calls",
        "successful_physical_zero_and_retain","preseeded_generation_refusals",
        "total_payload_bytes_compared","total_guard_bytes_compared","completed_user_syscalls")}))


if __name__ == "__main__":
    main()
