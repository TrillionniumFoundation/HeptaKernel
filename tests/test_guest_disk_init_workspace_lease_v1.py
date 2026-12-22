#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual one-BSP workspace lease observations at exact hardware breakpoints.

Production text is never patched. The explicit poisoned-payload control alone
writes one data byte after native activation and before native zero readback.
Every other guest observation uses read-only QMP memory access.
"""
from __future__ import annotations
import argparse, ast, json, shutil, socket, struct, subprocess, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Workspace lease guest qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_workspace_lease_v1_runtime as runtime
import test_guest_disk_init_workspace_claim as claim_guest
import disk_init_runtime_support as support
import default_task_workspace_memory_oracle as ram
sha, identity, write_json = runtime.sha, runtime.identity, runtime.write_json
SCHEMA = 'heptakernel.disk-init-workspace-lease-guests.v1'
MASK, NX = (1 << 64) - 1, 1 << 63
LOW, HIGH = 0x61f000, 0x721000
FAULT_ADDRESS, FAULT_BYTE = 0x71ffff, 0x7f


class HardwareBreakpoints:
    """Small recorded RSP subset; Z1 is a hardware execution breakpoint.

No Z0 software breakpoint or register write is admitted. The single allowed M
command is tied to the explicitly requested final-payload-byte control.
"""
    def __init__(self, connection, output):
        self.connection = connection
        connection.settimeout(180)
        self.log = Path(output).open('w')
        self.armed = set()
        self.data_writes = 0

    def record(self, direction, payload):
        self.log.write(json.dumps(dict(direction=direction, payload=payload,
            monotonic_ns=time.monotonic_ns())) + '\n')
        self.log.flush()

    def byte(self):
        value = self.connection.recv(1)
        assert len(value) == 1, 'RSP connection closed'
        return value

    def response(self):
        assert self.byte() == b'$'
        payload = bytearray()
        while True:
            value = self.byte()
            if value == b'#':
                break
            payload += value
        digest = self.byte() + self.byte()
        assert sum(payload) & 255 == int(digest, 16)
        self.connection.sendall(b'+')
        text = payload.decode('ascii')
        self.record('response', text)
        return text

    def command(self, text, *, wait=True):
        payload = text.encode('ascii')
        self.record('request', text)
        self.connection.sendall(b'$' + payload + b'#' + f'{sum(payload)&255:02x}'.encode())
        assert self.byte() == b'+'
        return self.response() if wait else None

    def add(self, address):
        assert address not in self.armed
        assert self.command(f'Z1,{address:x},1') == 'OK'
        self.armed.add(address)

    def remove(self, address):
        assert address in self.armed
        assert self.command(f'z1,{address:x},1') == 'OK'
        self.armed.remove(address)

    def continue_to_stop(self):
        assert self.armed
        reply = self.command('c')
        assert reply.startswith(('T05', 'S05')), reply
        return reply

    def continue_without_stop(self):
        assert not self.armed
        self.command('c', wait=False)

    def inject_declared_byte(self):
        assert self.armed and self.data_writes == 0
        assert self.command(f'M{FAULT_ADDRESS:x},1:{FAULT_BYTE:02x}') == 'OK'
        self.data_writes = 1

    def close(self):
        self.connection.close()
        self.log.close()


def saved(row):
    assert identity(row['file']['path']) == row['file']
    data = Path(row['file']['path']).read_bytes()
    assert len(data) == row['bytes']
    return data


def accessor(stage, symbols):
    data = saved(stage['dumps']['kernel-memory'])
    start = symbols['__kernel_start']
    def get(name, size):
        offset = symbols[name] - start
        assert 0 <= offset and offset + size <= len(data)
        return data[offset:offset + size]
    return get


def snapshot(monitor, output, symbols, *, complete=True):
    output.mkdir(parents=True, exist_ok=False)
    text = monitor.human('info registers')
    registers = output / 'cpu-registers.txt'
    registers.write_bytes(text.encode())
    result = dict(cpu=support.cpu_registers(text), cpu_registers_snapshot=identity(registers), dumps={})
    ranges = [('kernel-memory', symbols['__kernel_start'], symbols['__kernel_end'] - symbols['__kernel_start']),
              ('workspace-reservation', LOW, HIGH - LOW)]
    if complete:
        ranges += [('low-memory', 0, 1048576),
                   ('extra-metadata', symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end'])]
    for name, address, size in ranges:
        result['dumps'][name] = monitor.dump(address, size, output / (name + '.bin'))
    return result


def payload_entry(built):
    component = json.loads(Path(built['component_report']['path']).read_bytes())
    functions = component['stack']['complete_function_call_order']
    rows = [row for row in functions if row['name'] == 'wl_payload_zero']
    assert len(rows) == 1
    spans = [row for row in built['executable']['executable_binding']['images'][0]['native']
             if runtime.component.EXPORT in row['exports']]
    assert len(spans) == 1
    return spans[0]['text_base'] + rows[0]['address']


def run_machine(output, built, fixture, seed, qemu, case):
    s = built['physical_binding']['symbols']
    qp, qc = socket.socketpair()
    gp, gc = socket.socketpair()
    board, ram_mib = case['board'], case['ram_mib']
    bus = 'pci.0' if board == 'pc' else 'pcie.0'
    args = [str(qemu), '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1', '-m', str(ram_mib) + 'M',
        '-nodefaults', '-no-user-config', '-display', 'none', '-serial', 'none', '-no-reboot', '-S',
        '-kernel', built['executable']['image']['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'], **{'node-name':'ext2-file', 'read-only':True, 'auto-read-only':False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file', **{'node-name':'ext2', 'read-only':True, 'auto-read-only':False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-device', 'loader,file=' + str(seed) + ',addr=0x61f000,force-raw=on',
        '-chardev', 'socket,id=qmp,fd=' + str(qc.fileno()), '-mon', 'chardev=qmp,mode=control',
        '-chardev', 'socket,id=gdb,fd=' + str(gc.fileno()), '-gdb', 'chardev:gdb',
        '-d', 'int', '-D', str(output / 'hardware.log')]
    record = dict(command=args, image=built['executable']['image'], case=case, preboot_seed=identity(seed),
        started_monotonic_ns=time.monotonic_ns(), status='FAIL', control_data_writes=0)
    stdout, stderr = (output / 'qemu.stdout').open('wb'), (output / 'qemu.stderr').open('wb')
    process = monitor = debugger = None
    try:
        process = subprocess.Popen(args, stdout=stdout, stderr=stderr, pass_fds=(qc.fileno(), gc.fileno()))
        qc.close(); gc.close()
        monitor = support.QMP(qp, output / 'qmp.jsonl')
        debugger = HardwareBreakpoints(gp, output / 'hardware-breakpoints.jsonl')
        assert monitor.command('query-status')['running'] is False
        record['poweron_workspace'] = monitor.dump(LOW, HIGH - LOW, output / 'poweron-workspace.bin')
        assert saved(record['poweron_workspace']) == claim_guest.seed_bytes()
        record['poweron_claim'] = monitor.dump(s['workspace_claim_control'], 24640, output / 'poweron-claim.bin')
        assert saved(record['poweron_claim']) == bytes(24640)
        record['poweron_lease_roots'] = monitor.dump(s['workspace_lease_before'], s['__kernel_end'] - s['workspace_lease_before'], output / 'poweron-lease-roots.bin')
        assert saved(record['poweron_lease_roots']) == bytes(s['__kernel_end'] - s['workspace_lease_before'])
        first = s['workspace_lease_arguments_site']
        debugger.add(first)
        record['prelease_stop_reply'] = debugger.continue_to_stop()
        assert monitor.command('query-status')['running'] is False
        record['before'] = snapshot(monitor, output / 'before', s)
        assert record['before']['cpu']['rip'] == first
        debugger.remove(first)
        if case['mode'] == 'poisoned-payload':
            address = payload_entry(built)
            debugger.add(address)
            record['postactivation_stop_reply'] = debugger.continue_to_stop()
            record['postactivation'] = snapshot(monitor, output / 'postactivation', s, complete=False)
            assert record['postactivation']['cpu']['rip'] == address
            assert saved(record['postactivation']['dumps']['workspace-reservation'])[4096:-4096] == bytes(1048576)
            debugger.inject_declared_byte()
            record['injected_workspace'] = monitor.dump(LOW, HIGH - LOW, output / 'injected-workspace.bin')
            wanted = bytearray(saved(record['postactivation']['dumps']['workspace-reservation']))
            assert wanted[FAULT_ADDRESS - LOW] == 0
            wanted[FAULT_ADDRESS - LOW] = FAULT_BYTE
            assert saved(record['injected_workspace']) == wanted
            debugger.remove(address)
        elif case['mode'] == 'repeat':
            address = s['workspace_lease_repeat_arguments_site']
            debugger.add(address)
            record['prerepeat_stop_reply'] = debugger.continue_to_stop()
            record['prerepeat'] = snapshot(monitor, output / 'prerepeat', s, complete=False)
            assert record['prerepeat']['cpu']['rip'] == address
            debugger.remove(address)
        debugger.continue_without_stop()
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            assert process.poll() is None, ('QEMU ended', process.returncode)
            if monitor.physical(s['workspace_lease_done'])[0]:
                monitor.command('stop')
                cpu = support.cpu_registers(monitor.human('info registers'))
                if cpu['hlt'] and not cpu['smm']:
                    break
                monitor.command('cont')
            elif monitor.physical(s['runtime_state'] + 15 * 8)[0]:
                raise AssertionError('original runtime fail-stop before workspace lease completion')
            time.sleep(0.03)
        else:
            raise AssertionError('workspace lease completion timeout')
        assert monitor.command('query-status')['running'] is False
        record['after'] = snapshot(monitor, output / 'after', s)
        record['pmm_observation'] = support.dump_allocated_user_memory(monitor, record['after'], s, output / 'after')
        assert not debugger.armed
        record['control_data_writes'] = debugger.data_writes
        monitor.command('quit'); process.wait(timeout=10)
        assert process.returncode == 0
        record.update(status='EXECUTED', returncode=0, all_hardware_breakpoints_removed=True,
            software_breakpoints=0, register_writes=0, finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        record['error'] = repr(error)
        if process is not None and process.poll() is None:
            try:
                if monitor is not None:
                    monitor.command('quit')
                process.wait(timeout=5)
            except BaseException:
                process.kill(); process.wait(timeout=5)
        raise
    finally:
        if monitor is not None:
            monitor.close()
        else:
            qp.close(); qc.close()
        if debugger is not None:
            debugger.close()
        else:
            gp.close(); gc.close()
        stdout.close(); stderr.close()
        write_json(output / 'machine.json', record)
    return record


def same_table_word(actual, expected, index):
    leaf = (1024 <= index < 1536 and bool(expected & 128)) or 1536 <= index < 2048 or index >= 2560
    allowed = (0x60 if leaf else 0x20) if expected & 1 else 0
    return actual & (MASK ^ allowed) == expected & (MASK ^ allowed) and actual | expected == actual


def immutable_text(stage, built):
    memory = saved(stage['dumps']['kernel-memory'])
    image = runtime.image_elf(Path(built['executable']['linked']['path']).read_bytes())
    start = built['physical_binding']['symbols']['__kernel_start']
    checked = 0
    for segment in image['segments']:
        if segment['type'] != 1 or segment['flags'] != 5:
            continue
        offset = segment['physical'] - start
        expected = Path(built['executable']['linked']['path']).read_bytes()[segment['offset']:segment['offset'] + segment['file_bytes']]
        assert memory[offset:offset + len(expected)] == expected
        checked += len(expected)
    assert checked > 2000000
    return checked


def debugger_binding(output, machine, built):
    s, case = built['physical_binding']['symbols'], machine['case']
    rows = [json.loads(line) for line in (output / 'hardware-breakpoints.jsonl').read_text().splitlines()]
    requests = [row['payload'] for row in rows if row['direction'] == 'request']
    first = s['workspace_lease_arguments_site']
    expected = [f'Z1,{first:x},1', 'c', f'z1,{first:x},1']
    if case['mode'] == 'repeat':
        address = s['workspace_lease_repeat_arguments_site']
        expected += [f'Z1,{address:x},1', 'c', f'z1,{address:x},1']
    elif case['mode'] == 'poisoned-payload':
        address = payload_entry(built)
        expected += [f'Z1,{address:x},1', 'c', f'M{FAULT_ADDRESS:x},1:{FAULT_BYTE:02x}', f'z1,{address:x},1']
    expected += ['c']
    assert requests == expected
    assert all(row['direction'] in ('request', 'response') for row in rows)
    assert all(a['monotonic_ns'] <= b['monotonic_ns'] for a, b in zip(rows, rows[1:]))
    qmp = [json.loads(line) for line in (output / 'qmp.jsonl').read_text().splitlines()]
    allowed = {'qmp_capabilities', 'query-status', 'human-monitor-command', 'stop', 'cont', 'quit'}
    for row in qmp:
        if row['kind'] == 'request':
            assert row['value']['execute'] in allowed
            if row['value']['execute'] == 'human-monitor-command':
                command = row['value']['arguments']['command-line']
                assert command == 'info registers' or command.startswith(('xp /1gx 0x', 'pmemsave 0x'))
    assert machine['all_hardware_breakpoints_removed'] is True
    assert machine['software_breakpoints'] == machine['register_writes'] == 0
    expected_writes = int(case['mode'] == 'poisoned-payload')
    assert machine['control_data_writes'] == expected_writes
    return dict(hardware_breakpoints=sum(request.startswith('Z1,') for request in requests),
        exact_RSP_requests=requests, all_removed=True, software_text_patches=0,
        register_writes=0, data_byte_writes=expected_writes,
        read_only_QMP_observer=True, transcript=identity(output / 'hardware-breakpoints.jsonl'),
        QMP_transcript=identity(output / 'qmp.jsonl'))


def observe(output, built, fixture, machine):
    s, case = built['physical_binding']['symbols'], machine['case']
    before, after = machine['before'], machine['after']
    get0, get = accessor(before, s), accessor(after, s)
    assert machine['status'] == 'EXECUTED' and machine['returncode'] == 0
    for stage in [before, after] + [machine[name] for name in ('prerepeat', 'postactivation') if name in machine]:
        cpu = stage['cpu']
        assert cpu == support.cpu_registers(Path(stage['cpu_registers_snapshot']['path']).read_text())
        assert identity(stage['cpu_registers_snapshot']['path']) == stage['cpu_registers_snapshot']
        assert cpu['cpl'] == 0 and cpu['cr3'] == s['pml4'] and not cpu['rfl'] & 0x200 and not cpu['smm']
        immutable_text(stage, built)
    assert before['cpu']['rsp'] == after['cpu']['rsp'] == s['boot_top']
    assert before['cpu']['rip'] == s['workspace_lease_arguments_site']
    assert after['cpu']['hlt'] and s['halt_forever'] <= after['cpu']['rip'] <= s['halt_forever'] + 4
    seed = claim_guest.seed_bytes()
    assert saved(machine['poweron_workspace']) == seed
    assert saved(machine['poweron_claim']) == bytes(24640)
    request = struct.pack('<16Q', *runtime.request_words(s, built['variant']))
    assert get0('workspace_lease_request', 128) == get('workspace_lease_request', 128) == request
    unchanged = [('workspace_claim_control', 24640), ('loader_alias_retire_receipt', 64),
        ('loader_alias_retire_state', 16), ('runtime_state', 512), ('system_context', 122880),
        ('user_memory_work', 12288), ('boot_work', 16384)]
    for name, size in unchanged:
        assert get0(name, size) == get(name, size), ('changed original root', name)
    assert get('user_memory_work', 8) == b'HKUSR001'
    admission = support.handoff(saved(before['dumps']['low-memory']), saved(before['dumps']['extra-metadata']),
                                get0('boot_request', 32), get0('boot_work', 16384))
    assert admission['result'] == 0
    value, predicted, info = ram.predict('admit', (get0('boot_work', 16384), bytes(24576)))
    assert value == 0 and predicted[0] == get0('boot_work', 16384)
    claim_header = struct.pack('<8Q', 3, 1, 1, 0, 1048576, 0x620000, 1048576, 1)
    assert get0('workspace_claim_control', 24640) == claim_header + predicted[1]
    retirement = support.observe_loader_alias_retire(get0, s, before['cpu'], calls=1, status=0, retired=True)
    assert get0('workspace_lease', 128) == bytes(128)
    assert get0('workspace_lease_before', 24576) == get0('workspace_lease_candidate', 24576) == bytes(24576)
    pmm = support.pmm_observer.observe_pmm(get, s, saved(after['dumps']['low-memory']),
                                         saved(after['dumps']['extra-metadata']), True)
    assert pmm == machine['pmm_observation']
    assert all(page >= 0xc01000 for page in pmm['physical_pages'])
    original_tables = support.page_tables(get0('pml4', 24576), s, built['physical_binding'], True,
        physical_pages=pmm['physical_pages'], loader_alias_retired=True)
    raw_program = Path(fixture['program']['path']).read_bytes()
    initialized_pages = support.observe_allocated_user_memory(after, pmm,
        expected_stack=None, expected_code=raw_program[:4096],
        expected_data=raw_program[4096:4352] + bytes(16384 - 256))
    fills = support.observe_elf_pages(get, fixture['program'], True)
    for name in ('anon_init_state', 'user_context_state', 'timer_start_state'):
        assert get(name, 16) == bytes(16), ('consumer ran early', name)
    assert get('gs_descriptor', 32) == bytes(32)
    state = struct.unpack('<32Q', get('runtime_state', 256))
    assert state[13] == state[15] == 0 and state[16:18] == (1, 0)
    expected_statuses = [23] if case['mode'] == 'poisoned-payload' else runtime.EXPECTED[built['variant']]
    observed_statuses = list(struct.unpack('<2Q', get('workspace_lease_results', 16)))
    assert observed_statuses == expected_statuses + [0] * (2 - len(expected_statuses))
    assert get('workspace_lease_done', 8) == struct.pack('<Q', 1)
    initial_physical = saved(before['dumps']['workspace-reservation'])
    final_physical = saved(after['dumps']['workspace-reservation'])
    assert initial_physical == seed[:4096] + bytes(1048576) + seed[-4096:]
    wanted_physical = bytearray(initial_physical)
    poison = case['mode'] == 'poisoned-payload'
    if poison:
        wanted_physical[FAULT_ADDRESS - LOW] = FAULT_BYTE
    assert final_physical == wanted_physical
    mapped = case['mode'] in ('production', 'repeat', 'poisoned-payload')
    if mapped:
        lease = [runtime.component.author.LEASE_MAGIC, 1, 5 if poison else 3, 1,
            s['pml4'], s['workspace_lease_request'], s['workspace_claim_control'], s['loader_alias_retire_receipt'],
            s['workspace_lease_before'], s['workspace_lease_candidate'], s['__kernel_end'], 0,
            0 if poison else s['pml4'], 0 if poison else 1048576, 1, 23 if poison else 0]
        assert get('workspace_lease', 128) == struct.pack('<16Q', *lease)
        old = struct.unpack('<3072Q', get0('pml4', 24576))
        snapshot_words = struct.unpack('<3072Q', get('workspace_lease_before', 24576))
        candidate = struct.unpack('<3072Q', get('workspace_lease_candidate', 24576))
        live = struct.unpack('<3072Q', get('pml4', 24576))
        for index in range(3072):
            assert same_table_word(snapshot_words[index], old[index], index), ('snapshot differs', index)
            wanted = (0x620000 + (index - 1568) * 4096) | NX | 3 if 1568 <= index < 1824 else snapshot_words[index]
            assert candidate[index] == wanted, ('candidate differs', index)
            assert same_table_word(live[index], candidate[index], index), ('live differs', index)
        assert all(live[index] == 0 for index in (*range(1552, 1557), 1567, 1824))
        assert all((live[index] & (NX | 7)) == NX | 3 for index in range(1568, 1824))
    else:
        assert get('workspace_lease', 128) == bytes(128)
        assert get('workspace_lease_before', 24576) == get('workspace_lease_candidate', 24576) == bytes(24576)
        old = struct.unpack('<3072Q', get0('pml4', 24576))
        live = struct.unpack('<3072Q', get('pml4', 24576))
        assert all(same_table_word(value, old[index], index) for index, value in enumerate(live))
        assert all(live[index] == 0 for index in range(1567, 1825))
    if case['mode'] == 'repeat':
        prior = accessor(machine['prerepeat'], s)
        for name, size in unchanged + [('workspace_lease', 128), ('workspace_lease_before', 24576),
                                     ('workspace_lease_candidate', 24576), ('workspace_lease_request', 128)]:
            assert prior(name, size) == get(name, size), ('repeat changed', name)
        assert prior('workspace_lease', 128) == struct.pack('<16Q', *lease)
    if poison:
        post = accessor(machine['postactivation'], s)
        expected_pre = list(lease)
        expected_pre[2], expected_pre[15] = 2, 0
        assert post('workspace_lease', 128) == struct.pack('<16Q', *expected_pre)
        for name, size in unchanged:
            assert post(name, size) == get(name, size)
        assert saved(machine['injected_workspace']) == final_physical
        assert saved(machine['postactivation']['dumps']['workspace-reservation']) == initial_physical
    debug = debugger_binding(output, machine, built)
    return dict(status='PASS', mode=case['mode'], native_statuses=expected_statuses,
        lease_phase=5 if poison else 3 if mapped else 0, active_published=mapped and not poison,
        mapped_workspace=mapped, entire_payload_bytes_compared=1048576, guard_bytes_compared=8192,
        immutable_original_roots=[dict(name=name, bytes=size, sha256=sha(get(name, size))) for name, size in unchanged],
        legacy_user_claim_type='HKUSR001', original_claim_complete_bytes_compared=24640,
        original_retirement_complete_bytes_compared=80, original_claim_and_retirement_unchanged=True,
        original_memory_admission=admission, original_retirement=retirement, original_tables=original_tables,
        original_pmm=pmm, initialized_ELF_pages=initialized_pages, original_ELF_fill=fills,
        tables_compared_words=3072, workspace_pages=256 if mapped else 0,
        absent_loader_and_workspace_guards=True, supervisor_writable_NX=mapped,
        request_complete_bytes_compared=128, lease_complete_bytes_compared=128,
        complete_RX_bytes_compared=immutable_text(after, built), debugger=debug,
        anonymous_user_syscall_timer_consumers_not_started=True, completed_user_syscalls=0,
        exclusive_BSP_bootstrap_scope=True, transferable_task_lease_qualified=False,
        SMP_or_NMI_reentry_qualified=False, rollback_status13_executed=False,
        hardware_permission_faults_executed=False, full_linux_acceptance='HOLD')


def cases(single=False):
    if single:
        return [dict(name='pc-production-32', mode='production', board='pc', ram_mib=32, variant='a', block_size=1024)]
    result = []
    for board in ('pc', 'q35'):
        for ram_mib, variant, block_size in ((32, 'a', 1024), (64, 'b', 4096)):
            result.append(dict(name=f'{board}-production-{ram_mib}', mode='production', board=board,
                ram_mib=ram_mib, variant=variant, block_size=block_size))
        for mode in ('repeat', 'wrong-claim', 'wrong-retirement', 'wrong-generation', 'poisoned-payload'):
            result.append(dict(name=board + '-' + mode, mode=mode, board=board,
                ram_mib=64, variant='a', block_size=1024))
    return result


def source_paths(built):
    base = json.loads(Path(built['predecessor']['report']['path']).read_bytes())
    paths = set(runtime.source_paths(base)) | {support.disk.USER_PROGRAM_TEMPLATE,
        ROOT / 'tests/replay_disk_init_workspace_lease_v1.py'} | {ROOT / name for name in ram.SOURCE_IDENTITIES}
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT)
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                names = [row.name for row in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            else:
                continue
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for directory in (ROOT, ROOT / 'tests', ROOT / 'tools'):
                    if (directory / suffix).is_file():
                        pending.append(directory / suffix)
    return sorted(paths | seen)


def run_case(output, case, qemu, built, frozen):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(status='FAIL', case=case, image=built['executable']['image'])
    try:
        program = support.user_program(output / 'program', frozen, case['variant'])
        fixture = support.make_disk(output / 'disk', program, case['block_size'], frozen)
        before_disk = Path(fixture['image']).read_bytes()
        seed = output / 'physical-input.bin'
        seed.write_bytes(claim_guest.seed_bytes())
        report.update(program=program, fixture=fixture, seed=identity(seed),
            disk_before_sha256=sha(before_disk))
        write_json(output / 'report.json', report)
        machine = run_machine(output, built, fixture, seed, qemu, case)
        report['machine'] = machine
        report['observations'] = observe(output, built, fixture, machine)
        assert Path(fixture['image']).read_bytes() == before_disk
        assert identity(seed) == report['seed'] and identity(built['executable']['image']['path']) == report['image']
        report.update(status='PASS', backing_disk_unchanged=True,
            complete_backing_disk_bytes_compared=len(before_disk))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def verify(report, *, verify_images=True):
    if not isinstance(report, dict):
        report = json.loads(Path(report).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    output = Path(report['output']).resolve()
    expected_cases = cases(report['single'])
    assert [row['case'] for row in report['results']] == expected_cases
    needed = {'production' if row['mode'] == 'poisoned-payload' else row['mode'] for row in expected_cases}
    assert set(report['runtime_reports']) == needed
    images = {}
    for variant, row in report['runtime_reports'].items():
        assert identity(row['path']) == row
        built = json.loads(Path(row['path']).read_bytes())
        assert built['variant'] == variant
        if verify_images:
            runtime.verify(built)
        images[variant] = built
    primary = images['production']
    paths = source_paths(primary)
    assert report['source_inputs'] == {str(path.relative_to(ROOT)): identity(path) for path in paths}
    for name, row in report['source_inputs'].items():
        assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
    assert report['qemu'] == claim_guest.check_qemu(report['qemu']['wrapper']['path'], report['qemu']['binary']['path'])
    for row in report['fixture_tools'].values():
        assert identity(row['path']) == row
    assert report['model_sources'] == ram.verify_source_files(ROOT)
    for result, case in zip(report['results'], expected_cases, strict=True):
        directory = output / case['name']
        assert result == json.loads((directory / 'report.json').read_bytes())
        assert result['status'] == 'PASS'
        assert result['machine'] == json.loads((directory / 'machine.json').read_bytes())
        variant = 'production' if case['mode'] == 'poisoned-payload' else case['mode']
        built = images[variant]
        assert result['image'] == built['executable']['image']
        assert result['observations'] == observe(directory, built, result['fixture'], result['machine'])
        assert identity(result['seed']['path']) == result['seed']
        assert Path(result['seed']['path']).read_bytes() == claim_guest.seed_bytes()
        disk = Path(result['fixture']['image']).read_bytes()
        assert sha(disk) == result['disk_before_sha256'] == result['fixture']['image_sha256']
        assert len(disk) == result['complete_backing_disk_bytes_compared']
        assert result['backing_disk_unchanged'] is True
    observations = [row['observations'] for row in report['results']]
    assert report['guest_boots'] == len(expected_cases)
    assert report['active_publications'] == sum(row['active_published'] for row in observations)
    assert report['poisoned_publications'] == sum(row['lease_phase'] == 5 for row in observations)
    assert report['preflight_refusals'] == sum(row['lease_phase'] == 0 for row in observations)
    assert report['completed_user_syscalls'] == 0
    assert report['default_profile_changed'] is False and report['full_linux_acceptance'] == 'HOLD'
    assert report['transferable_task_lease_qualified'] is False
    assert report['output_files'] == runtime.output_files(output)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--single', action='store_true', help='one explicit PC preflight; not the complete matrix')
    args = parser.parse_args()
    built = runtime.verify(args.runtime_report)
    assert built['variant'] == 'production'
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='RUNNING', output=str(output), single=args.single,
        results=[], runtime_reports={'production': identity(args.runtime_report)},
        default_profile_changed=False, full_linux_acceptance='HOLD', completed_user_syscalls=0,
        transferable_task_lease_qualified=False)
    try:
        report.update(qemu=claim_guest.check_qemu(args.qemu, args.qemu_binary),
            source_inputs={str(path.relative_to(ROOT)): identity(path) for path in source_paths(built)},
            fixture_tools={name: identity(shutil.which(name)) for name in ('as', 'ld', 'objdump', 'mke2fs', 'debugfs', 'e2fsck')},
            model_sources=ram.verify_source_files(ROOT))
        for name, row in report['source_inputs'].items():
            destination = output / 'inputs' / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / name).read_bytes())
            assert sha(destination.read_bytes()) == row['sha256']
        selected = cases(args.single)
        needed = {row['mode'] for row in selected} - {'production', 'poisoned-payload'}
        images = {'production': built}
        for variant in sorted(needed):
            image = runtime.build(output / 'images' / variant,
                built['predecessor']['report']['path'], built['predecessor']['readback']['path'],
                built['component_report']['path'], variant)
            images[variant] = image
            report['runtime_reports'][variant] = identity(output / 'images' / variant / 'report.json')
        frozen = time.monotonic_ns()
        report['all_inputs_frozen_monotonic_ns'] = frozen
        write_json(output / 'report.json', report)
        for case in selected:
            variant = 'production' if case['mode'] == 'poisoned-payload' else case['mode']
            result = run_case(output / case['name'], case, args.qemu.resolve(), images[variant], frozen)
            report['results'].append(result)
            write_json(output / 'report.json', report)
        observations = [row['observations'] for row in report['results']]
        report.update(status='PASS', guest_boots=len(selected),
            active_publications=sum(row['active_published'] for row in observations),
            poisoned_publications=sum(row['lease_phase'] == 5 for row in observations),
            preflight_refusals=sum(row['lease_phase'] == 0 for row in observations))
        report['output_files'] = runtime.output_files(output)
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        report['output_files'] = runtime.output_files(output)
        write_json(output / 'report.json', report)
    print(json.dumps({name: report[name] for name in
        ('status', 'guest_boots', 'active_publications', 'poisoned_publications', 'preflight_refusals')}))


if __name__ == '__main__':
    main()
