#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh PC/Q35 execution with complete retained native-text and root observations.

The fixture supplies synthetic owned frames and already-filled request inputs.
It does not qualify the allocator, prior ELF loads, default runtime, or a
post-retirement page-fault probe. Saved verification executes no subject.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Guest qualification requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_loader_alias_retire_start_build_support as native
import loader_alias_retire_start_oracle as state_model
import test_disk_init_loader_alias_retire_reference as reference
from virtio_blk_legacy_support import elf

FIXTURE = ROOT / 'tests/fixtures/disk_init_loader_alias_retire_start_guest.S'
LINKER = ROOT / 'tests/fixtures/disk_init_loader_alias_retire_start_guest.ld'
SCHEMA = 'heptakernel.disk-init-loader-alias-retire-start-guest.v1'
QEMU_SHA256 = 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
WRAPPER_SHA256 = 'ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
TOOLS = ('cc','ld','nm','objcopy')
CASE_NAMES = ('success','count-wrap','unaligned-request','nonempty-receipt',
              'wrong-cr3','unexpected-table-entry','interrupt-enabled',
              'unmapped-state-refusal','overlapping-state-refusal')
EXPECTED_STATUS = (0,0,6,17,9,10,16,6,6)
FIELDS = (('ARGUMENTS',4),('BEFORE_CPU',5),('AFTER_CPU',5),
          ('STACK',2),('RETURN',1),('BEFORE_ROOTS',3122),('AFTER_ROOTS',3122))
ROOT_SIZES = (320,24576,64,16)
OLD_STATUS = 0xcafef00dbeef0001
U64 = (1 << 64) - 1
sha, identity, write_json = native.sha, native.identity, native.write_json


def source_paths():
    return native.local_python_closure({*native.source_paths(),
        Path(__file__).resolve(), FIXTURE, LINKER,
        Path(state_model.__file__).resolve(), Path(reference.__file__).resolve(),
        ROOT / 'tests/virtio_blk_legacy_support.py'})


def case_input(case):
    assert 0 <= case < len(CASE_NAMES)
    fixture = reference.fixture(receipt_pa=0x210100)
    if case == 3:
        fixture['receipt'] = reference.changed_word(fixture['receipt'],3,0x100000000)
    if case == 5:
        fixture['tables'] = reference.changed_word(fixture['tables'],3000,0x100000001)
    count = U64 if case == 1 else 0x100000003
    state = struct.pack('<2Q',count,OLD_STATUS)
    request_address = 0x110001 if case == 2 else 0x110000
    state_address = U64 - 7 if case == 7 else (0x210100 if case == 8 else 0x210000)
    args = (request_address,0x200000,0x210100,state_address)
    return dict(case=case,name=CASE_NAMES[case],request=fixture['request'],
        tables=fixture['tables'],receipt=fixture['receipt'],state=state,args=args,
        count=count,expected_status=EXPECTED_STATUS[case],
        expected_cr3=0x20a000 if case == 4 else 0x200000)


def build_command(output, name, command):
    completed = subprocess.run(list(map(str,command)),capture_output=True,
                               cwd=output,timeout=60)
    (output / (name + '.stdout')).write_bytes(completed.stdout)
    (output / (name + '.stderr')).write_bytes(completed.stderr)
    row = dict(command=list(map(str,command)),exit_code=completed.returncode,
        stdout=identity(output / (name + '.stdout')),
        stderr=identity(output / (name + '.stderr')))
    assert completed.returncode == 0, (name,completed.returncode,completed.stderr)
    assert not completed.stderr, (name,completed.stderr)
    return row


def read_virtual(parsed, data, address, length):
    matches = [segment for segment in parsed['segments']
        if segment['type'] == 1 and segment['address'] <= address
        and address + length <= segment['address'] + segment['file_bytes']]
    assert len(matches) == 1, (hex(address),length,matches)
    row = matches[0]
    start = row['offset'] + address - row['address']
    return data[start:start + length]


def contains_memory(parsed, address, length, flags):
    return sum(row['type'] == 1 and row['flags'] == flags
        and row['address'] <= address
        and address + length <= row['address'] + row['memory_bytes']
        for row in parsed['segments']) == 1


def argument_transport(symbols, args):
    # Four full-width MOVABS values, four unmodified-register observations, CALL.
    data = b''.join(prefix + struct.pack('<Q',value)
        for prefix,value in zip((b'\x48\xbf',b'\x48\xbe',b'\x48\xba',b'\x48\xb9'),args))
    start = symbols['coordinator_transport']
    for index,prefix in enumerate((b'\x48\x89\x3d',b'\x48\x89\x35',
                                   b'\x48\x89\x15',b'\x48\x89\x0d')):
        at = start + len(data)
        displacement = symbols['actual_arguments'] + index * 8 - (at + 7)
        data += prefix + struct.pack('<i',displacement)
    assert len(data) == 68
    data += b'\xe8' + struct.pack('<i',symbols[native.EXPORT] - (start + 73))
    return data


def bind_image(linked, image, subject, case):
    supplied = case_input(case)
    original = native.elf(Path(subject['path']).read_bytes())
    native_text = original['sections']['.text']['data']
    entry_offset = original['symbols'][native.EXPORT]['value']
    rows = []
    for path in (linked,image):
        raw = Path(path).read_bytes()
        parsed = elf(raw)
        symbols = {name:row['value'] for name,row in parsed['symbols'].items()}
        segments = [row for row in parsed['segments'] if row['type'] == 1]
        assert len(segments) == 6
        expected_segments = ((0x100000,5),(0x110000,6),(0x200000,6),
                             (0x208000,6),(0x300000,6),(0xc01000,6))
        assert [(row['address'],row['flags']) for row in segments] == list(expected_segments)
        assert all(row['physical'] == row['address'] and row['alignment'] == 4096
                   for row in segments)
        assert all(a['address'] + a['memory_bytes'] <= b['address']
                   for a,b in zip(segments,segments[1:]))
        assert parsed['kind'] == 2 and parsed['entry'] == symbols['_start']
        for name,address in (('retire_request',0x110000),('retire_tables',0x200000),
                ('copy_window',0x208000),('alternate_root',0x20a000),
                ('retire_state',0x210000),('retire_receipt',0x210100),
                ('boot_stack',0x300000),('boot_top',0x310000),
                ('kernel_end',0x350000),('synthetic_frames',0xc01000),
                ('synthetic_frames_end',0xc11000)):
            assert symbols[name] == address, (name,symbols[name],address)
        for name,key,size in (('retire_request','request',320),
                ('retire_tables','tables',24576),('retire_receipt','receipt',64),
                ('retire_state','state',16)):
            assert contains_memory(parsed,symbols[name],size,6)
            assert read_virtual(parsed,raw,symbols[name],size) == supplied[key]
        assert read_virtual(parsed,raw,symbols['copy_window'],8192) == bytes(8192)
        assert read_virtual(parsed,raw,symbols['alternate_root'],4096) == bytes(4096)
        assert contains_memory(parsed,symbols['boot_stack'],65536,6)
        assert symbols['boot_top'] - symbols['boot_stack'] == 65536
        assert segments[4]['file_bytes'] == 0 and segments[4]['memory_bytes'] == 0x50000
        request = struct.unpack('<40Q',supplied['request'])
        assert request[2] == symbols['kernel_end']
        frame_rows = []
        for ordinal,address in enumerate(request[24:30]):
            assert contains_memory(parsed,address,4096,6)
            data = read_virtual(parsed,raw,address,4096)
            assert data == bytes((0x11 * (ordinal + 1),)) * 4096
            frame_rows.append(dict(address=address,bytes=4096,sha256=sha(data)))
        text = parsed['sections']['.text']
        start = symbols[native.EXPORT] - entry_offset
        assert contains_memory(parsed,start,len(native_text),5)
        assert read_virtual(parsed,raw,start,len(native_text)) == native_text
        assert symbols['coordinator_call'] == symbols['coordinator_transport'] + 68
        assert symbols['coordinator_return'] == symbols['coordinator_transport'] + 73
        transport = read_virtual(parsed,raw,symbols['coordinator_transport'],73)
        assert transport == argument_transport(symbols,supplied['args'])
        assert text['offset'] + (symbols['_start'] - text['address']) < 8192
        assert text['data'][:12] == struct.pack('<3I',0x1badb002,3,(-0x1badb005) & 0xffffffff)
        rows.append(dict(bits=parsed['bits'],text_sha256=sha(text['data']),
            native_start=start,native_bytes=len(native_text),native_text_sha256=sha(native_text),
            argument_transport_bytes=73,argument_transport_sha256=sha(transport),
            arguments=list(supplied['args']),symbols=symbols,segments=segments,
            synthetic_owned_frames=frame_rows,real_stack_capacity=65536))
    assert rows[0]['bits'] == 64 and rows[1]['bits'] == 32
    for key in ('text_sha256','native_text_sha256','argument_transport_sha256','symbols',
                'arguments','synthetic_owned_frames','real_stack_capacity'):
        assert rows[0][key] == rows[1][key], key
    return rows


def build_image(output,case,subject):
    output.mkdir(parents=True,exist_ok=False)
    supplied = case_input(case)
    for name in ('request','tables','receipt','state'):
        (output / (name + '.bin')).write_bytes(supplied[name])
    boot,linked,image = (output / name for name in
        ('fixture.o','fixture.elf','fixture-multiboot.elf'))
    commands = [
        build_command(output,'assemble',['cc','-c','-m64','-nostdlib','-fno-pie',
            f'-DCASE={case}','-o',boot,FIXTURE]),
        build_command(output,'link',['ld','-nostdlib','-z','noexecstack','-z',
            'max-page-size=0x1000','-T',LINKER,'-o',linked,boot,subject['path']]),
        build_command(output,'undefined',['nm','-u',linked]),
        build_command(output,'elf32',['objcopy','-O','elf32-i386',linked,image])]
    assert not Path(commands[2]['stdout']['path']).read_bytes()
    return dict(case=case,name=CASE_NAMES[case],boot=identity(boot),linked=identity(linked),
        image=identity(image),commands=commands,
        input_files={name:identity(output / (name + '.bin'))
                     for name in ('request','tables','receipt','state')},
        binding=bind_image(linked,image,subject,case))


def parse_serial(case,data):
    lines = data.decode('ascii').splitlines()
    cursor = 0
    assert lines[cursor] == 'HIA LOADER ALIAS START V1'
    cursor += 1
    assert lines[cursor] == f'{case:016x}'
    cursor += 1
    rows = {}
    for label,count in FIELDS:
        assert lines[cursor] == label, (case,label,cursor,lines[cursor:cursor+2])
        cursor += 1
        values = lines[cursor:cursor + count]
        assert len(values) == count and all(re.fullmatch('[0-9a-f]{16}',v) for v in values)
        rows[label] = [int(value,16) for value in values]
        cursor += count
    assert lines[cursor:] == ['HIA LOADER ALIAS START DONE']
    return rows


def split_roots(words):
    blob = struct.pack('<' + 'Q' * len(words),*words)
    assert len(blob) == sum(ROOT_SIZES)
    cursor = 0
    roots = {}
    for name,size in zip(('request','tables','receipt','state'),ROOT_SIZES):
        roots[name] = blob[cursor:cursor + size]
        cursor += size
    return roots


def hardware_table_compare(before,after,request):
    """Only monotone hardware A/D additions at independently declared PTEs."""
    expected_topology = reference._entries(request)
    old = struct.unpack('<3072Q',before)
    new = struct.unpack('<3072Q',after)
    changed = []
    for index,(a,b,want) in enumerate(zip(old,new,expected_topology)):
        allowed = reference.hardware_mask(index,want)
        assert a & b == a and (a ^ b) & (U64 ^ allowed) == 0, (
            'unexpected table mutation',index,a,b,allowed)
        if a != b:
            changed.append(dict(index=index,before=a,after=b,added=b ^ a))
    return changed


def observe(case,binding,stdout):
    supplied = case_input(case)
    values = parse_serial(case,stdout)
    before,after = (split_roots(values[key]) for key in ('BEFORE_ROOTS','AFTER_ROOTS'))
    assert values['ARGUMENTS'] == list(supplied['args'])
    assert values['STACK'] == [binding['symbols']['boot_top']] * 2
    cpu = dict(zip(('rfl','cr0','cr3','cr4','efer'),values['BEFORE_CPU']))
    cpu_after = dict(zip(('rfl','cr0','cr3','cr4','efer'),values['AFTER_CPU']))
    assert cpu['cr0'] & 0x80010001 == 0x80010001
    assert cpu['cr4'] == 0x20 and cpu['efer'] & 0xd00 == 0xd00
    assert cpu['cr3'] == supplied['expected_cr3']
    assert bool(cpu['rfl'] & 0x200) == (case == 6)
    assert bool(cpu_after['rfl'] & 0x200) == (case == 6)
    assert all(cpu_after[key] == cpu[key] for key in ('cr0','cr3','cr4','efer'))
    for key in ('request','receipt','state'):
        assert before[key] == supplied[key], ('initial root',case,key)
    before_ad = hardware_table_compare(supplied['tables'],before['tables'],supplied['request'])
    admitted = state_model.admitted(supplied['args'])
    if admitted:
        prediction = reference.model(before['request'],before['tables'],before['receipt'],
            addresses=supplied['args'][:3],cpu=cpu)
        expected_status = prediction['status']
        expected_tables = prediction['tables']
        expected_receipt = prediction['receipt']
        expected_state = struct.pack('<2Q',(supplied['count'] + 1) & U64,expected_status)
    else:
        expected_status = 6
        expected_tables,expected_receipt = before['tables'],before['receipt']
        expected_state = before['state']
    assert expected_status == supplied['expected_status']
    assert values['RETURN'] == [expected_status]
    assert after['request'] == before['request']
    assert after['receipt'] == expected_receipt
    assert after['state'] == expected_state
    after_ad = hardware_table_compare(expected_tables,after['tables'],before['request'])
    if expected_status == 0:
        entries = struct.unpack('<3072Q',after['tables'])
        assert all(entries[index] == 0 for index in reference.RETIRED)
    root_rows = {name:dict(bytes=ROOT_SIZES[index],before_sha256=sha(before[name]),
                 after_sha256=sha(after[name]))
                 for index,name in enumerate(('request','tables','receipt','state'))}
    return dict(case=case,name=CASE_NAMES[case],status=expected_status,
        admitted_state=admitted,retired_five_aliases=expected_status == 0,
        observed_counter=struct.unpack('<2Q',after['state'])[0],
        observed_published_status=struct.unpack('<2Q',after['state'])[1],
        cpu_before=cpu,cpu_after=cpu_after,stack_pointer_before=values['STACK'][0],
        stack_pointer_after=values['STACK'][1],roots=root_rows,
        compared_root_bytes_before=sum(ROOT_SIZES),compared_root_bytes_after=sum(ROOT_SIZES),
        before_hardware_ad_additions=before_ad,after_hardware_ad_additions=after_ad,
        production_native_object_bound=True,
        admitted_path_calls_one_retained_provider=admitted,
        independent_provider_pc_probe=False,post_retirement_fault_probe=False)


def qemu_command(qemu,machine,image):
    return [str(qemu),'-accel','tcg','-machine',machine,'-cpu','qemu64',
        '-m','64','-smp','1','-nodefaults','-display','none','-serial','stdio',
        '-monitor','none','-no-reboot','-device',
        'isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(image)]


def artifacts(output):
    return {str(path.relative_to(output)):identity(path) for path in output.rglob('*')
        if path.is_file() and path not in (output / 'report.json',output / 'saved-replay.json')}


def verify_saved(path):
    report = json.loads(Path(path).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    output = Path(report['output']).resolve()
    component = native.verify(report['component_report']['path'])
    assert report['component_report'] == identity(report['component_report']['path'])
    native.verify_sources(output,report['source_inputs'],source_paths())
    assert report['tools'] == {name:identity(row['path']) for name,row in report['tools'].items()}
    assert set(report['tools']) == {*TOOLS,'qemu','qemu_binary'}
    assert report['tools']['qemu']['sha256'] == WRAPPER_SHA256
    assert report['tools']['qemu_binary']['sha256'] == QEMU_SHA256
    assert len(report['images']) == len(CASE_NAMES) == 9
    for case,row in enumerate(report['images']):
        assert row['case'] == case and row['name'] == CASE_NAMES[case]
        for key in ('boot','linked','image'):
            assert row[key] == identity(row[key]['path'])
        supplied = case_input(case)
        for name,expected in row['input_files'].items():
            assert expected == identity(expected['path'])
            assert Path(expected['path']).read_bytes() == supplied[name]
        assert set(row['input_files']) == {'request','tables','receipt','state'}
        assert bind_image(row['linked']['path'],row['image']['path'],
                          component['caller'],case) == row['binding']
        for command in row['commands']:
            assert command['exit_code'] == 0
            for key in ('stdout','stderr'):
                assert command[key] == identity(command[key]['path'])
            assert not Path(command['stderr']['path']).read_bytes()
    assert len(report['runs']) == 18
    assert {(r['case'],r['machine']) for r in report['runs']} == {
        (case,machine) for case in range(9) for machine in ('pc','q35')}
    admitted = retired = 0
    for row in report['runs']:
        image = report['images'][row['case']]
        assert row['command'] == qemu_command(report['tools']['qemu']['path'],
                                              row['machine'],image['image']['path'])
        assert row['exit_code'] == 33
        for key in ('stdout','stderr'):
            assert row[key] == identity(row[key]['path'])
        assert not Path(row['stderr']['path']).read_bytes()
        observed = observe(row['case'],image['binding'][0],Path(row['stdout']['path']).read_bytes())
        assert row['observed'] == observed
        admitted += observed['admitted_state']
        retired += observed['retired_five_aliases']
    assert report['guest_boots'] == len(report['runs']) == 18
    assert report['admitted_provider_paths'] == admitted == 14
    assert report['successful_retirement_boots'] == retired == 4
    assert report['state_admission_refusal_boots'] == 18 - admitted == 4
    assert report['production_privileged_host_entries'] == 0
    assert report['default_runtime_qualified'] is False
    assert report['lost_previous_batch_reused'] is False
    assert report['full_linux_acceptance'] == 'HOLD'
    assert report['artifacts'] == artifacts(output)
    assert not any(path.is_symlink() for path in output.rglob('*'))
    return dict(status='PASS_SAVED_READBACK',verified_guest_boots=18,
        verified_admitted_provider_paths=admitted,verified_retirement_boots=retired,
        new_guest_boots=0,production_privileged_host_entries_added=0)


def run(component_report,qemu,qemu_binary,output):
    component_report = Path(component_report).resolve()
    qemu,qemu_binary = Path(qemu).resolve(),Path(qemu_binary).resolve()
    component = native.verify(component_report)
    assert identity(qemu)['sha256'] == WRAPPER_SHA256
    assert identity(qemu_binary)['sha256'] == QEMU_SHA256
    output = Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report = dict(schema=SCHEMA,status='RUNNING',output=str(output),
        component_report=identity(component_report),
        source_inputs=native.snapshot_sources(output,source_paths()),
        tools={name:identity(shutil.which(name)) for name in TOOLS},
        images=[],runs=[],guest_boots=0,admitted_provider_paths=0,
        successful_retirement_boots=0,state_admission_refusal_boots=0,
        production_privileged_host_entries=0,default_runtime_qualified=False,
        lost_previous_batch_reused=False,full_linux_acceptance='HOLD')
    report['tools'].update(qemu=identity(qemu),qemu_binary=identity(qemu_binary))
    try:
        for case in range(9):
            directory = output / CASE_NAMES[case]
            image = build_image(directory,case,component['caller'])
            report['images'].append(image)
            write_json(output / 'report.json',report)
            for machine in ('pc','q35'):
                command = qemu_command(qemu,machine,image['image']['path'])
                try:
                    result = subprocess.run(command,capture_output=True,timeout=45)
                    stdout,stderr,exit_code = result.stdout,result.stderr,result.returncode
                except subprocess.TimeoutExpired as error:
                    (directory / (machine + '.stdout')).write_bytes(error.stdout or b'')
                    (directory / (machine + '.stderr')).write_bytes(error.stderr or b'')
                    raise
                (directory / (machine + '.stdout')).write_bytes(stdout)
                (directory / (machine + '.stderr')).write_bytes(stderr)
                row = dict(case=case,machine=machine,command=command,exit_code=exit_code,
                    stdout=identity(directory / (machine + '.stdout')),
                    stderr=identity(directory / (machine + '.stderr')))
                report['runs'].append(row)
                write_json(output / 'report.json',report)
                assert exit_code == 33 and not stderr, (case,machine,exit_code,stderr)
                row['observed'] = observe(case,image['binding'][0],stdout)
                assert bind_image(image['linked']['path'],image['image']['path'],
                                  component['caller'],case) == image['binding']
                report['guest_boots'] += 1
                report['admitted_provider_paths'] += row['observed']['admitted_state']
                report['successful_retirement_boots'] += row['observed']['retired_five_aliases']
                report['state_admission_refusal_boots'] += not row['observed']['admitted_state']
                write_json(output / 'report.json',report)
        report.update(status='PASS',artifacts=artifacts(output))
        write_json(output / 'report.json',report)
        write_json(output / 'saved-replay.json',verify_saved(output / 'report.json'))
    except BaseException as exc:
        report.update(status='FAIL',error=repr(exc))
        raise
    finally:
        write_json(output / 'report.json',report)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--component-report',type=Path)
    p.add_argument('--qemu',type=Path)
    p.add_argument('--qemu-binary',type=Path)
    p.add_argument('--output',type=Path)
    p.add_argument('--verify-only',type=Path)
    args = p.parse_args()
    if args.verify_only:
        result = verify_saved(args.verify_only)
    else:
        if not all((args.component_report,args.qemu,args.qemu_binary,args.output)):
            p.error('fresh guest needs --component-report --qemu --qemu-binary --output')
        report = run(args.component_report,args.qemu,args.qemu_binary,args.output)
        result = {key:report[key] for key in ('status','guest_boots',
            'admitted_provider_paths','successful_retirement_boots',
            'state_admission_refusal_boots','production_privileged_host_entries')}
    print(json.dumps(result,sort_keys=True))


if __name__ == '__main__':
    main()
