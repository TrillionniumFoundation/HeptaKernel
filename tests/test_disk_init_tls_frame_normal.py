#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe the six-object frame adapter / owned TLS graph in PC/Q35 guests."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS coordinator hardware qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_tls_frame_build_support as native
import test_disk_init_tls_set_normal as owner_model
import test_disk_init_tls_frame_host as host_model
import test_x86_tls_set_commit_normal as harness
from virtio_blk_legacy_support import elf, section_bytes_at

BOOT = ROOT / 'tests/fixtures/disk_init_tls_frame_normal.S'
LINKER = ROOT / 'tests/fixtures/disk_init_tls_frame_normal.ld'
DOC = ROOT / 'docs/native-disk-init-tls-frame-normal.md'
SCHEMA = 'heptakernel.disk-init-tls-frame-normal.v1'
ROLES = native.ROLES
PUBLIC_EXPORTS = (native.original.EXPORTS[0], native.author.EXPORT)
MACHINES = ('pc', 'q35')
MASK, LIMIT = (1 << 64) - 1, 0x7ffffffff000
SET_FS, SET_GS, GET_FS, GET_GS = 4098, 4097, 4099, 4100
CONFIGS, STEPS, CONFIG_BYTES = 4, 24, 64
HEADER_BYTES, ROW_BYTES = 104, 3904
ROOT_BYTES, BACKING_BYTES, GUARD_BYTES, ALLOCATION_BYTES = 1504, 1600, 32, 1792
FRAME_AT, BINDING_AT, WORK_AT = 32, 288, 448
SENTINEL = 0x12579bdf2468ace0
sha, identity = native.sha, native.identity
SCOPE = dict(host_subject_calls=0, host_privileged_calls=0,
    deliberate_fault_probes=0, invalid_memory_probes=0, subject_loaded_in_host=False,
    instruction_bytes_rewritten=False, default_syscall_158_integrated=False,
    physical_task_authentication=False, migration_or_async_exclusion_proved=False,
    captured_cpl3_frame_observed=False, synthetic_frame_input=True, production_runtime_connected=False,
    interrupt_or_nested_entry_qualified=False, failed_owner_recovery_qualified=False,
    atomic_multiword_publication_qualified=False, production_hardware_qualified=False,
    direct_terminal_instruction_count_observed=False, full_linux_set_semantics=False,
    runtime_qualified=False, full_linux_acceptance='HOLD')


def checked_bytes(row):
    assert identity(row['path']) == row
    return Path(row['path']).read_bytes()


def write_json(path, value):
    native.original.owner.planner.write_json(path, value)


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def read_words(raw, at, count):
    return list(struct.unpack_from('<' + 'Q' * count, raw, at))


def put(raw, at, *values):
    raw[at:at + 8 * len(values)] = words(*values)


def configurations(symbols):
    fs, gs, kernel = (symbols[name] for name in ('fs_arena', 'user_gs_arena', 'kernel_gs_arena'))
    return ((0, gs + 16, kernel, 0, 0, fs + 64, gs + 96, 0),
            (fs + 32, gs + 48, kernel + 64, 16, 0, fs + 128, gs + 256, 0),
            (fs + 256, gs + 384, kernel + 128, 0, 16, 0, gs + 512, 0),
            (fs + 1024, gs + 1536, kernel + 192, 16, 16, fs + 2048, 0, 0))


def header_words(subject_bytes):
    return (1, CONFIGS * STEPS, ROW_BYTES, CONFIGS, STEPS, ALLOCATION_BYTES,
            BACKING_BYTES, GUARD_BYTES, ROOT_BYTES, subject_bytes, CONFIG_BYTES, 1)


def initial_allocation(config,index):
    raw=bytearray((0x29+index+29*i)&255 for i in range(ALLOCATION_BYTES))
    root=memoryview(raw)[WORK_AT:WORK_AT+1280]
    root[272:592]=bytes(320)
    root[1024:1280]=bytes(256)
    root[:64]=words(1,0x100000001+index,0x200000003+index,0,
                    0x300000005+index,0,config[2],0)
    return bytes(raw)


def split_allocation(raw):
    return (raw[FRAME_AT:FRAME_AT+192],raw[BINDING_AT:BINDING_AT+96],raw[WORK_AT:WORK_AT+1312])


def combine_allocation(raw,roots):
    result=bytearray(raw)
    for at,data in zip((FRAME_AT,BINDING_AT,WORK_AT),roots,strict=True):
        result[at:at+len(data)]=data
    return bytes(result)


def prepare(previous,config,sequence):
    """Only the fixture can create entry binding and private rejection variants."""
    assert 0<=sequence<STEPS
    frame,binding,work=map(bytearray,split_allocation(previous))
    binding[:64]=work[:64]
    operation=0 if sequence==0 else 1
    lengths=[160,64,1024 if operation==0 else 1280]
    is_gs=sequence in (2,4,9,13,20,23)
    option,desired=(SET_GS,config[6]) if is_gs else (SET_FS,config[5])
    number=158
    for at,value in ((32,514),(96,0x40000100),(120,0x40000100),(128,67),
                     (136,514),(144,0x40002ff0),(152,59)):
        put(frame,at,value)
    if sequence==4:option|=0x1234567800000000
    elif sequence==5:option=GET_FS
    elif sequence==6:number=157
    elif sequence==7:desired=LIMIT
    elif sequence in (8,9,10):
        at={8:8,9:40,10:48}[sequence];put(binding,at,read_words(binding,at,1)[0]^1)
    elif sequence==11:put(work,336,read_words(work,336,1)[0]^1)
    elif sequence in (12,13):
        put(work,280,1 if sequence==12 else 3);put(work,576,-115 if sequence==12 else -5)
    elif sequence==14:
        put(work,40,MASK);put(work,320,MASK);put(binding,40,MASK)
    elif sequence==15:put(frame,128,0)
    elif sequence==16:lengths[0]=159
    elif sequence==17:lengths[1]=63
    elif sequence==18:lengths[2]=1279
    elif sequence in (19,20):desired=0
    elif sequence==21:option|=1<<63;number=0xffffffff0000009e
    put(frame,72,option,desired);put(frame,112,number)
    return combine_allocation(previous,(frame,binding,work)),(operation,*lengths,option,desired,number)


def prediction(before,state,operation,lengths):
    """Independent byte/integer models; no HIA author or subject call."""
    roots=split_allocation(before)
    if operation==0:
        original=bytes(32)+roots[2][:1024]+bytes(64)
        status,after,following,applied=owner_model.prediction(original,state,0,lengths[2])
        result=(roots[0],roots[1],after[32:1056]+roots[2][1024:])
        return status,combine_allocation(before,result),following,applied
    status,prepared=host_model.prepare_model(roots,lengths)
    if status:
        return status,combine_allocation(before,prepared),list(state),False
    original=bytes(32)+prepared[2][:1024]+bytes(64)
    returned,after,following,applied=owner_model.prediction(original,state,1,1024)
    work=host_model.put(after[32:1056]+prepared[2][1024:],1272,returned)
    status,result=host_model.finish_model((prepared[0],prepared[1],work),lengths)
    return status,combine_allocation(before,result),following,applied


def source_paths():
    return set(native.source_paths()) | {Path(__file__).resolve(), BOOT, LINKER, DOC,
        Path(harness.__file__).resolve(), ROOT / 'tests/virtio_blk_legacy_support.py',
        Path(owner_model.__file__).resolve(), *host_model.source_paths()}


def snapshot_sources(output):
    result = {}
    for path in sorted(source_paths()):
        name = str(path.relative_to(ROOT))
        original = identity(path)
        saved = output / 'inputs' / name
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_bytes(checked_bytes(original))
        result[name] = dict(original=original, saved=identity(saved))
    return result


def reread_sources(rows):
    assert set(rows) == {str(path.relative_to(ROOT)) for path in source_paths()}
    for name, row in rows.items():
        assert identity(ROOT / name) == row['original']
        assert checked_bytes(row['saved']) == checked_bytes(row['original'])


def image_binding(component, linked_raw, boot_raw):
    raws = [checked_bytes(component['objects'][role]) for role in ROLES]
    ordered = [raws[i] for i in component['linked']['graph']['order']]
    bound = native.original.prelink.linked_binding(ordered, linked_raw)
    original_graph = native.elf(checked_bytes(component['linked_image']))['sections']['.text']['data']
    images = (elf(linked_raw), elf(boot_raw))
    assert [image['bits'] for image in images] == [64, 32]
    loads = harness.load_inventory(linked_raw, images[0])
    assert loads == harness.load_inventory(boot_raw, images[1])
    allocated, maps = [], []
    for parsed in images:
        symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
        maps.append(symbols)
        assert parsed['kind'] == 2 and parsed['entry'] == symbols['_start']
        allocated.append({name: (s['address'], s['size'], s['type'], s['flags'], s['data'])
                          for name, s in parsed['sections'].items() if s['flags'] & 2})
        assert not any(s['size'] for s in parsed['sections'].values() if s['type'] in (4, 9))
        for name in native.original.prelink.SECTIONS:
            assert parsed['sections'][name]['data'] == images[0]['sections'][name]['data']
            assert parsed['sections'][name]['flags'] == 0
        start, end = symbols['subject_text_begin'], symbols['subject_text_end']
        assert end - start == symbols['TLS_SUBJECT_BYTES'] == len(original_graph)
        assert section_bytes_at(parsed, start, end - start) == original_graph
        for stem, target in (('tls_initialize', PUBLIC_EXPORTS[0]), ('tls_frame', PUBLIC_EXPORTS[1])):
            call, returned = symbols[stem + '_call_site'], symbols[stem + '_call_return']
            assert returned == call + 5
            assert section_bytes_at(parsed, call, 5) == b'\xe8' + struct.pack('<i', symbols[target] - call - 5)
            assert section_bytes_at(parsed, returned, 4) == bytes.fromhex('49 89 46 38')
            args = symbols[stem + '_arguments']
            if stem == 'tls_initialize':
                expected = b'\x48\x8d\x3d' + struct.pack('<i', symbols['root_buffer'] - args - 7)
                expected += bytes.fromhex('49 8b 76 20')
            else:
                expected = b'\x48\x8d\x3d' + struct.pack('<i', symbols['frame_buffer'] - args - 7)
                expected += bytes.fromhex('49 8b b6 20 01 00 00')
                expected += b'\x48\x8d\x15' + struct.pack('<i', symbols['binding_buffer'] - args - 21)
                expected += bytes.fromhex('49 8b 8e 28 01 00 00')
                expected += b'\x4c\x8d\x05' + struct.pack('<i', symbols['root_buffer'] - args - 35)
                expected += bytes.fromhex('4d 8b 4e 20')
            assert args + len(expected) == call and section_bytes_at(parsed, args, len(expected)) == expected
        call, returned = symbols['fixture_main_call'], symbols['fixture_main_return']
        assert returned == call + 5
        assert section_bytes_at(parsed, call, 5) == b'\xe8' + struct.pack('<i', symbols['run_cases'] - call - 5)
        reset = symbols['fixture_stack_reset']
        setup = b'\x48\x8d\x25' + struct.pack('<i', symbols['fixture_stack_top'] - reset - 7)
        setup += bytes.fromhex('31 ed 49 bc') + words(SENTINEL)
        assert reset + len(setup) == call and section_bytes_at(parsed, reset, len(setup)) == setup
        assert section_bytes_at(parsed, symbols['configurations'], CONFIGS * CONFIG_BYTES) == b''.join(
            words(*row) for row in configurations(symbols))
        assert section_bytes_at(parsed, symbols['header'], HEADER_BYTES) == b'HDTLFRM1' + words(*header_words(len(original_graph)))
        assert section_bytes_at(parsed, symbols['gdt'], 32) == words(0, 0x00cf9a000000ffff,
            0x00cf92000000ffff, 0x00af9a000000ffff)
    assert maps[0] == maps[1] and allocated[0] == allocated[1]
    symbols = maps[0]
    extents = {name: (symbols[name], 4096) for name in
               ('pml4', 'pdpt', 'pd', 'fs_arena', 'user_gs_arena', 'kernel_gs_arena')}
    extents.update(roots_allocation=(symbols['roots_allocation'], ALLOCATION_BYTES),
        roots_checkpoint=(symbols['roots_checkpoint'], ALLOCATION_BYTES),
        records=(symbols['records'], CONFIGS * STEPS * ROW_BYTES),
        subject_before=(symbols['subject_before'], len(original_graph)),
        subject_after=(symbols['subject_after'], len(original_graph)),
        fixture_stack=(symbols['fixture_stack'], 65536))
    assert symbols['frame_buffer'] == symbols['roots_allocation'] + FRAME_AT
    assert symbols['binding_buffer'] == symbols['roots_allocation'] + BINDING_AT
    assert symbols['root_buffer'] == symbols['roots_allocation'] + WORK_AT
    assert symbols['roots_allocation_end'] == symbols['roots_allocation'] + ALLOCATION_BYTES
    assert symbols['records_end'] == symbols['records'] + CONFIGS * STEPS * ROW_BYTES
    assert symbols['subject_observations_end'] == symbols['subject_after'] + len(original_graph)
    assert symbols['fixture_stack_top'] == symbols['fixture_stack'] + 65536
    assert symbols['fixture_stack'] % 16 == symbols['fixture_stack_top'] % 16 == 0
    ordered_extents = sorted(extents.values())
    assert all(a + n <= b for (a, n), (b, _) in zip(ordered_extents, ordered_extents[1:]))
    for name, (address, length) in extents.items():
        assert sum(row['flags'] == 6 and row['address'] <= address and
                   address + length <= row['address'] + row['memory_bytes'] for row in loads) == 1, name
    for config in configurations(symbols):
        assert config[3] in (0, 16) and config[4] in (0, 16)
        for value, arena in ((config[0], 'fs_arena'), (config[1], 'user_gs_arena'),
                             (config[2], 'kernel_gs_arena'), (config[5], 'fs_arena'), (config[6], 'user_gs_arena')):
            assert value == 0 or symbols[arena] <= value < symbols[arena] + 4096
        assert config[1] != config[2]
    return dict(original_graph_binding=bound, subject_bytes=len(original_graph),
                subject_sha256=sha(original_graph), symbols=symbols, load_segments=loads,
                fixed_roots={name: dict(address=a, bytes=n) for name, (a, n) in extents.items()},
                complete_load_bytes_equal=True, complete_allocated_sections_equal=True,
                complete_metadata_equal=True, symbols_equal=True,
                exact_public_argument_bytes=dict(initialize=11, frame=39), original_full_u64_result_stores=True)


def measure_guest_stack(component, linked_raw, decoder):
    parsed = elf(linked_raw)
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    regions = ((symbols['fixture_functions_start'], symbols['fixture_functions_end']),
               (symbols['subject_text_begin'], symbols['subject_text_end']))
    assert regions[0][0] == symbols['run_cases'] < regions[0][1] <= regions[1][0]
    instructions = {}
    for start, stop in regions:
        decoded = native.original.stack.decode(section_bytes_at(parsed, start, stop - start), start, decoder)
        assert not set(instructions).intersection(decoded)
        instructions.update(decoded)
    analyzer = native.original.stack.Analyzer(instructions, regions, symbols, -1, 65536)
    exports = {name: analyzer.function(symbols[name])['bytes'] for name in native.EXPORTS}
    assert exports == {name: row['export_stack_bytes'] for name, row in component['stack']['exports'].items()}
    observed = analyzer.function(symbols['run_cases'])
    assert observed['bytes'] == 40 + 8 + max(exports.values())
    assert observed['return_sites'] == 1 and not analyzer.handoff_sites
    calls = [row for row in observed['calls'] if row['target'] in {symbols[name] for name in native.EXPORTS}]
    assert len(calls) == 2 and all(row['caller_debt'] == 40 for row in calls)
    assert {row['address'] for row in calls} == {symbols['tls_initialize_call_site'], symbols['tls_frame_call_site']}
    policy = native.original.stack.load_policy()
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    maximum = 8 + observed['bytes']
    required = maximum * 3 + 4096
    assert required <= 65536
    return dict(status='PASS', exports=exports, fixture_frame_bytes=40, maximum_with_main_return_bytes=maximum,
                required_stack_bytes=required, fixed_stack_bytes=65536, minimum_capacity_multiple=3,
                additional_reserve_bytes=4096, stack_address=symbols['fixture_stack'], stack_top=symbols['fixture_stack_top'],
                all_reachable_synchronous_direct_calls_analyzed=True,
                hardware_exception_or_nesting_qualified=False, recursive_calls=0, indirect_calls=0,
                functions=[dict(row) for _, row in sorted(analyzer.functions.items())],
                reachable_instructions=len(analyzer.decoded_reachable), trap_sites=sorted(analyzer.trap_sites),
                checker=identity(native.original.stack.__file__), policy=identity(native.original.stack.POLICY), decoder=identity(decoder))


def compare_capture(raw,binding,graph_text):
    count=CONFIGS*STEPS
    assert len(raw)==HEADER_BYTES+count*ROW_BYTES+2*len(graph_text)
    assert raw[:HEADER_BYTES]==b"HDTLFRM1"+words(*header_words(len(graph_text)))
    text_at=HEADER_BYTES+count*ROW_BYTES
    assert raw[text_at:text_at+len(graph_text)]==raw[text_at+len(graph_text):]==graph_text
    symbols,rows=binding["symbols"],[]
    counters=dict(entries=0,initialize_successes=0,applied_observations=0,delegated_calls=0,
        linux_range_denials=0,fail_closed_calls=0,shape_refusals=0,set_fs_applied=0,set_gs_applied=0,
        selected_data16_cleared=0,high_option_applied=0,high_number_applied=0,generation_advances=0,
        unchanged_base_applied=0,frozen_entry_frames_verified=0,only_frame_rax_published=0)
    for index,config in enumerate(configurations(symbols)):
        current,state=initial_allocation(config,index),list(config[:5])
        for sequence in range(STEPS):
            before,args=prepare(current,config,sequence)
            operation,frame_length,binding_length,work_length,option,desired,number=args
            lengths=(frame_length,binding_length,work_length)
            result,after,following,applied=prediction(before,state,operation,lengths)
            ordinal=index*STEPS+sequence;at=HEADER_BYTES+ordinal*ROW_BYTES
            row=read_words(raw,at,40)
            assert row[:8]==[ordinal,index,sequence,operation,work_length,option,desired,result],("header",ordinal)
            assert row[36:]==[frame_length,binding_length,number,0],("arguments",ordinal)
            hardware_before,hardware_after=row[8:16],row[16:24]
            assert hardware_before[:5]==state and hardware_after[:5]==following,("hardware",ordinal)
            for observed in (hardware_before,hardware_after):
                assert observed[5]&0x600==0 and observed[5]&2
                assert observed[6]==0x18 and observed[7]==symbols["fixture_stack_top"]-48
            expected_saved=[sequence,symbols["fixture_stack_top"]-16,SENTINEL,index,
                            symbols["records"]+ordinal*ROW_BYTES,symbols["configurations"]+index*CONFIG_BYTES]
            assert row[24:30]==row[30:36]==expected_saved,("callee saved",ordinal)
            actual_before=raw[at+320:at+2112];actual_after=raw[at+2112:at+ROW_BYTES]
            assert actual_before==before,("complete allocation before",ordinal)
            assert actual_after==after,("complete allocation after",ordinal)
            old_frame,entry_binding,old_work=split_allocation(before)
            new_frame,new_binding,new_work=split_allocation(after)
            assert new_binding==entry_binding
            assert new_frame[:112]==old_frame[:112] and new_frame[120:]==old_frame[120:]
            assert new_work[928:1024]==old_work[928:1024] and new_work[1280:]==old_work[1280:]
            assert hardware_before[2]==hardware_after[2]
            old_generation=read_words(old_work,320,1)[0];generation=read_words(new_work,320,1)[0]
            if applied:
                assert result==0 and read_words(new_frame,112,1)==[0]
                assert generation==old_generation+1
                assert read_words(new_work,40,1)==[generation] and read_words(new_work,280,1)==[2]
                assert new_work[368:576]==new_work[64:272]
                assert new_work[720:784]==new_work[:64] and new_work[784:912]==new_work[592:720]
                assert read_words(new_work,912,2)==[0,0]
                selected=0 if option&0xffffffff==SET_FS else 1
                counters["applied_observations"]+=1
                counters["set_fs_applied" if selected==0 else "set_gs_applied"]+=1
                counters["selected_data16_cleared"]+=int(state[selected+3]==16)
                counters["high_option_applied"]+=int(option>0xffffffff)
                counters["high_number_applied"]+=int(number>0xffffffff)
                counters["generation_advances"]+=1
                counters["unchanged_base_applied"]+=int(state[selected]==following[selected])
            elif operation==0:
                assert result==0 and sequence==0 and generation==0
                counters["initialize_successes"]+=1
            elif result==1:
                assert sequence in (5,6) and after==before and following==state
                counters["delegated_calls"]+=1
            elif result==0:
                assert sequence==7 and read_words(new_frame,112,1)==[MASK]
                assert generation==old_generation and following==state
                counters["linux_range_denials"]+=1
            else:
                assert following==state and new_frame==old_frame
                assert new_work[272:592]==old_work[272:592]
                assert new_work[592:920]==old_work[592:920]
                if sequence==11:
                    assert result==(-71&MASK) and read_words(new_work,1256,1)==[1]
                    assert read_words(new_work,1272,1)==[(-116&MASK)]
                counters["fail_closed_calls"]+=1
                counters["shape_refusals"]+=int(lengths!=(160,64,1280))
            if operation and result==0:
                assert new_work[1024:1184]==old_frame[:160] and new_work[1184:1248]==entry_binding[:64]
                assert read_words(new_work,1256,1)==[2]
                counters["frozen_entry_frames_verified"]+=1
                counters["only_frame_rax_published"]+=1
            counters["entries"]+=1
            rows.append(dict(ordinal=ordinal,configuration=index,sequence=sequence,operation=operation,
                lengths=list(lengths),option=option,desired=desired,number=number,result=result,applied=applied,
                owner_generation_before=old_generation,owner_generation_after=generation,
                hardware_before=hardware_before,hardware_after=hardware_after,
                complete_allocation_before_sha256=sha(before),complete_allocation_after_sha256=sha(after)))
            if 5<=sequence<=18:
                assert following==state
            else:
                current=after
            state=following
        assert read_words(current,WORK_AT+320,1)==[9]
    assert counters["entries"]==count and counters["applied_observations"]==36
    assert counters["initialize_successes"]==4 and counters["delegated_calls"]==8
    assert counters["linux_range_denials"]==4 and counters["fail_closed_calls"]==44
    assert counters["shape_refusals"]==12 and counters["selected_data16_cleared"]==4
    assert counters["high_option_applied"]==8 and counters["high_number_applied"]==4
    assert counters["generation_advances"]==36 and counters["only_frame_rax_published"]==40
    return dict(**counters,rows=rows,complete_root_bytes_compared=2*count*ROOT_BYTES,
        complete_guard_and_spare_bytes_compared=2*count*(ALLOCATION_BYTES-ROOT_BYTES),
        observed_hardware_states=2*count,loaded_graph_sha256=sha(graph_text),
        complete_loaded_graph_text_unchanged=True,additional_subject_calls_during_comparison=0)


TOTAL_KEYS=("entries","initialize_successes","applied_observations","delegated_calls","linux_range_denials",
    "fail_closed_calls","shape_refusals","set_fs_applied","set_gs_applied","selected_data16_cleared",
    "high_option_applied","high_number_applied","generation_advances","unchanged_base_applied",
    "frozen_entry_frames_verified","only_frame_rax_published","complete_root_bytes_compared",
    "complete_guard_and_spare_bytes_compared","observed_hardware_states")


def totals(cases):
    return {name: sum(case['observations'][name] for case in cases) for name in TOTAL_KEYS}


def build(output, *, native_report, qemu, qemu_binary=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    native_path = Path(native_report).resolve()
    assert output not in native_path.parents
    report = dict(schema=SCHEMA, status='FAIL', **SCOPE, commands=[], cases=[])

    def run(label, argv, *, expected=0, pass_fds=(), timeout=60):
        argv = list(map(str, argv))
        stem = output / 'commands' / label
        stem.parent.mkdir(parents=True, exist_ok=True)
        row = dict(label=label, argv=argv, expected_returncode=expected)
        report['commands'].append(row)
        result = subprocess.run(argv, cwd=ROOT, env=dict(os.environ, LC_ALL='C'), pass_fds=pass_fds,
                                capture_output=True, timeout=timeout)
        stem.with_suffix('.stdout').write_bytes(result.stdout)
        stem.with_suffix('.stderr').write_bytes(result.stderr)
        row.update(returncode=result.returncode, stdout=identity(stem.with_suffix('.stdout')),
                   stderr=identity(stem.with_suffix('.stderr')))
        write_json(stem.with_suffix('.json'), row)
        assert result.returncode == expected, (row, result.stderr[-2000:])
        if label in ('assemble', 'link', 'convert'):
            assert not result.stdout and not result.stderr, row
        return row

    try:
        component = native.verify(json.loads(native_path.read_bytes()))
        report['native_report'] = identity(native_path)
        saved = output / 'native-report.json'
        saved.write_bytes(checked_bytes(report['native_report']))
        report['saved_native_report'] = identity(saved)
        report['source_inputs'] = snapshot_sources(output)
        tools = {name: harness.executable(name) for name in ('as', 'ld', 'objcopy', 'objdump')}
        report['tools'] = {name: identity(path) for name, path in tools.items()}
        qemu = harness.executable(qemu)
        binary = harness.executable(qemu_binary) if qemu_binary else qemu
        assert binary.read_bytes().startswith(b'\x7fELF') and sha(binary.read_bytes()) == harness.QEMU_SHA256
        version = run('qemu-version', [qemu, '--version'])
        version_text = checked_bytes(version['stdout']).decode('utf-8')
        assert '10.0.13' in version_text
        report['qemu'] = dict(invoker=identity(qemu), binary=identity(binary), version=version_text)
        graph_text = native.elf(checked_bytes(component['linked_image']))['sections']['.text']['data']
        observer, linked, boot = (output / name for name in ('observer.o', 'guest64.elf', 'guest32.elf'))
        run('assemble', [tools['as'], '--64', '--defsym', 'TLS_SUBJECT_BYTES=' + str(len(graph_text)), '-o', observer, BOOT])
        parsed = elf(observer.read_bytes())
        assert {name for name, row in parsed['symbols'].items() if row['section'] == 0} == {*PUBLIC_EXPORTS, 'subject_text_begin'}
        objects = [component['objects'][role] for role in ROLES]
        with native.original.prelink.admitted_objects(output / 'admission', [row['path'] for row in objects],
                                            [row['sha256'] for row in objects], component['core_compiler']['path']) as admitted:
            assert admitted['inventory'] == component['linked']['graph'] and admitted['seals'] == 15
            run('link', [tools['ld'], '-nostdlib', '--no-undefined', '-z', 'noexecstack',
                         '-z', 'max-page-size=0x1000', '-T', LINKER, '-o', linked, observer,
                         *admitted['paths']], pass_fds=admitted['descriptors'])
            report['admission'] = dict(gate=admitted['gate'], graph=admitted['inventory'], seals=admitted['seals'],
                object_roles=list(ROLES), object_sha256=[row['sha256'] for row in objects],
                original_objects_sealed_before_gate_and_link=True)
        report['admission_files'] = {path.name: identity(path) for path in sorted((output / 'admission').iterdir()) if path.is_file()}
        run('convert', [tools['objcopy'], '-O', 'elf32-i386', linked, boot])
        report['observer_object'], report['linked_image'], report['boot_image'] = map(identity, (observer, linked, boot))
        binding = image_binding(component, linked.read_bytes(), boot.read_bytes())
        report['image_binding'] = binding
        report['guest_stack'] = measure_guest_stack(component, linked.read_bytes(), tools['objdump'])
        for machine in MACHINES:
            command = run(machine, harness.qemu_command(qemu, machine, boot), expected=33)
            assert checked_bytes(command['stderr']) == b''
            observed = compare_capture(checked_bytes(command['stdout']), binding, graph_text)
            report['cases'].append(dict(machine=machine, status='PASS', command_label=machine,
                                        capture=command['stdout'], observations=observed))
        report['totals'] = totals(report['cases'])
        report.update(guest_executions=len(report['cases']), native_gate_calls=1,
                      additional_subject_compilations=0, normal_component_qualified=True,
                      complete_six_object_graph_qualified=True,
                      preserved_profile_contracts=[1, 7, 8, 9], additional_subject_calls_during_replay=0)
        reread_sources(report['source_inputs'])
        assert native.verify(json.loads(checked_bytes(report['native_report']))) == component
        assert {name: identity(path) for name, path in tools.items()} == report['tools']
        assert identity(qemu) == report['qemu']['invoker'] and identity(binary) == report['qemu']['binary']
        for key in ('observer_object', 'linked_image', 'boot_image'):
            checked_bytes(report[key])
        inventory = {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*')) if path.is_file()}
        write_json(output / 'artifacts.json', inventory)
        report.update(status='PASS', artifacts=identity(output / 'artifacts.json'), artifact_files_reread=len(inventory))
        write_json(output / 'report.json', report)
        verify(output / 'report.json')
        return report
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        write_json(output / 'report.json', report)
        raise


def verify(path):
    """Reread complete saved evidence without another subject call or guest boot."""
    path = Path(path).resolve()
    original = path.read_bytes()
    report = json.loads(original)
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    for key, expected in SCOPE.items():
        assert type(report[key]) is type(expected) and report[key] == expected
    component = native.verify(json.loads(checked_bytes(report['native_report'])))
    assert checked_bytes(report['native_report']) == checked_bytes(report['saved_native_report'])
    reread_sources(report['source_inputs'])
    assert set(report['tools']) == {'as', 'ld', 'objcopy', 'objdump'}
    for row in report['tools'].values(): checked_bytes(row)
    checked_bytes(report['qemu']['invoker'])
    binary = checked_bytes(report['qemu']['binary'])
    assert binary.startswith(b'\x7fELF') and sha(binary) == harness.QEMU_SHA256
    assert '10.0.13' in report['qemu']['version']
    objects = [component['objects'][role] for role in ROLES]
    raws = list(map(checked_bytes, objects))
    admission = report['admission']
    assert admission['object_roles'] == list(ROLES)
    assert admission['object_sha256'] == [row['sha256'] for row in objects]
    assert admission['seals'] == 15 and admission['original_objects_sealed_before_gate_and_link'] is True
    files = report['admission_files']
    for row in files.values(): checked_bytes(row)
    assert checked_bytes(files['objects.bundle']) == native.original.prelink.bundle(raws)
    assert native.original.prelink.inspect_order(raws, checked_bytes(files['gate-output.bin'])) == admission['graph'] == component['linked']['graph']
    lock = json.loads(native.original.prelink.LOCK.read_bytes())
    assert checked_bytes(files['gate.hepta']) == native.original.prelink.SOURCE.read_bytes()
    gate_object = checked_bytes(files['gate.o'])
    assert checked_bytes(files['gate.stdout']) == gate_object and checked_bytes(files['gate.stderr']) == b''
    assert sha(gate_object) == lock['object_sha256']
    gate_text = native.elf(gate_object)['sections']['.text']['data']
    assert sha(gate_text) == lock['text_sha256']
    assert native.elf(checked_bytes(files['gate.so']))['sections']['.text']['data'] == gate_text
    assert admission['gate']['source_sha256'] == lock['source_sha256']
    assert admission['gate']['object_sha256'] == lock['object_sha256']
    assert admission['gate']['compiler_sha256'] == lock['compiler_sha256']
    assert admission['gate']['lock_sha256'] == sha(native.original.prelink.LOCK.read_bytes())
    checked_bytes(report['observer_object'])
    linked, boot = checked_bytes(report['linked_image']), checked_bytes(report['boot_image'])
    binding = image_binding(component, linked, boot)
    assert report['image_binding'] == binding
    assert report['guest_stack'] == measure_guest_stack(component, linked, report['tools']['objdump']['path'])
    commands = {row['label']: row for row in report['commands']}
    assert list(commands) == ['qemu-version', 'assemble', 'link', 'convert', *MACHINES]
    for row in commands.values():
        assert row['returncode'] == row['expected_returncode']
        checked_bytes(row['stdout'])
        assert checked_bytes(row['stderr']) == b''
    assert commands['qemu-version']['argv'] == [report['qemu']['invoker']['path'], '--version']
    assert checked_bytes(commands['qemu-version']['stdout']).decode('utf-8') == report['qemu']['version']
    graph_text = native.elf(checked_bytes(component['linked_image']))['sections']['.text']['data']
    assert commands['assemble']['argv'] == [report['tools']['as']['path'], '--64', '--defsym',
        'TLS_SUBJECT_BYTES=' + str(len(graph_text)), '-o', report['observer_object']['path'], str(BOOT)]
    link_prefix = [report['tools']['ld']['path'], '-nostdlib', '--no-undefined', '-z', 'noexecstack',
        '-z', 'max-page-size=0x1000', '-T', str(LINKER), '-o', report['linked_image']['path'], report['observer_object']['path']]
    link_args = commands['link']['argv']
    assert link_args[:len(link_prefix)] == link_prefix and len(link_args) == len(link_prefix) + len(ROLES)
    descriptors = link_args[len(link_prefix):]
    assert len(set(descriptors)) == len(ROLES)
    assert all(value.startswith('/proc/self/fd/') and value[14:].isdecimal() for value in descriptors)
    assert commands['convert']['argv'] == [report['tools']['objcopy']['path'], '-O', 'elf32-i386',
                                           report['linked_image']['path'], report['boot_image']['path']]
    for label in ('assemble', 'link', 'convert'):
        assert commands[label]['expected_returncode'] == 0 and checked_bytes(commands[label]['stdout']) == b''
    assert [case['machine'] for case in report['cases']] == list(MACHINES)
    for case in report['cases']:
        assert case['status'] == 'PASS' and case['command_label'] == case['machine']
        command = commands[case['command_label']]
        assert command['expected_returncode'] == 33
        assert command['argv'] == harness.qemu_command(report['qemu']['invoker']['path'], case['machine'], report['boot_image']['path'])
        assert case['capture'] == command['stdout']
        assert case['observations'] == compare_capture(checked_bytes(case['capture']), binding, graph_text)
    assert report['totals'] == totals(report['cases'])
    assert report['guest_executions'] == len(report['cases']) == 2 and report['native_gate_calls'] == 1
    assert report['additional_subject_compilations'] == report['additional_subject_calls_during_replay'] == 0
    assert report['normal_component_qualified'] is report['complete_six_object_graph_qualified'] is True
    assert report['preserved_profile_contracts'] == [1, 7, 8, 9]
    inventory = json.loads(checked_bytes(report['artifacts']))
    assert len(inventory) == report['artifact_files_reread']
    for name, row in inventory.items():
        assert identity(path.parent / name) == row
    assert path.read_bytes() == original
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.verify:
        result = verify(args.verify)
    else:
        if args.native_report is None or args.qemu is None or args.output is None:
            parser.error('--native-report, --qemu and --output are required for guest observations')
        result = build(args.output, native_report=args.native_report, qemu=args.qemu, qemu_binary=args.qemu_binary)
    print(json.dumps(dict(status=result['status'], guest_executions=result['guest_executions'],
                          required_stack_bytes=result['guest_stack']['required_stack_bytes'], **result['totals']), sort_keys=True))


if __name__ == '__main__':
    main()
