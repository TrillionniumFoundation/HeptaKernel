#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify real selected-task callback completion and pending wait retention."""
from __future__ import annotations
import argparse, ast, json, shutil, struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/'tests'), str(ROOT/'tools')]
import test_tls_taskpair_pit_wait_v4_guest as base
import default_task_callback_tls_v4_build_support as callback
import disk_init_callback_observe_build_support as observe
import author_tls_taskpair_callback_return_v5_guest as author
prior, zero, elf, section_bytes_at = base.prior, base.zero, base.elf, base.section_bytes_at
sha, identity, command = base.sha, base.identity, base.command
BOOT, IRQ, LINKER = author.BOOT, author.IRQ, base.LINKER
SCHEMA = 'heptakernel.tls-taskpair-callback-return-v5-guest.v1'
REPORTS = (*base.REPORTS, 'callback', 'callback_observe', 'wait_guest')
ROLES = (*prior.native.ROLES, 'callback_finish', 'callback', 'callback_observe')
GRAPH = (14, 66, 26)


def cases():
    return {'completion': dict(PIT_ROUNDS=2), 'repeated': dict(PIT_ROUNDS=16),
        'counter-wrap': dict(PIT_ROUNDS=8, CB_WRAP_COUNTER=1),
        'direction-flags': dict(PIT_ROUNDS=8, PIT_FLAGS=0x602),
        'duplicate-return-control': dict(PIT_ROUNDS=2, CB_DUPLICATE_CONTROL=1),
        'initial-return-control': dict(PIT_ROUNDS=2, CB_INITIAL_CONTROL=1),
        'irq-return-control': dict(PIT_ROUNDS=2, CB_IRQ_RETURN_CONTROL=1)}


def qualifications(paths):
    assert set(paths) == set(REPORTS)
    # This unchanged full predecessor verifier already invokes all five
    # original producer verifiers; do not run the same chain twice here.
    saved = base.verify(paths['wait_guest'])
    assert saved['status'] == 'PASS' and saved['saved_executions'] == 12
    assert saved['new_guest_executions'] == 0
    reports = {name:json.loads(Path(path).read_bytes()) for name,path in paths.items()}
    for name in base.REPORTS:
        assert reports['wait_guest']['reports'][name] == identity(paths[name])
    callback.verify(reports['callback']); observe.verify(reports['callback_observe'])
    native = reports['native']; candidate = reports['callback']
    assert native['core_compiler'] == candidate['core_compiler'] == reports['callback_observe']['compilers']['core']
    assert native['disjoint_compiler'] == candidate['disjoint_compiler'] == reports['callback_observe']['compilers']['disjoint']
    assert candidate['authority_native_report'] == identity(paths['authority'])
    author.check()
    return reports


def source_inputs(reports):
    import tls_taskpair_callback_return_v5_guest_observer
    paths = {BOOT, IRQ, LINKER, Path(__file__).resolve(), Path(author.__file__).resolve()}
    for report in reports.values():
        for name in report['source_inputs']:
            path = ROOT/name
            assert path.is_file(), name
            paths.add(path)
    pending = [Path(__file__).resolve(), Path(tls_taskpair_callback_return_v5_guest_observer.__file__).resolve()]
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen: continue
        seen.add(path); paths.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import): names = [v.name for v in node.names]
            elif isinstance(node, ast.ImportFrom):
                prefix = node.module or ''; names = [prefix] if prefix else []
                names += [prefix+'.'+v.name if prefix else v.name for v in node.names if v.name != '*']
            else: continue
            for name in names:
                for directory in (ROOT, ROOT/'tools', ROOT/'tests'):
                    item = (directory/Path(*name.split('.')).with_suffix('.py')).resolve()
                    if item.is_file() and ROOT in item.parents: pending.append(item); break
    return {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}


def objects(reports):
    typed, raw = base.objects(reports)
    for role in ('raw_wait', 'task_terminal', 'task_authority', 'transfer'):
        observed = identity(reports['callback']['objects'][role]['path'])
        assert all(observed[key] == typed[role][key] for key in ('bytes', 'sha256'))
    for role in ('callback_finish', 'callback'):
        row = reports['callback']['objects'][role]
        typed[role] = identity(row['path']); assert typed[role]['sha256'] == row['object_sha256']
    row = reports['callback_observe']['caller']
    typed['callback_observe'] = identity(row['path'])
    assert typed['callback_observe']['sha256'] == row['object_sha256']
    assert set(typed) == set(ROLES) and len(raw) == 10
    return typed, raw


def bind_all(raws,linked):
    """Exactly fourteen admitted objects and ten whole raw terminals."""
    assert len(raws) == 24
    image = prior.native.elf(linked); text = image['sections']['.text']
    assert struct.unpack_from('<HHI',linked,16) == (2,62,1)
    assert not any(row['name'] and row['section'] == 0 for row in image['records'])
    assert not any(row['size'] for row in image['sections'].values() if row['type'] in (4,9))
    metadata = {name:b'' for name in prior.prelink.SECTIONS}; rows = []; spans = []; exports = set()
    for index,raw in enumerate(raws):
        obj = prior.native.elf(raw); original = obj['sections']['.text']
        current = {name:row for name,row in obj['symbols'].items() if row['section'] == original['index'] and row['info'] == 18}
        assert current and not exports.intersection(current); exports.update(current); bases = set()
        for name,row in current.items():
            target = image['symbols'][name]
            assert (target['info'],target['other'],target['section'],target['size']) == (18,0,text['index'],row['size'])
            bases.add(target['value']-row['value'])
        assert len(bases) == 1; address = bases.pop()
        expected = bytearray(original['data']); rel = obj['sections'].get('.rela.text',dict(data=b''))['data']; relocs = []
        assert len(rel)%24 == 0
        assert not any(value['size'] for name,value in obj['sections'].items() if value['type'] in (4,9) and name != '.rela.text')
        for at in range(0,len(rel),24):
            offset,info,addend = struct.unpack_from('<QQq',rel,at)
            assert info&0xffffffff == 4 and addend == -4 and index < 14
            assert 1 <= offset and offset+4 <= len(expected)
            symbol = obj['records'][info>>32]; assert symbol['section'] == 0
            target = image['symbols'][symbol['name']]['value']; value = target-4-address-offset
            assert -(1<<31) <= value < 1<<31 and expected[offset-1] == 0xe8 and expected[offset:offset+4] == bytes(4)
            struct.pack_into('<i',expected,offset,value)
            relocs.append(dict(offset=offset,target=symbol['name'],address=target))
        for name in metadata:
            if name in obj['sections']: metadata[name] += obj['sections'][name]['data']
        start = address-text['address']; assert start >= 0 and text['data'][start:start+len(expected)] == expected
        spans.append((address,address+len(expected)))
        rows.append(dict(index=index,object_sha256=sha(raw),base=address,text_bytes=len(expected),linked_text_sha256=sha(expected),relocations=relocs))
    assert spans == sorted(spans) and all(left[1] <= right[0] for left,right in zip(spans,spans[1:]))
    assert exports == {name for name,row in image['symbols'].items() if row['info'] == 18}
    for name,data in metadata.items():
        if data: assert image['sections'][name]['data'] == data and image['sections'][name]['flags'] == 0
        else: assert name not in image['sections']
    assert sum(len(row['relocations']) for row in rows) == 26
    return dict(bindings=rows,exports=sorted(exports),metadata_sha256={name:sha(data) for name,data in metadata.items() if data},
        complete_object_count=24,all_metadata_preserved=True,only_declared_graph_rel32_fields_changed=True,
        raw_transport_tls_graph_admission=False)


def image_binding(paths, linked, converted, transport, defines, name):
    raws = [Path(row['path']).read_bytes() for row in paths]
    for row,raw in zip(paths,raws,strict=True): assert sha(raw) == row['sha256']
    a,b = Path(linked).read_bytes(),Path(converted).read_bytes(); parsed,other = elf(a),elf(b)
    assert parsed['bits'] == 64 and other['bits'] == 32
    load_a,load_b = prior.loads(a,parsed),prior.loads(b,other); assert load_a == load_b
    s = {key:row['value'] for key,row in parsed['symbols'].items()}
    assert s == {key:row['value'] for key,row in other['symbols'].items()}
    allocated = lambda value:{key:(row['address'],row['size'],row['flags'],row['type'],row['data']) for key,row in value['sections'].items() if row['flags']&2}
    assert allocated(parsed) == allocated(other)
    binding = bind_all(raws,a); transport_binding = prior.bind_observer(Path(transport).read_bytes(),a)
    n = prior.text_size(raws); assert s['subject_text_end']-s['subject_text_begin'] == n == s['TLS_SUBJECT_BYTES']
    assert section_bytes_at(parsed,s['protected_config'],4096) == prior.configuration(s)
    assert section_bytes_at(parsed,s['gs_descriptor'],32) == prior.words(s['syscall_callback'],s['syscall_top'],s['irq_callback'],s['pit_header'])
    assert s['protected_config'] == 0x600000 and s['transfer_config'] == 0x600100
    for stem,size in (('boot',65536),('syscall',262144),('irq',262144),('fault',16384)):
        assert s[stem+'_top']-s[stem+'_stack'] == size and s[stem+'_top']%16 == 0
    assert s['pit_rows_end']-s['pit_rows'] == (defines['PIT_ROUNDS']+1)*32768
    assert s['user_page_end']-s['user_page'] == 4096
    result = dict(name=name,defines=defines,symbols=s,objects=paths,subject_bytes=n,
        subject_sha256=sha(section_bytes_at(parsed,s['subject_text_begin'],n)),bindings=binding,
        transport_binding=transport_binding,loads=load_a,elf=identity(linked),image=identity(converted),transport=identity(transport))
    assert result['bindings']['complete_object_count'] == 24
    assert s['callback_allocation_end']-s['callback_allocation'] == 1280
    assert s['callback_runtime0']-s['callback_allocation'] == 32
    assert s['callback_runtime1']-s['callback_allocation'] == 608
    assert s['callback_capture0']-s['callback_allocation'] == 1184
    assert s['callback_capture1']-s['callback_allocation'] == 1192
    assert s['callback_rows_end']-s['callback_rows'] == 16*4096
    assert s['callback_irq_rows_end']-s['callback_irq_rows'] == (defines['PIT_ROUNDS']+1)*2688
    ranges = [(s['callback_allocation'],s['callback_allocation_end']),
        (s['callback_rows'],s['callback_rows_end']), (s['callback_irq_rows'],s['callback_irq_rows_end'])]
    assert all(0x100000 <= low < high < 0x600000 for low, high in ranges)
    assert all(left[1] <= right[0] for left,right in zip(ranges,ranges[1:]))
    expected = b'HTLCBR05'+prior.words(5,16,4096,1280,defines['PIT_ROUNDS']+1,2688,defines.get('CB_WRAP_COUNTER',0))
    assert section_bytes_at(parsed,s['callback_header'],64) == expected
    result['callback_binding'] = dict(runtime_bytes=512,capture_bytes=8,allocation_bytes=1280,
        complete_callback_records=16,callback_record_bytes=4096,irq_record_bytes=2688,
        selected_runtime_from_fixed_task_root=True,complete_original_observe_and_finish_objects=True,
        initial_task_uses_original_selected_gate=True,irq_uses_original_selected_gate=True,
        complete_bridge_executed=False,fd_cleanup_executed=False)
    return result


def composition(image, reports):
    typed, raw = objects(reports)
    expected = [typed[name] for name in ROLES]
    gate = image['admission']
    assert gate['original_order'] == expected, 'qualified typed producer roles'
    order = gate['graph']['order']
    assert sorted(order) == list(range(len(expected))), 'complete typed permutation'
    assert image['objects'] == [expected[index] for index in order]+raw, 'exact qualified native object composition'
    return dict(typed_objects=14,raw_terminals=10,complete_objects=24)


def build_image(out, name, defines, typed, raw, core):
    directory = out/name; directory.mkdir()
    caller, linked, converted = (directory/value for value in ('transport.o','kernel.elf','multiboot.elf'))
    typed_order = [typed[role] for role in ROLES]
    with prior.prelink.admitted_objects(directory/'admission', [r['path'] for r in typed_order],
            [r['sha256'] for r in typed_order], core) as admitted:
        graph = admitted['inventory']
        assert (graph['objects'],graph['records'],graph['calls']) == GRAPH
        all_objects = [typed_order[index] for index in graph['order']]+raw
        n = prior.text_size([Path(row['path']).read_bytes() for row in all_objects])
        assembled = command(directory,'assemble',['gcc','-c','-m64','-nostdlib','-fno-pie',
            '-DTLS_SUBJECT_BYTES_VALUE='+str(n),*(f'-D{k}={v}' for k,v in defines.items()),'-o',caller,BOOT])
        with prior.prelink.sealed_objects([Path(r['path']) for r in raw],[r['sha256'] for r in raw]) as sealed:
            linked_cmd = command(directory,'link',['ld','-nostdlib','--no-undefined','-z','noexecstack',
                '-z','max-page-size=0x1000','-T',LINKER,'-o',linked,caller,*admitted['paths'],*sealed['paths']],
                pass_fds=tuple(admitted['descriptors'])+tuple(sealed['descriptors']))
            assert admitted['seals'] == sealed['seals'] == 15
            prior.prelink.verify_originals([Path(r['path']) for r in raw],sealed['payloads'])
    converted_cmd = command(directory,'convert',['objcopy','-O','elf32-i386',linked,converted])
    image = image_binding(all_objects,linked,converted,caller,defines,name)
    image['stack'] = base.measure_stacks(image)
    image['admission'] = dict(graph=graph,seal_mask=15,original_order=typed_order,
        gate_output=identity(directory/'admission/gate-output.bin'),bundle=identity(directory/'admission/objects.bundle'))
    image['commands'] = [assembled,linked_cmd,converted_cmd]
    return image


def check_run(out,board,image,qemu):
    import tls_taskpair_callback_return_v5_guest_observer as observer
    row = command(out,board,zero.guest_arguments(out,board,image,qemu),expected=33,timeout=90)
    frames,trace = out/(board+'.frames'),out/(board+'.trace')
    fn = observer.check_control if image['name'].endswith('-control') else observer.check
    checks = fn(frames.read_bytes(),trace.read_text(),image)
    return dict(name=image['name'],board=board,status='PASS',process=row,
        frames=identity(frames),trace=identity(trace),checks=checks)


def verify(path):
    path = Path(path).resolve(); report = json.loads(path.read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    paths = {name:row['path'] for name,row in report['reports'].items()}
    for row in report['reports'].values(): assert identity(row['path']) == row
    reports = qualifications(paths)
    assert source_inputs(reports) == report['source_inputs']
    for name,row in report['input_copies'].items():
        assert identity(row['path']) == row
        assert row['bytes'] == report['source_inputs'][name]['bytes']
        assert row['sha256'] == report['source_inputs'][name]['sha256']
    for row in report['tools'].values(): assert identity(row['path']) == row
    assert report['tools']['qemu_binary']['sha256'] == zero.QEMU_SHA256
    import tls_taskpair_callback_return_v5_guest_observer as observer
    assert set(report['images']) == set(cases()) and report['boards'] == ['pc','q35']
    for name,image in report['images'].items():
        assert image['name'] == name and image['defines'] == cases()[name]
        composition(image,reports)
        for key in ('elf','image','transport'): assert identity(image[key]['path']) == image[key]
        current = image_binding(image['objects'],image['elf']['path'],image['image']['path'],
            image['transport']['path'],image['defines'],name)
        assert all(image[key] == value for key,value in current.items())
        assert base.measure_stacks(image) == image['stack']
        gate = image['admission']; ids = gate['original_order']; payloads = [Path(row['path']).read_bytes() for row in ids]
        assert Path(gate['bundle']['path']).read_bytes() == prior.prelink.bundle(payloads)
        assert prior.prelink.inspect_order(payloads,Path(gate['gate_output']['path']).read_bytes()) == gate['graph']
        for key in ('bundle','gate_output'): assert identity(gate[key]['path']) == gate[key]
        assert (gate['graph']['objects'],gate['graph']['records'],gate['graph']['calls']) == GRAPH
        for cmd in image['commands']:
            assert cmd['returncode'] == cmd['expected'] == 0
            for key in ('stdout','stderr'): assert identity(cmd[key]['path']) == cmd[key]
    for row in report['executions']:
        image = report['images'][row['name']]; directory = Path(image['image']['path']).parent
        assert row['status'] == 'PASS' and row['process']['returncode'] == 33
        assert row['process']['argv'] == zero.guest_arguments(directory,row['board'],image,report['tools']['qemu_wrapper']['path'])
        for key in ('frames','trace'): assert identity(row[key]['path']) == row[key]
        for key in ('stdout','stderr'): assert identity(row['process'][key]['path']) == row['process'][key]
        fn = observer.check_control if image['name'].endswith('-control') else observer.check
        assert row['checks'] == fn(Path(row['frames']['path']).read_bytes(),Path(row['trace']['path']).read_text(),image)
    expected = {(name,board) for name in cases() for board in ('pc','q35')}
    assert len(report['executions']) == len(expected)
    assert {(row['name'],row['board']) for row in report['executions']} == expected
    return dict(status='PASS',saved_executions=len(expected),new_guest_executions=0,
        source_inputs=len(report['source_inputs']),complete_object_bindings=len(cases())*24,
        qualified_producer_composition_checked=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in REPORTS: parser.add_argument('--'+name.replace('_','-')+'-report',type=Path)
    for name in ('qemu','qemu-binary','output','verify'): parser.add_argument('--'+name,type=Path)
    args = parser.parse_args()
    if not __debug__: parser.error('Assertions required')
    if args.verify: print(json.dumps(verify(args.verify),sort_keys=True)); return 0
    for name in (*[n+'_report' for n in REPORTS],'qemu','qemu_binary','output'):
        value = getattr(args,name)
        if value is None: parser.error(name+' is required')
        setattr(args,name,value.resolve())
    assert identity(args.qemu_binary)['sha256'] == zero.QEMU_SHA256
    out = args.output; out.mkdir(parents=True,exist_ok=False)
    report = dict(schema=SCHEMA,status='FAIL',images={},executions=[],boards=['pc','q35'],
        default_runtime_connected=False,complete_bridge_executed=False,fd_cleanup_executed=False,full_linux_acceptance='HOLD')
    try:
        paths = {name:getattr(args,name+'_report') for name in REPORTS}; reports = qualifications(paths)
        report['reports'] = {name:identity(path) for name,path in paths.items()}
        report['tools'] = {name:identity(shutil.which(name)) for name in ('gcc','ld','objcopy','objdump')}
        report['tools'].update(qemu_wrapper=identity(args.qemu),qemu_binary=identity(args.qemu_binary))
        report['source_inputs'] = source_inputs(reports); report['input_copies'] = {}
        for name,row in report['source_inputs'].items():
            destination = out/'inputs'/name; destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_bytes(Path(row['path']).read_bytes()); report['input_copies'][name] = identity(destination)
        typed,raw = objects(reports)
        for name,defines in cases().items():
            image = build_image(out,name,defines,typed,raw,reports['native']['core_compiler']['path'])
            report['images'][name] = image; composition(image,reports); zero.write_json(out/'report.json',report)
            for board in ('pc','q35'):
                row = check_run(out/name,board,image,args.qemu); report['executions'].append(row)
                zero.write_json(out/'report.json',report); print(name,board,'PASS',flush=True)
        assert source_inputs(reports) == report['source_inputs']
        report['status'] = 'PASS'; zero.write_json(out/'report.json',report)
        print(json.dumps(verify(out/'report.json'),sort_keys=True),flush=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error)); zero.write_json(out/'report.json',report); raise
    return 0


if __name__ == '__main__': raise SystemExit(main())
