#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary captured-frame observations; the production terminal is never loaded."""
from __future__ import annotations
import argparse
import collections
import ctypes as C
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned frame host qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import task_getrusage_owned_frame_build_support as native
import test_task_getrusage_owned_copyout as retained
import test_x86_vfs_syscall_frame as adapter
author = native.author
sha, identity, write_json = native.sha, native.identity, native.write_json
get, put, edited = retained.get, retained.put, retained.edited
RootBuffer, store_blob, read_blob, journal = retained.RootBuffer, retained.store_blob, retained.read_blob, retained.journal
SCHEMA = 'heptakernel.task-getrusage-owned-frame-host.v1'
OPS = ('ordinary','planner-double','values-double')
MASK = (1 << 64) - 1
ALIGNMENTS, GUARDS = (8,4096,8), (0x93,0xa1,0xb7)


def model(raw, owners, before, operation):
    assert operation in OPS
    result = dict(status=author.INVALID, raw=raw, owners=owners, context=before,
        adapter_entries=0, owned_entries=0, values_entries=0, planner_entries=0,
        values_double_entries=0, terminal_double_entries=0, stage_published=False,
        planned_prefix=None, published_rax=None)
    if (len(raw),len(owners),len(before)) != (160,65600,5344):
        return result
    if get(before,0) != 1:
        return result
    context = bytearray(before)
    context[5200:5216] = struct.pack('<2Q',0,0)
    code, saved, unchanged = adapter.model(bytes(context[5200:5216]), bytes(context[5216:]), raw)
    assert unchanged == raw
    context[5216:] = saved
    result['adapter_entries'] = 1
    if code:
        result.update(status=author.INTERNAL,context=bytes(context))
        return result
    if get(saved,0) & 0xffffffff != 98:
        result.update(status=author.UNSUPPORTED,context=bytes(context))
        return result
    which, destination = get(saved,24), get(saved,32)
    request = struct.pack('<3Q',1,which,destination) + bytes(context[8:272])
    context[272:560] = request
    work = bytes(context[560:5200])
    if operation == 'values-double':
        mutable = bytearray(work)
        code = get(work,280)
        assert code != 0, 'controlled campaign admits nonzero values dispositions only'
        put(mutable,272,get(work,272)+1)
        inner = dict(status=code,work=bytes(mutable),values_entries=1,planner_entries=0,
            terminal_double_entries=0,stage_published=False,planned_prefix=None)
        result['values_double_entries'] = 1
    else:
        inner = retained.model(request,owners,work,operation)
    context[560:5200] = inner['work']
    result['owned_entries'] = 1
    for key in ('values_entries','planner_entries','terminal_double_entries','stage_published','planned_prefix'):
        result[key] = inner[key]
    code = inner['status']
    publishable = code in (0,author.FAULT) or (
        code == author.INVALID and which & 0xffffffff not in (0,1,0xffffffff))
    if not publishable:
        result.update(status=author.INTERNAL,context=bytes(context))
        return result
    context[5200:5216] = struct.pack('<2Q',1,code)
    status, saved, changed = adapter.model(bytes(context[5200:5216]),bytes(context[5216:]),raw)
    context[5216:] = saved
    result['adapter_entries'] += 1
    result.update(status=0 if status == 0 else author.INTERNAL,raw=changed,context=bytes(context),
        published_rax=code if status == 0 else None)
    return result


def cases():
    old = retained.cases()
    base = next(row for row in old if row['name'] == '0:unaligned')
    rows = []
    def from_owned(row):
        index = len(rows)
        raw = adapter.changed(adapter.frame(seed=3000+index),'rax',98)
        raw = adapter.changed(raw,'rdi',get(row['request'],8))
        raw = adapter.changed(raw,'rsi',get(row['request'],16))
        context = bytearray((i*43+index*17+11)&255 for i in range(5344))
        put(context,0,1)
        context[8:272] = row['request'][24:]
        context[560:5200] = row['work']
        return dict(name='owned:'+row['name'],raw=raw,owners=row['owners'],context=bytes(context),
            operation=row['operation'],repeat=row['repeat'])
    for row in old:
        name = row['name']
        if name.startswith(('request-shape:','work-shape:','owners-shape:','version:')):
            continue
        if name.startswith(('empty:','mapped-fragmented:','second-readonly:')):
            if get(row['request'],16) != retained.plan_oracle.ANON+4000:
                continue
        if name.startswith('terminal-return:'):
            if get(row['work'],288+4040) not in (0,144,1 << 32,author.FAULT):
                continue
        assert len(row['request']) == 288 and len(row['owners']) == 65600 and len(row['work']) == 4640
        rows.append(from_owned(row))
    normal = from_owned(base)
    def add(name, **changes):
        row = dict(normal)
        row.update(name=name,repeat=1)
        row.update(changes)
        rows.append(row)
    for name, sizes in (('raw',(0,159,161)),('owners',(0,65599,65601)),('context',(0,5343,5345))):
        for size in sizes:
            add(name+'-shape:'+str(size),**{name:(normal[name]+b'x')[:size]})
    for version in (0,2,(1 << 32)|1):
        add('version:'+str(version),context=edited(normal['context'],0,version))
    for number in (0,97,99,1 << 32,MASK,(0xa5a5 << 32)|99):
        add('syscall-refusal:'+str(number),raw=adapter.changed(normal['raw'],'rax',number))
    for number in ((1 << 32)|98,(0xa5a55a5a << 32)|98,0xffffffff00000062):
        add('syscall-high32:'+str(number),raw=adapter.changed(normal['raw'],'rax',number))
    for name,value in (('cs',0),('ss',0),('rip',4095),('rsp',1 << 47),
                       ('flags',2),('flags',0x202|(1 << 63)),('rcx',0x400235),('r11',0)):
        raw = adapter.changed(normal['raw'],name,value)
        if name == 'rip':
            raw = adapter.changed(raw,'rcx',value)
        if name == 'flags':
            raw = adapter.changed(raw,'r11',value)
        add('adapter-refusal:'+name+':'+str(value),raw=raw)
    controls = (1,1 << 32,(1 << 32)|0xfffffff2,(1 << 32)|0xffffffea,
        (1 << 32)|0xfffffffb,0xffffffff00000000,author.FAULT,author.INVALID,author.INTERNAL,MASK)
    for index, code in enumerate(controls):
        context = bytearray(normal['context'])
        put(context,560+272,MASK if index == 6 else index+13)
        put(context,560+280,code)
        add('values-full64:'+str(code),context=bytes(context),operation='values-double')
    context = edited(normal['context'],560+280,(1 << 32)|0xffffffea)
    context = edited(context,560+272,0)
    add('values-high-einval-with-invalid-who',raw=adapter.changed(normal['raw'],'rdi',2),
        context=context,operation='values-double')
    partial = next(row for row in rows if row['name'] == 'owned:0:partial96')
    add('retained-partial-frame-reuse',raw=partial['raw'],owners=partial['owners'],
        context=partial['context'],repeat=2)
    assert len({row['name'] for row in rows}) == len(rows)
    return rows


def admit_allocations(rows):
    assert len(rows) == 3
    intervals = []
    keys = {'allocation_address','allocation_bytes','address','bytes','offset','alignment','guard'}
    for ordinal, row in enumerate(rows):
        assert set(row) == keys and all(type(row[key]) is int for key in keys)
        assert row['alignment'] == ALIGNMENTS[ordinal] and row['guard'] == GUARDS[ordinal]
        start, size, offset, count = (row[k] for k in ('allocation_address','allocation_bytes','offset','bytes'))
        assert 0 < start <= MASK and 0 < size <= MASK and start+size <= MASK
        assert count >= 0 and offset >= 64 and size-offset-count >= 64
        assert row['address'] == start+offset and row['address'] % row['alignment'] == 0
        intervals.append((start,start+size))
    intervals.sort()
    assert all(left[1] <= right[0] for left,right in zip(intervals,intervals[1:]))
    return dict(ordinary_allocations_disjoint=True,physical_nonaliasing_proved=False)


def admission_controls():
    baseline = []
    for pointer,size,alignment,guard in zip((0x100000,0x200000,0x300000),(160,65600,5344),
                                            ALIGNMENTS,GUARDS,strict=True):
        baseline.append(dict(allocation_address=pointer-64,allocation_bytes=size+alignment+128,
            address=pointer,bytes=size,offset=64,alignment=alignment,guard=guard))
    assert admit_allocations(baseline)['ordinary_allocations_disjoint']
    controls = []
    for left,right in ((0,1),(0,2),(2,1)):
        rows = [dict(row) for row in baseline]
        rows[left]['address'] = rows[right]['address']
        rows[left]['allocation_address'] = rows[left]['address']-rows[left]['offset']
        controls.append(('overlap:'+str(left)+':'+str(right),rows))
    for field,value in (('alignment',8),('guard',0),('offset',63),('address',0x200001)):
        rows = [dict(row) for row in baseline]
        rows[1][field] = value
        controls.append(('metadata:'+field,rows))
    for name,rows in controls:
        try:
            admit_allocations(rows)
        except AssertionError:
            pass
        else:
            raise AssertionError('Invalid host admission accepted: '+name)
    return dict(status='PASS_SYNTHETIC_ADMISSION_CONTROLS',accepted=1,rejected=len(controls),
        names=[name for name,rows in controls],synthetic_numeric_metadata_only=True,
        invalid_alias_native_entries=0,physical_nonaliasing_proved=False)


def scope():
    return dict(original_privileged_terminal_calls=0,privileged_host_calls=0,guest_executions=0,
        host_linux_getrusage_calls=0,actual_user_bytes_copied=0,real_accounting_samples=0,
        default_runtime_qualified=False,actual_task_authority_authenticated=False,
        production_library_loaded=False,real_production_memory_copy=False,
        actual_runtime_image_bound=False,integrated_caller_stack_proved=False,
        standalone_65536_status='HOLD',standalone_65536_qualified=False,
        stack_profile=native.STACK_PROFILE,component_graph_feasibility_only=True,
        physical_nonaliasing_proved=False,invalid_alias_native_entries=0,
        full_linux_acceptance='HOLD')


def double_sources():
    return {'terminal': native.terminal_double_source(),
        'planner': native.planner_double_source(), 'values': native.values_double_source()}


def inspect_double(role, row, production):
    native.verify_pair(row, double_sources()[role])
    assert row['compiler'] == production['compilers']['disjoint']
    name = {'terminal': author.owned.TERMINAL, 'planner': author.owned.PLANNER,
        'values': author.owned.PROVIDER}[role]
    parameters, words = ([1,6,7],5) if role == 'values' else ([6,6,7],6)
    keys = ('name','kind','parameters','result','effects','register_words','calls','contract')
    records = native.abi_records(Path(row['path']))
    assert [[record[key] for key in keys] for record in records] == [
        [name,2,parameters,1,14,words,0,1]]
    parsed = native.elf(Path(row['path']).read_bytes())
    metadata = parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment']) == (1,0,8)
    assert metadata['data'][:8] == b'HIALVW01' and len(metadata['data']) == 352
    assert struct.unpack_from('<3Q',metadata['data'],8) == (1,1,320)
    assert {n for n,r in parsed['symbols'].items() if r['info'] == 18 and r['section'] == 1} == {name}
    assert not {n for n,r in parsed['symbols'].items() if n and r['section'] == 0}
    assert parsed['sections']['.rela.text']['size'] == 0


def ordinary_paths(operation, production, doubles):
    replaced = {'planner-double': 'planner', 'values-double': 'values'}.get(operation)
    paths = [doubles[role]['path'] if role == replaced else production['objects'][role]['path']
        for role in native.ORDINARY_ROLES]
    return [*paths,doubles['terminal']['path']]


def build_host_graphs(output, production):
    directory = Path(output)/'host-graphs'
    directory.mkdir()
    compiler = Path(production['compilers']['disjoint']['path'])
    doubles = {role: native.compile_pair(directory/'doubles',compiler,role+'-double',source)
        for role,source in double_sources().items()}
    for role,row in doubles.items():
        inspect_double(role,row,production)
    result = {}
    for operation in OPS:
        folder = directory/operation
        folder.mkdir()
        ordinary = list(map(Path,ordinary_paths(operation,production,doubles)))
        assert Path(production['terminal']['object_paths'][0]) not in ordinary
        admission = folder/'ordinary-admission'
        admission.mkdir()
        graph = native.linking.admit_and_link(Path(production['compilers']['core']['path']),
            admission,ordinary,exported=author.owned.PLANNER,
            expected_object_sha256=[sha(path.read_bytes()) for path in ordinary])
        caller = Path(production['objects']['caller']['path'])
        all_paths = [caller,*ordinary]
        linked = native.link_complete(folder/'linked',all_paths,author.EXPORT,
            [sha(path.read_bytes()) for path in all_paths])
        result[operation] = dict(operation=operation,doubles=doubles,original_caller=identity(caller),
            ordinary_object_paths=list(map(str,ordinary)),ordinary_graph=graph,
            ordinary_admission=str(admission),object_paths=list(map(str,all_paths)),
            library=linked,full_text_binding=native.linked_binding(all_paths,linked['path'],native.EXPORTS),
            ordinary_text_binding=native.linked_binding(ordinary,graph['linked']['path'],
                (*native.ORDINARY_EXPORTS,author.owned.TERMINAL)),
            caller_binding=native.user_contract.linked_binding(caller.read_bytes(),linked['path'],
                imports=native.CALLER_IMPORTS,exports=native.CALLER_EXPORTS),
            stack=native.measure_stack(linked['path'],native.EXPORTS),
            original_privileged_terminal_linked=False,original_privileged_terminal_calls=0)
    return result


def verify_host_gate(row, production):
    operation = row['operation']
    ordinary = row['ordinary_object_paths']
    gate = row['ordinary_graph']['prelink']
    records, relocations = (9,2) if operation == 'ordinary' else (8,1)
    assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code']) == (
        5,records,relocations,24,0)
    admission = Path(row['ordinary_admission'])
    raws = [Path(path).read_bytes() for path in ordinary]
    assert (admission/'bundle.bin').read_bytes() == native.linking.bundle(raws)
    assert gate['admitted_object_sha256'] == [sha(raw) for raw in raws]
    assert gate['linux_memfd_seals'] == 15
    assert gate['immutable_link_inputs'] is gate['complete_readonly_input_unchanged'] is True
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),
                       ('gate-workspace.bin','workspace_sha256')):
        assert sha((admission/name).read_bytes()) == gate[field]
    answer = (admission/'gate-output.bin').read_bytes()
    assert answer[:8] == b'HIALVO01' and struct.unpack_from('<3Q',answer,8) == (5,records,relocations)
    order = gate['order']
    assert list(struct.unpack_from('<5Q',answer,32)) == order and sorted(order) == list(range(5))
    if operation != 'values-double':
        assert order.index(1) < order.index(0)
    if operation != 'planner-double':
        assert order.index(3) < order.index(2)
    assert len(answer) == 256 and answer[72:] == bytes(184)
    lockpath = ROOT/'compatibility/hia-view-prelink24-lock.json'
    lock = json.loads(lockpath.read_bytes())
    raw = (admission/'gate.o').read_bytes()
    text = native.elf(raw)['sections']['.text']['data']
    assert sha(raw) == lock['object_sha256'] and sha(text) == lock['text_sha256']
    assert (admission/'gate.stdout').read_bytes() == raw and not (admission/'gate.stderr').read_bytes()
    assert (admission/'gate.hepta').read_bytes() == (ROOT/lock['source']).read_bytes()
    assert native.elf((admission/'gate.so').read_bytes())['sections']['.text']['data'] == text
    tool = gate['native_gate']
    assert tool['compiler_sha256'] == production['compilers']['core']['sha256'] == lock['compiler_sha256']
    assert tool['source_sha256'] == lock['source_sha256'] == sha((admission/'gate.hepta').read_bytes())
    assert tool['object_sha256'] == lock['object_sha256'] == sha(raw)
    assert tool['loaded_complete_text_sha256'] == lock['text_sha256'] == sha(text)
    assert tool['loaded_complete_text_unchanged'] is tool['original_16_object_gate_and_locks_unchanged'] is True
    assert tool['lock_sha256'] == sha(lockpath.read_bytes()) and tool['undefined_symbols'] == []
    assert (tool['object_capacity'],tool['abi_record_capacity'],tool['output_bytes'],tool['workspace_bytes']) == (
        24,1024,256,65536)
    assert len((admission/'gate-workspace.bin').read_bytes()) == 65536


def verify_host_graphs(graphs, production):
    assert set(graphs) == set(OPS)
    for operation,row in graphs.items():
        assert row['operation'] == operation and set(row['doubles']) == set(double_sources())
        for role,double in row['doubles'].items():
            inspect_double(role,double,production)
        ordinary = ordinary_paths(operation,production,row['doubles'])
        assert row['ordinary_object_paths'] == ordinary
        paths = [production['objects']['caller']['path'],*ordinary]
        assert row['object_paths'] == paths and row['original_caller'] == identity(paths[0])
        assert production['terminal']['object_paths'][0] not in paths
        assert row['original_privileged_terminal_linked'] is False
        assert row['original_privileged_terminal_calls'] == 0
        assert identity(row['library']['path']) == row['library']
        assert row['full_text_binding'] == native.linked_binding(paths,row['library']['path'],native.EXPORTS)
        assert row['caller_binding'] == native.user_contract.linked_binding(Path(paths[0]).read_bytes(),
            row['library']['path'],imports=native.CALLER_IMPORTS,exports=native.CALLER_EXPORTS)
        assert row['ordinary_text_binding'] == native.linked_binding(ordinary,row['ordinary_graph']['linked']['path'],
            (*native.ORDINARY_EXPORTS,author.owned.TERMINAL))
        assert row['stack'] == native.measure_stack(row['library']['path'],native.EXPORTS)
        verify_host_gate(row,production)


def load_library(row):
    assert row['original_privileged_terminal_linked'] is False
    path = Path(row['library']['path'])
    parsed = native.elf(path.read_bytes())
    text = parsed['sections']['.text']
    library = C.CDLL(str(path))
    function = getattr(library,author.EXPORT)
    function.argtypes = [C.c_void_p,C.c_size_t]*3
    function.restype = C.c_uint64
    address = C.cast(function,C.c_void_p).value
    base = address-parsed['symbols'][author.EXPORT]['value']
    addresses = {name: C.cast(getattr(library,name),C.c_void_p).value for name in native.EXPORTS}
    assert addresses == {name: base+parsed['symbols'][name]['value'] for name in native.EXPORTS}
    loaded = dict(library=row['library'],load_base=base,function_address=address,all_export_addresses=addresses,
        text_address=base+text['address'],text_bytes=text['size'],text_sha256=sha(text['data']))
    check_loaded(loaded,text['data'])
    return library,function,loaded,text['data']


check_loaded = retained.check_loaded


def transition_checks(before, after, expected, operation):
    raw,owners,context = before
    changed,retained_owners,changed_context = after
    assert retained_owners == owners
    assert changed_context[:min(272,len(context))] == context[:min(272,len(context))]
    if expected['status'] == 0:
        assert len(raw) == 160 and changed[:112] == raw[:112] and changed[120:] == raw[120:]
        assert expected['published_rax'] in (0,author.FAULT,author.INVALID)
        assert get(changed,112) == expected['published_rax']
    else:
        assert changed == raw and expected['published_rax'] is None
    if len(context) == 5344:
        at = 560+288+4048
        assert (get(changed_context,at)-get(context,at)) & MASK == expected['terminal_double_entries']
        if operation == 'values-double':
            at = 560+272
            assert (get(changed_context,at)-get(context,at)) & MASK == expected['values_double_entries']


def accumulate(totals, expected, operation, iteration, metadata):
    for key in ('adapter_entries','owned_entries','values_entries','planner_entries',
                'values_double_entries','terminal_double_entries'):
        totals[key] += expected[key]
    totals['original_values_routes'] += expected['values_entries']-expected['values_double_entries']
    totals['original_planner_routes'] += expected['planner_entries'] if operation != 'planner-double' else 0
    totals['controlled_planner_routes'] += expected['planner_entries'] if operation == 'planner-double' else 0
    totals['complete_payload_bytes_compared'] += sum(row['bytes'] for row in metadata)
    totals['complete_allocation_bytes_compared'] += sum(row['allocation_bytes'] for row in metadata)
    totals['stage_publications'] += int(expected['stage_published'])
    for name,code in (('handler_handled',0),('handler_invalid',author.INVALID),
                      ('handler_internal',author.INTERNAL),('handler_unsupported',author.UNSUPPORTED)):
        totals[name] += int(expected['status'] == code)
    for name,code in (('published_success',0),('published_efault',author.FAULT),('published_einval',author.INVALID)):
        totals[name] += int(expected['published_rax'] == code)
    totals['root_reuses'] += int(iteration > 0)*3



def run(native_report, output):
    output = Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    (output/'roots').mkdir()
    rows = cases()
    total = sum(row['repeat'] for row in rows)
    result = dict(schema=SCHEMA,status='STARTED',output=str(output),native_subject_entry_calls=None,
        cases=len(rows),planned_entries=total,**scope())
    counters = dict(attempts=0,returned=0,verified=0,
        by_operation={op: dict(attempts=0,returned=0,verified=0) for op in OPS})
    write_json(output/'report.json',result)
    write_json(output/'counters.json',counters)
    (output/'journal.jsonl').write_bytes(b'')
    (output/'observations.jsonl').write_bytes(b'')
    try:
        result['admission_controls'] = admission_controls()
        original = Path(native_report).resolve()
        original_bytes = original.read_bytes()
        production = native.verify(json.loads(original_bytes))
        assert original.read_bytes() == original_bytes
        (output/'native-report.original.json').write_bytes(original_bytes)
        result.update(native_report=identity(original),
            saved_native_report=identity(output/'native-report.original.json'),
            source_inputs=production['source_inputs'])
        signature = sha(json.dumps(result['source_inputs'],sort_keys=True,separators=(',',':')).encode())
        result['source_manifest_sha256'] = signature
        graphs = build_host_graphs(output,production)
        verify_host_graphs(graphs,production)
        result['host_graphs'] = graphs
        write_json(output/'report.json',result)
        libraries = {op: load_library(row) for op,row in graphs.items()}
        result['loaded'] = {op: value[2] for op,value in libraries.items()}
        write_json(output/'report.json',result)
        observed, totals = [], collections.Counter()
        for case_index,case in enumerate(rows):
            roots = [RootBuffer(case[name],alignment,guard)
                for name,alignment,guard in zip(('raw','owners','context'),ALIGNMENTS,GUARDS,strict=True)]
            metadata = [root.meta for root in roots]
            admit_allocations(metadata)
            payloads = [case['raw'],case['owners'],case['context']]
            operation = case['operation']
            library,function,loaded,text = libraries[operation]
            for iteration in range(case['repeat']):
                index = len(observed)
                assert [root.payload() for root in roots] == payloads
                expected = model(*payloads,operation)
                wanted = [expected['raw'],expected['owners'],expected['context']]
                transition_checks(payloads,wanted,expected,operation)
                native.check_inputs(result['source_inputs'])
                check_loaded(loaded,text)
                admit_allocations(metadata)
                before = [store_blob(output,root.full()) for root in roots]
                common = dict(index=index,case=case_index,iteration=iteration,name=case['name'],
                    operation=operation,source_manifest_sha256=signature,loaded_text_sha256=loaded['text_sha256'])
                counters['attempts'] += 1
                counters['by_operation'][operation]['attempts'] += 1
                journal(output,dict(common,phase='ATTEMPT',allocations=metadata,before=before))
                write_json(output/'counters.json',counters)
                returned = function(*[arg for root in roots for arg in (root.address,root.length)])
                counters['returned'] += 1
                counters['by_operation'][operation]['returned'] += 1
                write_json(output/'counters.json',counters)
                after = [store_blob(output,root.full()) for root in roots]
                journal(output,dict(common,phase='RETURN',returned=returned,after=after))
                assert returned == expected['status'], (case['name'],returned,expected['status'])
                actual = [root.payload() for root in roots]
                assert actual == wanted, (case['name'],'whole root/guard mismatch')
                transition_checks(payloads,actual,expected,operation)
                native.check_inputs(result['source_inputs'])
                check_loaded(loaded,text)
                observation = dict(common,returned=returned,published_rax=expected['published_rax'],
                    roots=[dict(allocation=meta,before=left,after=right)
                        for meta,left,right in zip(metadata,before,after,strict=True)])
                with (output/'observations.jsonl').open('ab') as stream:
                    stream.write((json.dumps(observation,sort_keys=True)+'\n').encode())
                    stream.flush()
                    import os
                    os.fsync(stream.fileno())
                observed.append(observation)
                counters['verified'] += 1
                counters['by_operation'][operation]['verified'] += 1
                journal(output,dict(common,phase='VERIFIED',
                    observation_sha256=sha(json.dumps(observation,sort_keys=True).encode())))
                write_json(output/'counters.json',counters)
                accumulate(totals,expected,operation,iteration,metadata)
                payloads = wanted
        assert len(observed) == counters['attempts'] == counters['returned'] == counters['verified'] == total
        native.verify(production)
        verify_host_graphs(graphs,production)
        for library,function,loaded,text in libraries.values():
            check_loaded(loaded,text)
        result.update(status='PASS',native_subject_entry_calls=total,counters=counters,totals=dict(totals),
            simulated_terminal_native_entries=totals['terminal_double_entries'],
            source_manifest_checks=2*total,loaded_text_checks=2*total,
            original_caller_object_byte_identical=True,saved_readback='required separately',
            all_artifacts=native.artifacts(output))
        write_json(output/'report.json',result)
        verify_saved(output/'report.json')
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),counters=counters,
            native_subject_entry_calls=counters['returned'],verified_entries=counters['verified'])
        write_json(output/'report.json',result)
        raise
    return result


def verify_saved(path):
    path = Path(path).resolve()
    output = path.parent
    result = json.loads(path.read_bytes())
    assert result['schema'] == SCHEMA and result['status'] == 'PASS'
    assert result['output'] == str(output)
    assert result['all_artifacts'] == native.artifacts(output)
    assert identity(result['native_report']['path']) == result['native_report']
    assert identity(result['saved_native_report']['path']) == result['saved_native_report']
    original = Path(result['native_report']['path']).read_bytes()
    assert original == (output/'native-report.original.json').read_bytes()
    production = native.verify(json.loads(original))
    assert result['source_inputs'] == production['source_inputs']
    native.check_inputs(result['source_inputs'])
    signature = sha(json.dumps(result['source_inputs'],sort_keys=True,separators=(',',':')).encode())
    assert signature == result['source_manifest_sha256']
    assert result['admission_controls'] == admission_controls()
    verify_host_graphs(result['host_graphs'],production)
    assert set(result['loaded']) == set(OPS)
    for operation,loaded in result['loaded'].items():
        assert loaded['library'] == result['host_graphs'][operation]['library']
        parsed = native.elf(Path(loaded['library']['path']).read_bytes())
        text = parsed['sections']['.text']
        assert loaded['text_bytes'] == text['size'] and loaded['text_sha256'] == sha(text['data'])
        assert loaded['text_address'] == loaded['load_base']+text['address']
        assert loaded['all_export_addresses'] == {
            name: loaded['load_base']+parsed['symbols'][name]['value'] for name in native.EXPORTS}
        assert loaded['function_address'] == loaded['all_export_addresses'][author.EXPORT]
    observations = [json.loads(line) for line in (output/'observations.jsonl').read_text().splitlines()]
    events = [json.loads(line) for line in (output/'journal.jsonl').read_text().splitlines()]
    current = cases()
    total = sum(row['repeat'] for row in current)
    index, totals = 0, collections.Counter()
    by_operation = {op: dict(attempts=0,returned=0,verified=0) for op in OPS}
    assert result['cases'] == len(current)
    for case_index,case in enumerate(current):
        payloads, previous = [case['raw'],case['owners'],case['context']], None
        for iteration in range(case['repeat']):
            row = observations[index]
            operation = case['operation']
            expected = model(*payloads,operation)
            common = dict(index=index,case=case_index,iteration=iteration,name=case['name'],
                operation=operation,source_manifest_sha256=signature,
                loaded_text_sha256=result['loaded'][operation]['text_sha256'])
            for key,value in common.items():
                assert row[key] == value
            assert row['returned'] == expected['status'] and row['published_rax'] == expected['published_rax']
            wanted = [expected['raw'],expected['owners'],expected['context']]
            transition_checks(payloads,wanted,expected,operation)
            metadata = [root['allocation'] for root in row['roots']]
            admit_allocations(metadata)
            for root,left,right in zip(row['roots'],payloads,wanted,strict=True):
                meta = root['allocation']
                offset,length,size = meta['offset'],meta['bytes'],meta['allocation_bytes']
                assert length == len(left) == len(right)
                before = read_blob(output,root['before'])
                after = read_blob(output,root['after'])
                assert len(before) == len(after) == size
                prefix = bytes([meta['guard']])*offset
                suffix = bytes([meta['guard']])*(size-offset-length)
                assert before == prefix+left+suffix and after == prefix+right+suffix
            if previous is not None:
                assert metadata == [root['allocation'] for root in previous['roots']]
                assert [root['before'] for root in row['roots']] == [root['after'] for root in previous['roots']]
            attempt,returned,verified = events[3*index:3*index+3]
            assert attempt == dict(common,phase='ATTEMPT',allocations=metadata,
                before=[root['before'] for root in row['roots']])
            assert returned == dict(common,phase='RETURN',returned=row['returned'],
                after=[root['after'] for root in row['roots']])
            assert verified == dict(common,phase='VERIFIED',
                observation_sha256=sha(json.dumps(row,sort_keys=True).encode()))
            for phase in by_operation[operation]:
                by_operation[operation][phase] += 1
            accumulate(totals,expected,operation,iteration,metadata)
            payloads, previous = wanted, row
            index += 1
    assert index == len(observations) == total and len(events) == 3*total
    counters = dict(attempts=total,returned=total,verified=total,by_operation=by_operation)
    assert result['counters'] == json.loads((output/'counters.json').read_bytes()) == counters
    assert result['totals'] == dict(totals)
    assert result['native_subject_entry_calls'] == result['planned_entries'] == total
    assert result['simulated_terminal_native_entries'] == totals['terminal_double_entries']
    assert result['source_manifest_checks'] == result['loaded_text_checks'] == 2*total
    assert result['original_caller_object_byte_identical'] is True
    assert result['stack_profile'] == production['stack_profile'] == native.STACK_PROFILE
    assert production['standalone_65536_status'] == 'HOLD'
    for key,expected in scope().items():
        assert result[key] == expected, key
    return dict(status='PASS_SAVED_READBACK',verified_original_subject_entries=total,
        native_entries_added=0,privileged_calls_added=0,guest_executions_added=0,
        **scope())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--verify-only',type=Path)
    parser.add_argument('--model-only',action='store_true')
    args = parser.parse_args()
    if args.model_only:
        rows, counts = cases(), collections.Counter()
        for row in rows:
            payloads = [row['raw'],row['owners'],row['context']]
            for iteration in range(row['repeat']):
                predicted = model(*payloads,row['operation'])
                wanted = [predicted['raw'],predicted['owners'],predicted['context']]
                transition_checks(payloads,wanted,predicted,row['operation'])
                payloads = wanted
                counts['entries'] += 1
                counts['terminal_double_routes'] += predicted['terminal_double_entries']
                counts['values_double_routes'] += predicted['values_double_entries']
                counts[row['operation']] += 1
                counts['handled'] += int(predicted['status'] == 0)
                counts['published_success'] += int(predicted['published_rax'] == 0)
                counts['published_efault'] += int(predicted['published_rax'] == author.FAULT)
                counts['published_einval'] += int(predicted['published_rax'] == author.INVALID)
        result = dict(status='PURE_MODEL',cases=len(rows),counts=dict(counts),
            admission_controls=admission_controls(),native_subject_entry_calls=0)
    elif args.verify_only:
        assert args.native_report is args.output is None
        result = verify_saved(args.verify_only)
    else:
        assert args.native_report and args.output
        result = run(args.native_report,args.output)
    keys = ('status','cases','counts','admission_controls','native_subject_entry_calls',
        'simulated_terminal_native_entries','verified_original_subject_entries','native_entries_added',
        'privileged_calls_added','guest_executions_added','stack_profile','standalone_65536_status',
        'standalone_65536_qualified','integrated_caller_stack_proved','real_production_memory_copy')
    print(json.dumps({key:result[key] for key in keys if key in result},sort_keys=True))


if __name__ == '__main__':
    main()


