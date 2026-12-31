#!/usr/bin/env python3
"""Read all retained CI bytes without loading a generated subject."""
import hashlib, io, json, stat, sys, tarfile, zipfile
from pathlib import Path, PurePosixPath

HEAD = 'd4afbf9225c4c2f9cb23eec065ff97c74901083b'
ZIP_SHA = 'f6c2a7cd683d36017c91ac492044739f244174595538dc85c062fe1e2f483eae'
OLD_SHA = '50a4a475e550bfb7ecb507e384c7dcd3b88b9902a88f85158fa8191cc9175a04'

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def check(raw, row):
    assert len(raw) == row['bytes'] and sha(raw) == row['sha256']

def canonical(name):
    p = PurePosixPath(name)
    assert name and str(p) == name and not p.is_absolute() and '..' not in p.parts

def main(archive, output):
    output.mkdir(parents=True, exist_ok=False)
    raw = archive.read_bytes()
    assert len(raw) == 5462513 and sha(raw) == ZIP_SHA
    payload, modes = {}, {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        assert len(z.namelist()) == len(set(z.namelist())) == 692
        for item in z.infolist():
            canonical(item.filename)
            assert not item.is_dir() and stat.S_ISREG(item.external_attr >> 16)
            payload[item.filename] = z.read(item)
            modes[item.filename] = stat.S_IMODE(item.external_attr >> 16)
    assert sum(map(len, payload.values())) == 23583923
    parsed = lambda name: json.loads(payload[name])
    context = parsed('context.json')
    assert context['source_commit'] == HEAD and context['run_id'] == '52935993183'
    assert not context['default_stack_modified'] and not context['whole_combined_prepare_graph_qualified']
    sources = context['source_inputs']
    assert len(sources) == 14
    for name, row in sources.items():
        canonical(name)
        data = payload['sources/' + name]
        check(data, row)
        assert modes['sources/' + name] == row['mode']
        assert hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() == row['git_blob_sha1']
    commands = parsed('source-git-commands.json')
    assert len(commands) == 15 and payload['source-git-0.stdout'] == (HEAD + '\n').encode()
    for i, row in enumerate(commands):
        assert row['exit'] == 0
        assert row['argv'][1:5] == ['-c','safe.directory=/__w/HeptaKernel/HeptaKernel','-C','/__w/HeptaKernel/HeptaKernel']
        for stream in ('stdout', 'stderr'):
            check(payload[f'source-git-{i}.{stream}'], row[stream])
        assert not payload[f'source-git-{i}.stderr']
        if i:
            name = row['argv'][-1].removeprefix('HEAD:')
            assert name in sources and payload[f'source-git-{i}.stdout'] == payload['sources/' + name]
    old_prefix = 'sources/validation/exec-path-static-link-v1-20261230/'
    old_raw = payload[old_prefix + 'original-evidence.tar.xz']
    assert len(old_raw) == 659580 and sha(old_raw) == OLD_SHA
    old_index = parsed(old_prefix + 'original-evidence.index.json')
    check(old_raw, old_index['archive'])
    assert len(old_index['files']) == old_index['members'] == 609
    old_seen = set()
    with tarfile.open(fileobj=io.BytesIO(old_raw), mode='r:xz') as t:
        for member in t:
            canonical(member.name)
            assert member.isfile() and member.name not in old_seen
            old_seen.add(member.name)
            data = t.extractfile(member).read()
            row = old_index['files'][member.name]
            check(data, row)
            assert member.mode == row['mode'] == modes['original/' + member.name]
            assert payload['original/' + member.name] == data
    assert old_seen == set(old_index['files'])
    assert set(n[9:] for n in payload if n.startswith('original/')) == old_seen
    restoration = parsed('restoration.json')
    assert restoration['status'] == 'PASS' and restoration['every_member_bytes_and_mode_rechecked']
    assert restoration['members'] == 609 and restoration['payload_bytes'] == 13366982
    assert restoration['archive_sha256'] == OLD_SHA
    author = parsed('author.stdout')
    assert author['status'] == 'SOURCE_REPLAY_PASS' and author['functions'] == 20 and author['retained_functions'] == 19
    assert payload['author.exitcode'] == payload['prepare-source.exitcode'] == b'0\n'
    assert not payload['author.stderr']
    source = parsed('prepare-source.json')
    assert source['status'] == 'SOURCE_DATA_FLOW_PASS' and source['errors'] == source['failures'] == 0
    assert source['tests_run'] == 9 and source['behavioral_cases'] == len(source['cases']) == 35
    assert all(c['active_loans_after_return'] == 0 and c['raw_unchanged'] and c['context_unchanged'] for c in source['cases'])
    assert source['combined_graph_stack_bound'] == 'NOT_EXECUTED' and not source['runtime_qualified']
    static = parsed('original/static-result/report.json')
    assert static['status'] == 'STATIC_LINKED' and static['compiler_invocations'] == 10
    measurements = []
    for candidate, status, code in ((65536,'MARGIN_INSUFFICIENT',1),(131072,'STATIC_STACK_PASS',0)):
        prefix = f'stack-{candidate}/'
        report = parsed(prefix + 'report.json')
        assert report['status'] == status and report['candidate_bytes'] == candidate
        assert payload[f'stack-{candidate}.exitcode'] == f'{code}\n'.encode()
        assert report['complete_input_readback'] and report['complete_native_instruction_coverage']
        assert not report['runtime_qualified'] and not report['default_runtime_adopted']
        for key in ('compiler_invocations','generated_library_loads','subject_calls','physical_copy_executions','guest_executions','unknown_instructions','unknown_stack_mutations','recursive_calls','indirect_calls','inconsistent_stack_merges'):
            assert report[key] == 0, key
        assert not report['blocked_operations'] and len(report['decoder_invocations']) == 1
        assert report['decoder_exit_code'] == 0 and not payload[prefix + 'objdump.stderr.txt']
        for name, row in report['artifacts'].items():
            check(payload[prefix + name], row)
            assert modes[prefix + name] == row['mode']
        assert set(n[len(prefix):] for n in payload if n.startswith(prefix)) == set(report['artifacts']) | {'report.json'}
        readback = report['input_readback']
        assert readback['source_count'] == 265 and readback['artifact_count'] == len(readback['artifacts']) == 323
        for name, row in readback['artifacts'].items():
            check(payload['original/static-result/' + name], row)
        assert report['entry_bound_bytes'] == 30600 and report['external_entry_return_bytes'] == 8
        assert report['maximum_invocation_bytes'] == 30608
        policy = report['margin_policy']
        assert policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096
        assert report['required_stack_bytes'] == 3 * 30608 + 4096 == 95920
        assert report['candidate_margin_deficit_bytes'] == max(0,95920 - candidate)
        assert report['linked_text_bytes'] == 245293 and report['decoded_instructions'] == 37700
        assert report['reachable_instructions'] == 37696 and report['linker_padding_instructions'] == 4
        assert report['reachable_functions'] == 103 and report['direct_call_sites'] == 696
        assert len(report['synchronous_trap_sites']) == 147
        assert sha(payload[prefix + 'linked-text.bin']) == report['linked_text_sha256']
        measurements.append({k:report[k] for k in ('candidate_bytes','status','entry_bound_bytes','maximum_invocation_bytes','required_stack_bytes','candidate_margin_deficit_bytes','linked_text_sha256')})
    selected = {n:data for n,data in payload.items() if not n.startswith('original/')}
    assert len(selected) == 83
    compact = output / 'original-ci-evidence.tar.xz'
    with tarfile.open(compact,'w:xz',preset=6) as t:
        for name,data in sorted(selected.items()):
            item = tarfile.TarInfo(name)
            item.size,item.mode,item.mtime = len(data),modes[name],0
            t.addfile(item,io.BytesIO(data))
    with tarfile.open(compact,'r:xz') as t:
        observed = set()
        for item in t:
            observed.add(item.name)
            assert t.extractfile(item).read() == selected[item.name] and item.mode == modes[item.name]
        assert observed == set(selected)
    index = dict(schema='heptakernel.exec-path-source-static-ci-archive.v1',
        archive=dict(bytes=compact.stat().st_size,sha256=sha(compact.read_bytes())),
        members=len(selected),files={n:dict(bytes=len(b),sha256=sha(b),mode=modes[n]) for n,b in selected.items()},
        inherited_original_archive=dict(members=609,bytes=659580,sha256=OLD_SHA,
            embedded_path=old_prefix+'original-evidence.tar.xz'))
    result = dict(schema='heptakernel.exec-path-source-static-ci-readback.v1',status='PASS',
        source_commit=HEAD,workflow_run=52935993183,artifact_id=18318360890,
        original_zip=dict(bytes=len(raw),sha256=ZIP_SHA,members=len(payload),
            payload_bytes=sum(map(len,payload.values()))),
        current_source_files=len(sources),original_archive_members=609,
        original_bytes_and_modes_rechecked=True,source_groups=9,modeled_behavioral_cases=35,
        static_source_inputs=265,static_artifacts=323,decoded_instructions=37700,
        reachable_instructions=37696,reachable_functions=103,direct_call_sites=696,
        synchronous_trap_sites=147,measurements=measurements,compact_archive=index['archive'],
        compact_members=83,new_hia_compiler_invocations=0,new_native_subject_calls=0,
        new_guest_executions=0,combined_eighteen_object_result=False,default_stack_modified=False,
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    for name,value in (('original-ci-evidence.index.json',index),('readback.json',result)):
        (output/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result,indent=2,sort_keys=True))

if __name__ == '__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
