#!/usr/bin/env python3
"""Read-only review of the four new wait4 sources and original provider ABI."""
import ast
import hashlib
import json
import re
from pathlib import Path

ROOT = Path('/workspace/scratch/284970d60e09')
SOURCE = ROOT / 'wait4-step121-delivery/source'
PROVIDERS = Path('/tmp/heptakernel-284970-wait4-step121/inputs')
OUT = ROOT / 'wait4-step121-peer'

def identity(path):
    raw = path.read_bytes()
    return dict(path=str(path.resolve()), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                git_blob=hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())

def body(text, name):
    return text.split('fn ' + name + '(', 1)[1].split('\nend\n', 1)[0]

def blocks(function):
    matches = list(re.finditer(r'^block ([A-Za-z0-9_]+)\(', function, re.M))
    return {match.group(1): function[match.start():matches[i + 1].start() if i + 1 < len(matches) else len(function)]
            for i, match in enumerate(matches)}

def constants(text):
    return {name: json.loads(value)['value'] for name, value in
            re.findall(r'^  ([A-Za-z0-9_]+):(?:u64|usize) = const\(\) (\{[^\n]+\})$', text, re.M)}

hia_path = SOURCE / 'src/task_wait4_normal_step.hepta'
hia = hia_path.read_text()
contract = json.loads((SOURCE / 'compatibility/task-wait4-normal-step-abi.json').read_bytes())
author_path = SOURCE / 'tools/author_task_wait4_normal_step.py'
author_ast = ast.parse(author_path.read_bytes())
embedded = [ast.literal_eval(node.value) for node in author_ast.body if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == 'HIA_SOURCE' for target in node.targets)]
assert embedded == [hia]
assert identity(hia_path)['sha256'] == contract['source_sha256']
assert contract['candidate_status'] == 'SOURCE_ONLY_NOT_COMPILED_NOT_EXECUTED'
assert contract['scope']['full_linux_acceptance'] == 'HOLD'
assert contract['exports'][0]['root_bytes'] == [64, 128, 640]
assert len(re.findall(r'^fn ', hia, re.M)) == 5
assert len(re.findall(r'^block ', hia, re.M)) == 20
assert hia.count('borrow.') == hia.count('loan.end(') == 9

tree_raw = json.loads((ROOT / 'publication118/tree-readback-original.json').read_bytes())
tree = json.loads(tree_raw['original_content'])
assert tree['sha'] == 'e7deb31700e358c486ec00906efeb7507cf20d4d' and not tree['truncated']
entries = {row['path']: row for row in tree['tree']}
provider_rows = []
for provider in contract['providers']:
    for path_key, identity_key in [('source', 'source_identity'), ('abi', 'abi_identity')]:
        path = provider[path_key]
        row = identity(PROVIDERS / path)
        assert {key: row[key] for key in ('bytes', 'sha256', 'git_blob')} == provider[identity_key]
        assert entries[path]['sha'] == row['git_blob'] and entries[path]['mode'] == '100644'
        provider_rows.append(row)
owner = json.loads((PROVIDERS / 'compatibility/task-terminal-wait-abi.json').read_bytes())
planner = json.loads((PROVIDERS / 'compatibility/task-wait4-plan-abi.json').read_bytes())
assert owner['plan']['bytes'] == 288 and owner['wait_reply']['bytes'] == 32
assert owner['plan']['tail_words'] == ['consume_event', 'return_result_present', 'wait_status_present', 'reserved_0']
assert owner['wait_reply']['words'] == ['disposition', 'linux_result', 'wait_status', 'wait_status_present']
assert owner['ledger']['bytes'] == 128

top = blocks(body(hia, 'native_task_wait4_normal_step'))
assert set(top) == {'start', 'plan', 'stage', 'consume', 'commit', 'refused', 'invalid'}
start = top['start']
assert constants(start) == {'start_raw_wanted': 64, 'start_live_wanted': 128, 'start_work_wanted': 640}
assert all(op not in start for op in ('buffer.load', 'buffer.store', 'borrow.', ' = call('))
assert 'branch start_shapes_ok plan(start_raw,start_live,start_work) invalid()' in start

p = top['plan']
assert 'plan_status:u64 = call(plan_raw,plan_current,plan_workspace) {"function":"native_task_wait4_plan"}' in p
assert constants(p) == {'plan_live_at': 0, 'plan_live_bytes': 128, 'plan_workspace_at': 256, 'plan_workspace_bytes': 352, 'plan_zero': 0}
assert p.index('loan.end(plan_current)') < p.index('compare.eq(plan_status,plan_zero)')
assert 'branch plan_ok stage(plan_live,plan_work) refused(plan_status)' in p and 'int.cast' not in p

s = top['stage']
assert constants(s) == {'stage_original_at': 0, 'stage_original_bytes': 128, 'stage_private_at': 128, 'stage_private_bytes': 128}
assert 'call(stage_original,stage_private) {"function":"w4s_copy"}' in s
assert s.index('loan.end(stage_original)') < s.index('jump consume(stage_live,stage_work)')
c = top['consume']
assert constants(c) == {'consume_plan_at': 320, 'consume_plan_bytes': 288, 'consume_private_at': 128, 'consume_private_bytes': 128, 'consume_reply_at': 608, 'consume_reply_bytes': 32, 'consume_zero': 0}
assert 'consume_status:u64 = call(consume_plan,consume_private,consume_reply) {"function":"native_task_wait_consume"}' in c
assert c.index('loan.end(consume_plan)') < c.index('compare.eq(consume_status,consume_zero)')
assert 'branch consume_ok commit(consume_live,consume_work) refused(consume_status)' in c and 'int.cast' not in c
assert 'ret(refused_status)' in top['refused'] and 'call(' not in top['refused']
assert 'call(commit_live,commit_work) {"function":"w4s_publish"}' in top['commit']
assert constants(top['invalid'])['invalid_status'] == (1 << 64) - 22

publish = body(hia, 'w4s_publish')
pub_constants = constants(publish)
assert pub_constants['read_at'] == 128 and pub_constants['read_bytes'] == 512
original_offsets = dict(disposition=608, linux_result=616, wait_status=624, status_present=632,
                        return_present=320 + 264, consumed=320 + 256, epoch_after=128 + 16,
                        original_event_epoch=128 + 96)
for name, absolute in original_offsets.items():
    assert pub_constants[name + '_at'] == absolute - 128
    assert 0 <= absolute - 128 <= 504
    assert f'{name}:u64 = call(private_read,{name}_at) {{"function":"w4s_read64"}}' in publish
assert 'normal_child_pid:u64 = select(is_normal,linux_result,zero)' in publish
assert 'event_epoch:u64 = select(is_normal,original_event_epoch,zero)' in publish
assert pub_constants['normal_disposition'] == 3
assert pub_constants['public_ready'].to_bytes(8, 'little') == b'HIAW4S01'
assert 'branch ' not in publish and 'jump ' not in publish
payload = {8:'version',16:'public_bytes',24:'disposition',32:'return_present',40:'linux_result',
           48:'status_present',56:'wait_status',64:'normal_child_pid',72:'consumed',80:'epoch_after',
           88:'event_epoch',96:'zero',104:'zero',112:'zero',120:'zero'}
for offset, name in payload.items():
    assert pub_constants[f'public_{offset}_at'] == offset
    assert f'call(start_work,public_{offset}_at,{name}) {{"function":"w4s_write64"}}' in publish
assert publish.index('loan.end(private_read)') < publish.index('public_8_written:')
assert publish.index('public_120_written:') < publish.index('publish_ledger_copied:') < publish.index('public_ready_written:') < publish.index('ret(done)')
assert 'call(publish_ledger,start_live) {"function":"w4s_copy"}' in publish
assert pub_constants['publish_ledger_at'] == pub_constants['publish_ledger_bytes'] == 128

report = dict(schema='heptakernel.wait4-step121-independent-source-review.v1', status='SOURCE_REVIEW_PASS',
    sources={str(p.relative_to(SOURCE)):identity(p) for p in sorted(SOURCE.rglob('*')) if p.is_file()},
    original_provider_identities=provider_rows, author_literal_equal=True, functions=5, blocks=20,
    borrows=9, loan_endings=9, full_u64_return_gates=2, public_fields_bound_to_original_provider_offsets=True,
    actual_provider_source_and_ABI_bytes_unchanged=True,
    publication_order=['public_payload_8_to_127','live_ledger_128','READY_0_to_7'],
    preservation_scope='Ordinary normal nonzero returns, complete disjoint buffers and exclusive serialized ownership',
    source_graph_expectation=dict(objects=3,records=10,external_relocations=3,exports=7,metadata_bytes=3296,measured=False),
    remaining_source_blockers=[], required_next=['fresh native build','complete text and stack checks','actual host and saved observations'],
    reviewer_execution=dict(project_imports=0,HIA_compilers=0,C_compilers=0,native_entries=0,model_campaign_reexecutions=0),
    full_linux_acceptance='HOLD')
(OUT / 'independent-source-review.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],source_files=len(report['sources']),remaining_source_blockers=[])))
