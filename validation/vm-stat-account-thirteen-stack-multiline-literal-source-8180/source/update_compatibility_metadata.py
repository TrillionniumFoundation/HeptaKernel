#!/usr/bin/env python3
"""JSON/byte-only metadata update for the one original-literal compatibility fix."""
from pathlib import Path
import copy
import hashlib
import json

ROOT = Path('/tmp/heptakernel-8180-thirteen-stack-binding/source')
BASE = Path('/tmp/heptakernel-8180-vm-linked99-recovery/source-blobs')
def identity(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
            'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
def encode(value): return (json.dumps(value,indent=2)+'\n').encode()
old = identity((BASE/'da3398cc2c4fc0a74a28f76dcdd9a573fb247f9a').read_bytes())
new = identity((ROOT/'restore_vm_stat_account_thirteen_stack_inputs.py.in').read_bytes())
assert old['bytes']-new['bytes'] == 19
receipts = []
for label,sha,name in [
    ('catalog','ed11ef2c8583e2432a75b4b9b01a2b3eb140d882','source-catalog.json'),
    ('layout','37d16ae0d730d40a157b46ce5be40a0a846a82a8','output-layout.json')]:
    raw = (BASE/sha).read_bytes(); original = json.loads(raw); value = copy.deepcopy(original)
    assert identity(raw)['git_blob'] == sha and encode(original) == raw
    changes=[]
    def walk(node,parts):
        if type(node) is dict:
            if node.get('git_blob') == old['git_blob']:
                assert all(node[k] == old[k] for k in old)
                previous=copy.deepcopy(node)
                node.update(new)
                changes.append({'path':parts,'before':previous,'after':copy.deepcopy(node)})
            else:
                for key,item in node.items(): walk(item,parts+[key])
        elif type(node) is list:
            for index,item in enumerate(node): walk(item,parts+[index])
    walk(value,[])
    assert len(changes) == (2 if label=='catalog' else 4)
    if label == 'layout':
        fields = {
            'known_role_payload_lower_bound_bytes':sum(r['identity']['bytes'] for r in value['physical_roles'] if r['identity'] is not None),
            'known_checkout_and_own_source_payload_bytes':original['known_checkout_and_own_source_payload_bytes']-19,
            'unused_after_known_lower_bound_only':original['unused_after_known_lower_bound_only']+38,
        }
        assert fields['known_role_payload_lower_bound_bytes'] == original['known_role_payload_lower_bound_bytes']-38
        for key,replacement in fields.items():
            changes.append({'path':[key],'before':value[key],'after':replacement});value[key]=replacement
        assert len(value['physical_roles']) == 271 and len(value['outer_raw_members']) == 48
        by_role={r['role']:r for r in value['physical_roles']}
        for row in value['outer_raw_members']:
            if row['path']=='inputs/tools/restore_vm_stat_account_thirteen_stack_inputs.py':
                assert row['identity']==by_role['collector:'+row['path']]['identity']==new
    modified=encode(value)
    reversed_value=copy.deepcopy(value)
    for change in reversed(changes):
        target=reversed_value
        for key in change['path'][:-1]: target=target[key]
        key=change['path'][-1]
        assert target[key]==change['after'];target[key]=change['before']
    assert encode(reversed_value)==raw
    (ROOT/name).write_bytes(modified)
    receipts.append({'kind':label,'baseline':identity(raw),'candidate':identity(modified),
        'path':name,'changes':changes,'complete_reverse_bytes_equal':True})
relation={'schema':'heptakernel.thirteen-stack-multiline-literal-metadata-delta.v1',
    'status':'SOURCE_ONLY_METADATA_IDENTITIES_SYNCHRONIZED',
    'original_source':old,'candidate_source':new,'files':receipts,
    'known_physical_lower_bound_bytes':13351382,'entire_physical_roles':271,
    'actual_budget_result':None,'original_gates_and_limits_unchanged':True,
    'original59ac_template_path_preserved':True,
    'candidate_execution':False}
(ROOT/'metadata-delta.json').write_bytes(encode(relation))
print(json.dumps({name:identity((ROOT/name).read_bytes()) for name in
    ['source-catalog.json','output-layout.json','metadata-delta.json']},indent=2))
