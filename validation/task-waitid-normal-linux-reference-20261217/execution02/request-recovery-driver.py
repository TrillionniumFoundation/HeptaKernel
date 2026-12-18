import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parent
old_request=json.loads((ROOT/'blobs/reference01-request.raw').read_bytes())
old_packet=json.loads(old_request['stdin'])
review=json.loads((ROOT/'blobs/reference-enumeration-check.raw').read_bytes())
files=old_packet['files']
for row in files:
    if row['path']=='tests/test_task_waitid_normal_linux_reference.py':
        old="def verify_sources(rows):\n    assert set(rows)==set(source_paths())\n    for name,path in source_paths().items():"
        new="def verify_sources(rows):\n    current=source_paths()\n    assert set(rows)==set(current)\n    for name,path in current.items():"
        assert row['content'].count(old)==1
        row['content']=row['content'].replace(old,new)
        raw=row['content'].encode()
        row.update(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
        assert row['git_blob']=='6891b9625fc65f88340e8656d800c657a65adf27'
        assert row['sha256']=='da79b4125cf8fbe906f67481cd2d0e9b683a14d414ec0f10a4375afe94bad903'
for row in files:
    identity=next(x for x in review['source_files'] if x['path']==row['path'])
    assert all(row[k]==identity[k] for k in ('bytes','git_blob','sha256'))
    row['published_blob_unchanged']=identity['published_blob_unchanged']
    row['uploaded']=identity['uploaded']
packet104=dict(schema='heptakernel.waitid-normal-linux-reference-local-source-candidate.v1',
    source_commit=None,source_commit_status='UNPUBLISHED_LOCAL_CANDIDATE',
    published_base_commit='4266b301c6ba6cca1d7dabb622d88ea26d5e3e3e',
    published_base_tree='22b8441a30d0a19be627830fbdfd79ccb3a0ca44',
    component_commit=old_packet['component_commit'],component_tree=old_packet['component_tree'],
    component_leaf_git=old_packet['component_leaf_git'],additional_leaf_git={r['path']:r['git_blob'] for r in files},
    files=files,linux_files=old_packet['linux_files'],scope=review)
# The lost source packet was written with sorted keys, including nested rows.
packet=json.loads(json.dumps(packet104,sort_keys=True,indent=2)+'\n')
packet['schema']='heptakernel.waitid-normal-linux-published-source-execution.v1'
packet['source_commit']='76fa80e31ca04d70252a16e4bed831bb9a3bd861'
packet['source_tree']='4b1d50f707d5dbec910c290035652e3a0d422979'
packet['source_commit_status']='PUBLISHED_WITH_COMPLETE_TREE_AND_REF_READBACK'
packet['source_review_observations']=packet.pop('scope')
packet['scope']=dict(full_git_checkout=False,consumed_component_dependencies=190,
    component_dependencies_unchanged_in_published_tree=True,
    additional_sources_match_published_tree=True,
    source_enumeration_between_entries_not_cached=True,
    original_native_report_reused_read_only=True,original_component_source_reused_read_only=True,
    previous_execution_job='1a287c49e29-774e-46e8',previous_execution_terminal='failed',
    previous_partial_report_is_not_qualification=True,old_report_and_roots_rewritten=False,
    planned_new_linux_children=32,planned_new_linux_waitid_calls=256,
    planned_new_hia_comparison_entries=288,planned_new_HIA_compiler_invocations=0,
    planned_new_C_observer_compilations=1,guest_executions=0,
    runtime_qualified=False,default_waitid_qualified=False,full_linux_acceptance='HOLD')
driver=old_packet['driver']
assert driver.count('],2100)')==1
driver=driver.replace('],2100)','],5400)')
driver=driver.replace("schema='heptakernel.waitid-normal-linux-isolated-execution.v1'","schema='heptakernel.waitid-normal-linux-isolated-execution.v3'")
stage=old_request['args'][-1]
assert stage.count('/data/heptakernel-284970-build/waitid-normal-linux01-102')==1 and stage.count('3900')==2
stage=stage.replace('/data/heptakernel-284970-build/waitid-normal-linux01-102','/data/heptakernel-284970-build/waitid-normal-linux02-105').replace('3900','6900')
packet['driver']=driver
request=dict(old_request,idempotency_key='heptakernel-284970-waitid-normal-linux02-source76fa80e',timeout_seconds=7200,args=['-I','-S','-B','-c',stage],stdin=json.dumps(packet,separators=(',',':')))
values={'driver.py':driver,'stage.py':stage,'frozen-source-packet.json':json.dumps(packet,sort_keys=True,indent=2)+'\n','frozen-request.json':json.dumps(request,sort_keys=True,indent=2)+'\n'}
expected={'driver.py':(9050,'d78db07c278ea6a9f238cc4b2e5ce7ed2d0d2b56d09e0657c4499c9dba032d17'),
    'stage.py':(2222,'ef9501b76d90c8c2d38d24d00a0eecc2d05411fb7ff717c9ee0d41688e97f15d'),
    'frozen-source-packet.json':(429563,'a555af96990894896454f381772daf5831d537aaf1204a4790fc710b21571e5d'),
    'frozen-request.json':(431967,'10d488d98a1bbf67c5ec308bb2563908d269c6cd5aa3d04a2e26328730e67243')}
rows={name:dict(bytes=len(text.encode()),sha256=hashlib.sha256(text.encode()).hexdigest(),expected_bytes=expected[name][0],expected_sha256=expected[name][1]) for name,text in values.items()}
for row in rows.values():row['exact_pre_reset_identity_match']=(row['bytes'],row['sha256'])==(row['expected_bytes'],row['expected_sha256'])
print(json.dumps(rows,sort_keys=True,indent=2))
assert all(r['exact_pre_reset_identity_match'] for r in rows.values()),'Do not submit a reconstructed request unless all pre-reset frozen identities match'
OUT=ROOT.parent/'wait-family-100/linux-reference105';OUT.mkdir(parents=True,exist_ok=True)
for name,text in values.items():(OUT/name).write_text(text);assert (OUT/name).read_bytes()==text.encode()
receipt=dict(schema='heptakernel.waitid-normal-reference-request-recovery.v1',status='EXACT_PRE_RESET_REQUEST_RESTORED',method='immutable published old request plus exact published enumeration source delta and previously frozen execution fields',original_launch_state='UNKNOWN: two original same-key MCP timeouts before workspace reset',idempotency_key=request['idempotency_key'],native_runs_added=0,h_calls=0,files=rows,source_commit=packet['source_commit'])
(OUT/'recovery-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
