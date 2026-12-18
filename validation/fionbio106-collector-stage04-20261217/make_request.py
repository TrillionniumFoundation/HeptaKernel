"""Prepare only; require the root-approved matrix request and /tmp decision."""
import argparse,ast,base64,copy,hashlib,json
from pathlib import Path
HERE=Path(__file__).resolve().parent;LOCAL=HERE.parent;OLD=LOCAL/'preparation02';AUDIT=LOCAL/'collector-prerequisite-review'
parser=argparse.ArgumentParser()
parser.add_argument('--matrix-request',type=Path,required=True)
parser.add_argument('--private-tmp-binding',choices=('yes','no'),required=True)
parser.add_argument('--retirement-receipt',type=Path,required=True)
args=parser.parse_args();private=args.private_tmp_binding=='yes'
retirement_raw=args.retirement_receipt.read_bytes();retirement=json.loads(retirement_raw)
assert retirement['future_original_launch_fenced'] is True
assert retirement['retirement_publication_confirmed'] is True
assert retirement['state']=='retired_unobserved'
assert retirement['historical_execution_outcome']=='unknown'
assert retirement['job_id']=='1a286f2eac5-774e-3f66'
assert retirement['request_digest']=='f1f75efa5285564feeeb98bf991714344707d1de625ac7468a335d7d5441cedf'
TASK='/data/heptakernel-284970-build/fionbio106-collectors-38c3e2fe-stage04'
D='/data/heptakernel-284970-build/native106-3d282b5fc6ba'
def blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def js(path):return json.loads(Path(path).read_bytes())
def save(name,value):
    with (HERE/name).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
old_request=js(OLD/'request.json');payload=json.loads(old_request['stdin']);config=payload['config']
old_task=config['task'];config['task']=TASK
config.update(python_invocation='/usr/bin/python3',private_tmp_binding=private,
    original_collector_task=old_task,
    history_idempotency_key='heptakernel-284970-native106-3d-original-nonblock-histories61-py3-v2',
    collector_idempotency_key='heptakernel-284970-native106-3d-saved-collection01-py3-v3',
    original_request_blobs={
        'matrix-request.original.json':'ce6a577e39454ac1a7990a700dcd952b4d917aa5',
        'history-request.original.json':'1c6f4b3bf9ba4c6708465fbef85fbd920369e7ae',
        'collect-request.original.json':'cd71aafdf055d51fb782722128eebf939a3ae28a'})
originals={name:(AUDIT/name).read_text() for name in ('matrix-request.original.json','history-request.original.json')}
originals['collect-request.original.json']=(OLD/'collect-request.json').read_text()
for name,raw in originals.items():assert blob(raw.encode())==config['original_request_blobs'][name]
def add_tmp(argv,path):return argv[:3]+['--bind',path,'/tmp']+argv[3:]
history=json.loads(originals['history-request.original.json']);index=history['args'].index('--')+1
assert history['args'][index]=='/usr/bin/python3.12';history['args'][index]=config['python_invocation']
history['idempotency_key']=config['history_idempotency_key']
if private:history['args']=add_tmp(history['args'],D+'/tmp')
def relocate(value):
    if isinstance(value,str):return value.replace(old_task,TASK)
    if isinstance(value,list):return [relocate(v) for v in value]
    if isinstance(value,dict):return {k:relocate(v) for k,v in value.items()}
    return value
collect=relocate(payload['collect_request']);index=collect['args'].index('--')+1
assert collect['args'][index]=='/usr/bin/python3.12';collect['args'][index]=config['python_invocation']
collect['idempotency_key']=config['collector_idempotency_key']
if private:collect['args']=add_tmp(collect['args'],TASK+'/tmp')
matrix_raw=args.matrix_request.read_bytes();matrix=json.loads(matrix_raw)
expected_matrix=json.loads(originals['matrix-request.original.json'])
expected_matrix['idempotency_key']=matrix['idempotency_key']
if private:expected_matrix['args']=add_tmp(expected_matrix['args'],D+'/tmp')
assert matrix==expected_matrix,'root matrix request has an unexpected change'
config['matrix_prepared_request_blob']=blob(matrix_raw)
payload.update(config=config,collect_request=collect,history_request=history,
    original_requests=originals,matrix_request_prepared=matrix_raw.decode())
for name in ('stage.py','collect.py','launch.py'):
    raw=(HERE/name).read_text();compile(ast.parse(raw),name,'exec');payload[name]=raw
request=dict(host='desktop',executable='/usr/bin/python3',args=['-I','-S','-B','-c',payload['launch.py']],
    idempotency_key='heptakernel-284970-fionbio106-external-collector-stage04-py3',
    timeout_seconds=600,cpu_quota_percent=100,memory_max_bytes=2147483648,nice=15,
    stdin=json.dumps(payload,separators=(',',':')))
assert len(request['stdin'].encode())<=1048576
for name,value in (('request.json',request),('config.json',config),('collect-request.json',collect),('history-request.json',history)):
    save(name,value)
(HERE/'matrix-request.prepared.json').write_bytes(matrix_raw)
summary=dict(schema='heptakernel.collector106-python-spelling-requests.v1',status='PREPARED_NOT_STARTED',
    task=TASK,python_invocation=config['python_invocation'],private_tmp_binding=private,
    original_frozen_source_unchanged=True,original_matrix_driver_unchanged=True,original_history_driver_unchanged=True,
    request_files={name:dict(bytes=len((HERE/name).read_bytes()),git_blob_sha1=blob((HERE/name).read_bytes()),
        sha256=hashlib.sha256((HERE/name).read_bytes()).hexdigest())
        for name in ('request.json','config.json','collect-request.json','history-request.json','matrix-request.prepared.json')},
    retired_predecessor=dict(job_id=retirement['job_id'],request_digest=retirement['request_digest'],
        future_original_launch_fenced=True,historical_execution_outcome='unknown',
        receipt_git_blob_sha1=blob(retirement_raw),fence_sha256=retirement['fence_sha256']),
    new_native_or_guest_or_history_or_collector_executions=0)
save('request-preparation.json',summary)
print(json.dumps(summary,sort_keys=True))
