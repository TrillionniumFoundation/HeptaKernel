from pathlib import Path
from collections import defaultdict
import hashlib,json
root=Path('/data/heptakernel-284970-build/verify99-original102-private-tmp').resolve()
summary=root/'summary.json'
raw=summary.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='c05bbf5ce26638cf0774473c9781b93ec7a84849ecbc1051608abf6859890744'
d=json.loads(raw)
groups={}
rows=[]
for name in d['failed_targets']:
    for command in d['target_results'][name]['commands']:
        if command['exit']==0: continue
        rec=command['stderr']
        p=Path(rec['path']).resolve()
        assert p.is_relative_to(root/'gate-campaign/targets')
        body=p.read_bytes()
        assert len(body)==rec['bytes'] and hashlib.sha256(body).hexdigest()==rec['sha256']
        text=body.decode('utf-8')
        lines=text.rstrip().splitlines()
        signature='\n'.join(lines[-4:])
        key=hashlib.sha256(signature.encode()).hexdigest()
        group=groups.setdefault(key,{'signature':signature,'targets':[],'example':dict(rec,text=text)})
        group['targets'].append(name)
        rows.append({'target':name,'exit':command['exit'],'stderr':rec,'group':key})
assert summary.read_bytes()==raw
print(json.dumps({'schema':'heptakernel.readonly-original-failure-log-diagnosis.v1','summary':{'path':str(summary),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},'publication_commit':d['publication_commit'],'status':d['status'],'matrix_exit':d['matrix_exit'],'passed_targets':d['passed_targets'],'failed_target_count':len(d['failed_targets']),'verified_failed_command_stderr_count':len(rows),'group_count':len(groups),'source_modified':False,'native_executions':0,'guest_executions':0,'groups':groups,'commands':rows},sort_keys=True),flush=True)
