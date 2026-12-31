import hashlib,json,pathlib,re,stat,zipfile
root=pathlib.Path('/tmp/HeptaKernel-runtime107-boundaries-52914476603')
z=zipfile.ZipFile(root/'artifact.zip')
infos=z.infolist(); names=[i.filename for i in infos]
assert len(names)==len(set(names))
context=json.loads(z.read('context.json')); report=json.loads(z.read('report.json')); clock=json.loads(z.read('clock-preflight.stdout'))
expected={'ci-sources/'+n for n in context['source_inputs']}
present={n for n in names if n.startswith('ci-sources/')}
assert present<=expected
missing=sorted(expected-present)
assert missing==['ci-sources/.github/workflows/hia-production-kernel-entry-v3.yml','ci-sources/.github/workflows/hia-runtime107-boundary-checks-v1.yml','ci-sources/.github/workflows/hia-uname-runtime107-v1.yml']
for name in sorted(present):
 raw=z.read(name);row=context['source_inputs'][name[len('ci-sources/'):]]
 assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob_sha1']
for row in report['commands']:
 assert row['exit']==0
 for stream in ('stdout','stderr'):
  p=row[stream]['path'].rsplit('/',1)[-1];raw=z.read(p)
  assert len(raw)==row[stream]['bytes'] and hashlib.sha256(raw).hexdigest()==row[stream]['sha256']
 m=re.search(rb'Ran (\d+) tests? in ',z.read(row['stderr']['path'].rsplit('/',1)[-1]))
 assert m and int(m[1])==row['tests']
assert sum(r['tests'] for r in report['commands'])==100
assert report['status']=='PASS' and report['source_commit']==context['source_commit']=='5a9e4142fc1bcb401c9284b9515984d8c775afb1'
assert clock['status']=='CLOCK_DOMAIN_OBSERVED' and clock['full_provider_import_completed'] is True
assert z.read('clock-preflight.exitcode')==b'0\n' and z.read('clock-preflight.stderr')==b''
summary=dict(schema='heptakernel.runtime107-boundary-ci-readback.v1',run_id=52914476603,job_id=163819519960,source_commit=report['source_commit'],
 artifact=dict(id=18309992725,bytes=45579791,sha256='529d6d6603f58d996ebf728df1878503a10db9a7d2baea52d98fe9864662f937'),
 tests=100,suites=6,all_command_stream_hashes_rechecked=True,
 full_provider_import_completed=True,imported_local_sources=len(clock['imported_local_sources']),
 clock_domain=clock['clock_domain'],frozen_source_count=context['source_files'],
 archived_source_payloads_verified=len(present),missing_archived_workflow_sources=missing,
 boundary_execution_status='PASS',complete_source_transport_status='INCOMPLETE',
 new_guest_executions=0,whole_kernel_qualified=False,full_linux_acceptance='HOLD')
out=root/'selected';out.mkdir(exist_ok=False)
for name in names:
 if '/' not in name:
  (out/name).write_bytes(z.read(name))
(out/'readback.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps(summary,sort_keys=True))
