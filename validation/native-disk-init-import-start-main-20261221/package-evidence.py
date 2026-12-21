import json,pathlib,hashlib,tarfile,os
root=pathlib.Path('/home/qq/heptakernel-a94-import-start-20261221-final')
base=root/'build/import-start-main-20261221'
n=json.loads((base/'native/report.json').read_bytes()); h=json.loads((base/'host/report.json').read_bytes())
print(json.dumps({'native_keys':list(n),'host_keys':list(h),'native_inputs':len(n['source_inputs']),'host_source_keys':{k:len(v) if isinstance(v,(dict,list)) else None for k,v in h.items() if 'source' in k or 'input' in k},'bytes':sum(p.stat().st_size for p in base.rglob('*') if p.is_file()),'files':sum(1 for p in base.rglob('*') if p.is_file()),'stack':n['stack'],'host_counts':{k:v for k,v in h.items() if k in ('status','actual_component_attempts','actual_component_returns','guest_executions','runtime_qualified','complete_readback')}}),flush=True)
sources={}
for report in (n,h):
 for k in ('source_inputs','inputs'):
  if isinstance(report.get(k),dict):
   for name,row in report[k].items():
    if not isinstance(row,dict) or 'sha256' not in row: continue
    p=root/name
    if p.is_file():
     raw=p.read_bytes(); assert hashlib.sha256(raw).hexdigest()==row['sha256'],name
     if name in sources: assert sources[name]['sha256']==row['sha256']
     sources[name]={'sha256':row['sha256'],'bytes':len(raw)}
for name in ['docs/native-disk-init-import-start.md','tools/disk_init_import_start.mk']:
 p=root/name; raw=p.read_bytes(); sources[name]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
out=root/'build/import-start-final-qualification.tar.xz'
assert not out.exists()
with tarfile.open(out,'x:xz',preset=6) as tf:
 tf.add(base,arcname='qualification',recursive=True)
 for name in sorted(sources): tf.add(root/name,arcname='consumer-source/'+name,recursive=False)
 origin=pathlib.Path(n['compact_release_source']['origin']['source_root'])
 for name in sorted({*n['compact_release_source']['origin']['source_inputs'],'compatibility/hia-compact/toolchain-lock.json'}):
  tf.add(origin/name,arcname='release-origin-source/'+name,recursive=False)
raw=out.read_bytes()
receipt={'schema':'heptakernel.import-start-evidence-package.v1','path':str(out),'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),'consumer_root':str(root),'qualification_output':str(base),'base_commit':'ba1e508cefbb831e3c1c736af154e9bc4e0890d7','consumer_sources':sources,'native_source_inputs':len(n['source_inputs']),'release_source_commit':n['compact_release_source']['origin']['release_source_commit']}
(root/'build/import-start-final-package.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
print(json.dumps({'package':str(out),'bytes':len(raw),'sha256':receipt['sha256'],'consumer_sources':len(sources)}),flush=True)
