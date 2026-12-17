from pathlib import Path
import copy,json,hashlib
ROOT=Path('/home/qian-qi/heptakernel-284970-build')
source=ROOT/'runtime-audit96/original95'
out=ROOT/'runtime-audit96/inputs'
out.mkdir(parents=True,exist_ok=False)
old=json.loads((source/'structural-original-inventory.json').read_bytes())
assert old['linked_object_count']==len(old['object_paths'])==len(old['object_sha256'])==95
paths=[str((source/'raw-native-objects'/f'{index:03}.o').resolve()) for index in range(95)]
digests=[hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in paths]
assert digests==old['object_sha256']
mapping=dict(zip(old['object_paths'],paths,strict=True))
def remap(value):
 if isinstance(value,str):return mapping.get(value,value)
 if isinstance(value,list):return [remap(v) for v in value]
 if isinstance(value,dict):return {k:remap(v) for k,v in value.items()}
 return value
previous=remap(old)
for component in ('stop_start','activation_start'):
 part=previous[component]
 for row in [part['caller'],*part['terminals'].values()]:
  matches=[p for p,d in zip(paths,digests,strict=True) if d==row['object_sha256']]
  assert len(matches)==1;row['path']=matches[0]
part_path=ROOT/'paging96-audit/fresh-component/report.json'
part=json.loads(part_path.read_bytes());assert part['status']=='COMPILED'
assert part['caller']['object_sha256']==hashlib.sha256(Path(part['caller']['path']).read_bytes()).hexdigest()
assert part['caller']['path'] not in paths
for key,name in (('paging_reload','native_disk_init_cr3_reload'),('pic_mask','native_disk_init_pic_mask_all')):
 row=part['terminals'][name]
 matches=[p for p,d in zip(paths,digests,strict=True) if d==row['object_sha256']]
 assert len(matches)==1 and Path(matches[0]).read_bytes()==Path(row['path']).read_bytes()
 previous['standalone'][key]=dict(path=matches[0],object_sha256=row['object_sha256'])
previous.update(fixture_only=True,full_runtime_qualified=False)
before94=dict(previous,linked_object_count=94,object_paths=paths[:94],object_sha256=digests[:94])
built=dict(previous,linked_object_count=96,object_paths=paths+[part['caller']['path']],
 object_sha256=digests+[part['caller']['object_sha256']],paging_activate=part)
for name,value in (('structural-previous94.json',before94),('structural-previous95.json',previous),('structural-built96.json',built)):
 p=out/name;p.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n');assert json.loads(p.read_bytes())==value
report=dict(status='PASS',original_objects=96,original95_objects_unchanged=True,
 original95_inventory_sha256=hashlib.sha256((source/'structural-original-inventory.json').read_bytes()).hexdigest(),
 original95_git_archive_blob='1c07c818a01be334d2d366fb892b74b5c1cee9cc',
 fresh_component_report=dict(path=str(part_path),bytes=part_path.stat().st_size,sha256=hashlib.sha256(part_path.read_bytes()).hexdigest()),
 structural_runtime96=str(out/'structural-built96.json'),previous95=str(out/'structural-previous95.json'),
 previous94=str(out/'structural-previous94.json'),full_runtime_build_executed=False,native_executions=0,guest_executions=0)
(out/'input-map.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report,indent=2))
