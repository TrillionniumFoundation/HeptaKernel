import gzip,hashlib,json,subprocess,sys,time
from pathlib import Path
p=json.load(sys.stdin);root=Path(p['root']);work=root.parent;start=time.monotonic()
def identity(path):
 path=Path(path).resolve();b=path.read_bytes();return dict(path=str(path),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
assert json.loads((work/'build-summary.json').read_bytes())['status']=='PASS'
fresh_path=work/'runtime-r1/report.json';old_path=Path(p['baseline'])
assert identity(old_path)['sha256']==p['baseline_sha256']
fresh=json.loads(fresh_path.read_bytes());old=json.loads(old_path.read_bytes())
assert fresh['native_linked_object_count']==old['native_linked_object_count']==101
rows=[]
for i,(a,b,ha,hb) in enumerate(zip(old['native']['object_paths'],fresh['native']['object_paths'],old['native']['object_sha256'],fresh['native']['object_sha256'],strict=True)):
 aa,bb=Path(a).read_bytes(),Path(b).read_bytes()
 assert hashlib.sha256(aa).hexdigest()==ha and hashlib.sha256(bb).hexdigest()==hb
 assert aa==bb,('different complete native object',i,a,b,ha,hb)
 rows.append(dict(index=i,baseline=identity(a),fresh=identity(b),complete_bytes_identical=True))
a=old['executable']['image'];b=fresh['executable']['image'];assert identity(a['path'])==a and identity(b['path'])==b
assert Path(a['path']).read_bytes()==Path(b['path']).read_bytes()
source_differences=[]
for name in sorted(set(old['source_inputs'])|set(fresh['source_inputs'])):
 a0=old['source_inputs'].get(name);b0=fresh['source_inputs'].get(name)
 if a0 is None or b0 is None or (a0['bytes'],a0['sha256'])!=(b0['bytes'],b0['sha256']):
  source_differences.append(dict(path=name,baseline=a0,fresh=b0))
comparison=dict(schema='heptakernel.frame-oracle-fix-native-comparison.v1',status='PASS',baseline_report=identity(old_path),fresh_report=identity(fresh_path),ordered_complete_objects=rows,ordered_native_objects_identical=101,baseline_image=a,fresh_image=b,complete_image_bytes_identical=True,native_source_hash_differences=source_differences,baseline_run_not_relabelled=True,guest_credit=0)
(work/'native-comparison.json').write_text(json.dumps(comparison,indent=2)+'\n')
print(json.dumps(dict(stage='COMPARISON_PASS',objects=101,image_sha256=b['sha256'],source_hash_differences=len(source_differences))),flush=True)
argv=[sys.executable,'-I','-S','-B',str(root/'tests/test_vfs_frame_bridge.py'),'--runtime-report',str(fresh_path),'--output',str(work/'frame-host-r1')]
with (work/'frame-host.stdout').open('wb') as stdout,(work/'frame-host.stderr').open('wb') as stderr:r=subprocess.run(argv,cwd=root,stdout=stdout,stderr=stderr,timeout=3600)
assert r.returncode==0,(r.returncode,(work/'frame-host.stderr').read_text()[-16000:])
report_path=work/'frame-host-r1/report.json';report=json.loads(report_path.read_bytes());assert report['status']=='PASS'
manifest=json.loads((work/'source-map.json').read_bytes())
for row in manifest['files']:assert identity(root/row['path'])['sha256']==row['sha256'],row['path']
summary=dict(schema='heptakernel.frame-main43056-qualification-r1.v1',status='PASS',source_commit=p['commit'],fresh_runtime_report=identity(fresh_path),baseline_comparison=identity(work/'native-comparison.json'),frame_report=identity(report_path),argv=argv,native_calls=len(report['results']),complete_root_bytes_compared=report['complete_root_bytes_compared'],getcwd_calls=report.get('getcwd_calls'),newfstatat_calls=report['newfstatat_calls'],trace=report['trace'],all_source_files_reread=len(manifest['files']),original_main_and_validators_unmodified=True,guest_credit=0,full_linux_acceptance='HOLD',elapsed=time.monotonic()-start)
(work/'qualification-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(json.dumps(summary),flush=True)
