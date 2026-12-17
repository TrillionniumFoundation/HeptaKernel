import ast,copy,hashlib,json,os,shlex,subprocess,sys,tarfile,traceback
from pathlib import Path
D=Path('/data/heptakernel-284970-build/fionbio-integration-preflight30')
NEW=D/'source';OLD=Path('/data/heptakernel-284970-build/native106-94056ce96251/source')
B=OLD/'build/disk-init-runtime/revisions/20261217T230254Z-86fb2bae984b/build/native'
OUT=D/'output';OUT.mkdir()
def ident(path):
 path=Path(path);raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def save(path,value):Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
sources=json.loads((D/'sources.json').read_bytes())
for row in sources:
 path=NEW/row['path'];raw=path.read_bytes()
 assert ident(path)['git_blob_sha1']==row['git_blob']
 if path.suffix=='.py':compile(ast.parse(raw,filename=str(path)),str(path),'exec')
copied={}
for path in sorted((OLD/'tools').glob('*.mk')):
 relative=path.relative_to(OLD);target=NEW/relative
 if target.exists():continue
 target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
 copied[str(path)]=dict(original=ident(path),copy=ident(target))
old_make=(OLD/'Makefile').read_text();new_make=(NEW/'Makefile').read_text()
assert new_make==old_make.replace('include tools/disk_init_nonblock_runtime.mk\n',
 'include tools/disk_init_nonblock_runtime.mk\ninclude tools/disk_init_fionbio_runtime.mk\n')
sys.path[:0]=[str(NEW/'tests'),str(OLD/'tools'),str(OLD/'tests')]
import disk_init_fionbio_usercopy_closure as helper
assert Path(helper.__file__).resolve()==NEW/'tests/disk_init_fionbio_usercopy_closure.py'
saved=json.loads((B/'fionbio-usercopy-closure/report.json').read_bytes())
old=json.loads((B/'nonblock-runtime/report.json').read_bytes())
part=json.loads((B/'fionbio-component/report.json').read_bytes())
rows,planner,transfer=helper._select(old,part)
before={str(path):ident(path) for path in [*(Path(row['path']) for row in rows),
 Path(saved['linked']['path']),B/'fionbio-usercopy-closure/report.json',
 B/'nonblock-runtime/report.json',B/'fionbio-component/report.json']}
binding=helper._linked(rows,saved['linked']['path'])
closure=helper._closure(rows,part,planner,transfer)
assert binding==saved['linked_binding'] and closure==saved['closure']
assert all(type(row) is list for row in binding['nonoverlapping_text_intervals'])
assert len(binding['nonoverlapping_text_intervals'])==4
value=dict(linked_binding=binding,closure=closure)
serialized=json.dumps(value,sort_keys=True);assert json.loads(serialized)==value
save(OUT/'closure-roundtrip.json',value)
commands=[]
for target in ('disk-init-fionbio-runtime','test-disk-init-fionbio-stack',
 'test-disk-init-fionbio-transport','test-disk-init-fionbio-runtime','verify-disk-init-fionbio-runtime'):
 argv=['/usr/bin/make','--no-print-directory','-n',target]
 process=subprocess.run(argv,cwd=NEW,capture_output=True,timeout=30)
 label=target;out=OUT/(label+'.stdout');err=OUT/(label+'.stderr')
 out.write_bytes(process.stdout);err.write_bytes(process.stderr)
 commands.append(dict(argv=argv,cwd=str(NEW),returncode=process.returncode,
  stdout=ident(out),stderr=ident(err)))
 assert process.returncode==0 and not process.stderr,(target,process.stdout,process.stderr)
 text=process.stdout.decode()
 if target not in ('test-disk-init-fionbio-transport','verify-disk-init-fionbio-runtime'):
  assert 'tools/ensure_disk_init_fionbio_runtime.py' in text
 if target=='test-disk-init-fionbio-runtime':
  assert '--runtime-report "build/disk-init-fionbio-runtime106/report.json"' in text
  assert '--linux-reference "build/linux-ofd-nonblock-reference105/report.json"' in text
  assert '--qemu "qemu-system-x86_64" --qemu-binary "qemu-system-x86_64"' in text
 if target=='verify-disk-init-fionbio-runtime':
  assert '--verify-only "build/disk-init-fionbio-runtime106-guest/report.json"' in text
  assert '--runtime-report' not in text and '--qemu' not in text
probe=OUT/'inspect-matrix.mk'
probe.write_text(".PHONY: inspect-fionbio-targets\ninspect-fionbio-targets:\n\t@printf '%s\\n' '$(DISK_INIT_NONBLOCK_DEFAULT_MATRIX_TARGETS)' '$(DISK_INIT_FIONBIO_DEFAULT_MATRIX_TARGETS)'\n")
argv=['/usr/bin/make','--no-print-directory','-n','-f','Makefile','-f',str(probe),'inspect-fionbio-targets']
process=subprocess.run(argv,cwd=NEW,capture_output=True,timeout=30)
assert process.returncode==0 and not process.stderr
tokens=shlex.split(process.stdout.decode().strip())
assert tokens[:2]==['printf',r'%s\n'] and tokens[2].split()==tokens[3].split()
targets=tokens[2].split();assert len(targets)==len(set(targets))==101
(OUT/'inspect-matrix.stdout').write_bytes(process.stdout)
(OUT/'inspect-matrix.stderr').write_bytes(process.stderr)
commands.append(dict(argv=argv,cwd=str(NEW),returncode=process.returncode,
 stdout=ident(OUT/'inspect-matrix.stdout'),stderr=ident(OUT/'inspect-matrix.stderr')))
for path,item in before.items():assert ident(path)==item
for pair in copied.values():
 assert ident(pair['original']['path'])==pair['original']
 assert ident(pair['copy']['path'])==pair['copy']
report=dict(schema='heptakernel.fionbio-integration-readonly-preflight.v1',status='PASS',
 source_files={row['path']:ident(NEW/row['path']) for row in sources},copied_make_inputs=copied,
 original_native_inputs=before,closure_binding=ident(OUT/'closure-roundtrip.json'),
 concrete_original_mismatch='four tuple intervals became four JSON lists',
 intervals_constructed_as_lists=True,all_saved_closure_fields_equal_recomputed_actual_objects=True,
 list_serialization_roundtrip_exact=True,new_full_closure_build_executed=False,
 changed_source_requires_fresh_full_native_build=True,
 original101_make_targets_equal_in_order=True,original_cache_target_retained=True,
 total_predecessor_targets_including_cache=102,original_matrix_targets=targets,
 make_dry_runs=commands,commands_only_printed=True,new_native_compiles=0,new_link_invocations=0,
 new_guest_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
save(OUT/'report.json',report)
print(json.dumps({k:v for k,v in report.items() if k not in
 ('source_files','copied_make_inputs','original_native_inputs','original_matrix_targets','make_dry_runs')},sort_keys=True),flush=True)
