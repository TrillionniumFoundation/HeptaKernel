from pathlib import Path
import ast,hashlib,importlib.util,json,stat
BASE=Path('/home/qq/HeptaKernel-work-532aafcf-20261231/exec-joint-path-reserve-v1')
ROOT=BASE/'source';ROOT.mkdir(exist_ok=False)
PRIOR=BASE.parent/'exec-joint-bind-v1/source'
sha=lambda x:hashlib.sha256(x).hexdigest()
blob=lambda x:hashlib.sha1(b'blob '+str(len(x)).encode()+b'\0'+x).hexdigest()
rows=[]
for p in sorted(PRIOR.rglob('*')):
 if not p.is_file() or 'validation' in p.relative_to(PRIOR).parts:continue
 assert stat.S_ISREG(p.lstat().st_mode)
 raw=p.read_bytes();rel=p.relative_to(PRIOR);target=ROOT/rel
 target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw);target.chmod(0o644)
 assert p.read_bytes()==raw==target.read_bytes()
 rows.append(dict(path=rel.as_posix(),bytes=len(raw),sha256=sha(raw),git_blob=blob(raw),origin=str(p),source_recovery='9b4987d816c7296bee180c317db40f1197f559d0'))
inputs=json.loads((BASE/'source-inputs.json').read_bytes())
for row in inputs['files']:
 raw=row['content'].encode();assert blob(raw)==row['git_blob']
 target=ROOT/row['path'];assert not target.exists()
 target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw);target.chmod(0o644)
 rows.append(dict(path=row['path'],bytes=len(raw),sha256=sha(raw),git_blob=blob(raw),source_commit=inputs['git_commit']))
target=ROOT/'tools/author_disk_init_exec_joint_path_reserve_v1.py'
raw=(BASE/'author-draft-v1.py').read_bytes();ast.parse(raw);target.write_bytes(raw);target.chmod(0o644)
spec=importlib.util.spec_from_file_location('joint_path_author',target)
author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author)
source,abi=author.compose()
assert not author.SOURCE.exists() and not author.ABI.exists()
author.SOURCE.write_bytes(source);author.ABI.write_bytes(abi)
assert author.compose()==(source,abi)
report=dict(status='SOURCE_BOUND',complete_parent_inverse=True,complete_prepare_inverse=True,
 files=[dict(path=str(p.relative_to(ROOT)),bytes=p.stat().st_size,sha256=sha(p.read_bytes()),git_blob=blob(p.read_bytes())) for p in (target,author.SOURCE,author.ABI)],
 compiler_profile=author.PROFILE,control_magic=author.CONTROL_MAGIC,control_offset=author.CONTROL_AT,
 native_subject_executions=0,guest_executions=0)
(BASE/'source-input-manifest.json').write_text(json.dumps(dict(files=rows),indent=2,sort_keys=True)+'\n')
(BASE/'generation-report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report,sort_keys=True))
