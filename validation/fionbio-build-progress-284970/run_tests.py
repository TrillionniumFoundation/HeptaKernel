import hashlib,json,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
name,python=sys.argv[1:]
out=ROOT/'evidence'/name;out.mkdir(parents=True,exist_ok=False)
paths=['tools/disk_init_fionbio_progress.py','tools/build_disk_init_fionbio_runtime.py',
 'tools/ensure_disk_init_fionbio_runtime.py','tests/disk_init_fionbio_usercopy_closure.py',
 'tests/test_disk_init_fionbio_progress.py','tests/test_x86_virtio_blk_legacy.py']
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
before={name:identity(ROOT/'source'/name) for name in paths}
argv=[python,'-B',str(ROOT/'source/tests/test_disk_init_fionbio_progress.py')]
started=time.monotonic()
with (out/'stdout').open('xb') as stdout,(out/'stderr').open('xb') as stderr:
 result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,
  cwd=ROOT/'source',timeout=120)
after={name:identity(ROOT/'source'/name) for name in paths}
report=dict(schema='heptakernel.fionbio-progress-tests.v1',scope='stdlib tests and short Python fixtures only',
 argv=argv,exit_code=result.returncode,duration_seconds=time.monotonic()-started,
 python=identity(Path(python).resolve()),source_inputs=before,sources_unchanged=before==after,
 stdout=identity(out/'stdout'),stderr=identity(out/'stderr'),native_compiler_executions=0,
 runtime_verifier_executions=0,guest_executions=0,full_linux_acceptance='HOLD')
(out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(dict(output=str(out),exit_code=result.returncode,duration_seconds=report['duration_seconds'],sources_unchanged=before==after)))
if result.returncode:print((out/'stderr').read_text())
assert before==after
raise SystemExit(result.returncode)
