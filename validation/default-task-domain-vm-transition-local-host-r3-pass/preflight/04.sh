python3 -I -S -B - <<'PYCODE'
import datetime,hashlib,json,subprocess,sys
from pathlib import Path
output=Path('build/default-task-domain-vm-transition-commands');output.mkdir(parents=True,exist_ok=True)
commands=[
    ('01-core',['tools/bootstrap_hia.py','--root','.toolchain/hepta-core','--output','build/core-compiler']),
    ('02-kernel',['tools/bootstrap_hia_kernel.py','--root','.toolchain/hepta-kernel','--output','build/kernel-compiler']),
    ('03-views',['tools/bootstrap_hia_link_views.py','--root','.toolchain/hepta-core',
        '--kernel-compiler-dir','build/kernel-compiler','--output','build/link-views-compiler']),
    ('04-subviews',['tools/bootstrap_hia_link_subviews.py','--root','.toolchain/hepta-core',
        '--kernel-compiler-dir','build/kernel-compiler','--output','build/link-subviews-compiler']),
    ('05-disjoint',['tools/bootstrap_hia_link_disjoint.py','--root','.toolchain/hepta-core',
        '--kernel-compiler-dir','build/kernel-compiler','--output','build/link-disjoint-compiler'])]
def file(path):
    raw=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
for label,arguments in commands:
    command=[sys.executable,'-I','-S','-B',*arguments]
    stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
    row=dict(command=command,status='RUNNING',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    record=output/(label+'.json');record.write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
    try:
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(command,stdout=out,stderr=err,timeout=1800)
        row.update(returncode=result.returncode,status='PASS' if result.returncode==0 else 'FAIL')
    except BaseException as error:
        row.update(status='FAIL',error=repr(error));raise
    finally:
        row.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
        for name,path in (('stdout',stdout),('stderr',stderr)):
            if path.is_file():row[name]=file(path)
        record.write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
        for path in (stdout,stderr):
            if path.is_file():print(path.read_bytes().decode('utf-8',errors='replace'),end='',flush=True)
        print(json.dumps(row,sort_keys=True),flush=True)
    if result.returncode:raise SystemExit(1)
PYCODE
