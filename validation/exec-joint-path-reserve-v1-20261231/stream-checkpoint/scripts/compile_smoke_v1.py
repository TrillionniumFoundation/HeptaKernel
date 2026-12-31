#!/usr/bin/env python3
"""Two fixed selected-compiler launches; never execute a produced object."""
from pathlib import Path
import hashlib,json,os,struct,subprocess,sys,traceback

BASE=Path('/home/qq/HeptaKernel-work-532aafcf-20261231/exec-joint-path-reserve-v1')
SOURCE=BASE/'source/src/disk_init_exec_joint_path_reserve_v1.hepta'
COMPILER=BASE.parent/'static-current-2f614/toolchains/profiles/user-views/compiler-rebuilt-2'
SOURCE_SHA='17ac4ff12b5f777e99bebc96393ddd28e9e3c8ca7f8d399b7ad0985b6733315e'
COMPILER_SHA='8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a'
OUT=BASE/'attempt-01-compile'
OUT.mkdir(exist_ok=False)
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def write(name,value):
    (OUT/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
def identity(path):
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),mode=oct(path.stat().st_mode&0o777))
source=SOURCE.read_bytes();compiler=COMPILER.read_bytes()
assert sha(source)==SOURCE_SHA and sha(compiler)==COMPILER_SHA and len(compiler)==885245
(OUT/'joint-path-reserve.hepta').write_bytes(source)
events=[]
def audit(event,args):
    if event=='subprocess.Popen':
        executable,argv,cwd,env=args
        assert executable==str(COMPILER) and list(argv)==[str(COMPILER)]
        assert cwd==str(OUT) and env=={'PATH':''}
        events.append(dict(executable=executable,argv=list(argv),cwd=cwd,env=env))
    elif event.startswith('ctypes.') or event in ('os.system','os.exec','os.posix_spawn','os.posix_spawnp','socket.connect','socket.bind'):
        raise AssertionError('forbidden transport '+event)
sys.addaudithook(audit)
report=dict(schema='heptakernel.disk-init-exec-joint-path-reserve-compile-smoke.v1',
    status='PENDING',source=identity(SOURCE),compiler=identity(COMPILER),
    profile='hepta.hia.program.userviews.v1',runs=[],
    native_subject_executions=0,guest_executions=0,runtime_qualified=False,
    default_runtime_adopted=False,complete_graph_stack='NOT_EXECUTED')
write('report.json',report)
try:
    outputs=[]
    for index in range(2):
        prefix=f'joint-path-reserve.compile-{index}'
        (OUT/(prefix+'.stdin')).write_bytes(source)
        command=dict(argv=[str(COMPILER)],cwd=str(OUT),env={'PATH':''},
            timeout_seconds=60,stdin_file=prefix+'.stdin',stdin_bytes=len(source),
            stdin_sha256=sha(source),status='PENDING',returncode=None)
        write(prefix+'.command.json',command)
        try:
            p=subprocess.run([str(COMPILER)],input=source,env={'PATH':''},
                cwd=str(OUT),capture_output=True,timeout=60)
        except subprocess.TimeoutExpired as e:
            stdout=e.stdout if isinstance(e.stdout,bytes) else b''
            stderr=e.stderr if isinstance(e.stderr,bytes) else b''
            (OUT/(prefix+'.stdout')).write_bytes(stdout)
            (OUT/(prefix+'.stderr')).write_bytes(stderr)
            command.update(status='TIMEOUT',stdout_available=isinstance(e.stdout,bytes),
                stderr_available=isinstance(e.stderr,bytes))
            write(prefix+'.command.json',command);report['runs'].append(command)
            raise
        (OUT/(prefix+'.stdout')).write_bytes(p.stdout)
        (OUT/(prefix+'.stderr')).write_bytes(p.stderr)
        command.update(status='COMPLETED',returncode=p.returncode,
            stdout_bytes=len(p.stdout),stderr_bytes=len(p.stderr),
            stdout_sha256=sha(p.stdout),stderr_sha256=sha(p.stderr))
        write(prefix+'.command.json',command);report['runs'].append(command)
        assert p.returncode==0,(index,p.returncode)
        assert len(p.stdout)>=64 and p.stdout[:6]==b'\x7fELF\x02\x01'
        assert struct.unpack_from('<HH',p.stdout,16)==(1,62)
        outputs.append(p.stdout)
    assert outputs[0]==outputs[1]
    assert SOURCE.read_bytes()==source and COMPILER.read_bytes()==compiler
    assert len(events)==2
    object_path=OUT/'joint-path-reserve.o';object_path.write_bytes(outputs[0])
    report.update(status='COMPILED_IDENTICAL',compiler_invocations=2,
        object=identity(object_path),empty_PATH_identical_compiles=2)
except BaseException as e:
    report.update(status='FAIL',error_type=type(e).__name__,error=str(e),
        compiler_invocations=len(events))
    (OUT/'failure.traceback').write_text(traceback.format_exc())
    raise
finally:
    report['execution_audit']=events
    report['artifacts']=[identity(path) for path in sorted(OUT.iterdir())
        if path.is_file() and path.name!='report.json']
    write('report.json',report)
print(json.dumps({k:v for k,v in report.items() if k not in ('runs','artifacts','execution_audit')}))
