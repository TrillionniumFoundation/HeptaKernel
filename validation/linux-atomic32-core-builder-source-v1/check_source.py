import ast, hashlib, json, pathlib, subprocess, sys
root=pathlib.Path('/tmp/heptakernel-a10c-atomic32-builder-v1')
source=root/'tools/build_linux_atomic32_core_v1.py'
out=root/'source-check'
out.mkdir(exist_ok=False,mode=0o700)
raw=source.read_bytes()
ast.parse(raw)
report={'schema':'heptakernel.linux-atomic32-builder-source-check.v1','status':'SOURCE_CHECK_PASS_NATIVE_BUILD_PENDING','source':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()},'ast_parse':True,'guards':[],'hia_compiler_invocations':0,'c_compiler_invocations':0,'native_subject_calls':0,'guest_executions':0,'compiler_profile_qualified':False}
for flag in ('-O','-OO'):
    absent=out/('must-not-create-'+flag[1:])
    argv=[sys.executable,'-I','-S','-B',flag,str(source),'--output',str(absent)]
    done=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
    (out/(flag[1:]+'.stdout')).write_bytes(done.stdout)
    (out/(flag[1:]+'.stderr')).write_bytes(done.stderr)
    row={'argv':argv,'exit_code':done.returncode,'stdout_bytes':len(done.stdout),'stderr':done.stderr.decode(),'output_created':absent.exists()}
    report['guards'].append(row)
    if done.returncode!=1 or done.stdout or done.stderr!=b'Atomic32 core qualification requires assertions\n' or absent.exists(): raise ValueError(row)
(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,sort_keys=True))
