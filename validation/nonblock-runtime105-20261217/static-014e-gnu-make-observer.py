import collections, hashlib, json, os, pathlib, re, shlex, shutil, subprocess, sys, tempfile, traceback
payload=json.load(sys.stdin)
root=pathlib.Path(tempfile.mkdtemp(prefix='heptakernel-nonblock105-014e-make-'))
report=dict(schema='heptakernel.nonblock105-gnu-make-syntax.v1',source_commit=payload['commit'],status='FAIL',root=str(root),source_execution=False,native_builds=0,guest_executions=0,files=[],cases=[])
print(json.dumps(dict(event='start',root=str(root),source_commit=payload['commit'],source_execution=False)),flush=True)
try:
    for row in payload['files']:
        raw=row['content'].encode('utf-8')
        digest=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        assert digest==row['git_blob'],row['path']
        path=root/row['path'];path.parent.mkdir(parents=True,exist_ok=True)
        assert not path.exists()
        path.write_bytes(raw);path.chmod(0o444)
        report['files'].append(dict(path=row['path'],git_blob=digest,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
    assert len(report['files'])==128
    make=shutil.which('make');assert make
    version=subprocess.run([make,'--version'],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
    assert version.stdout.startswith(b'GNU Make '),version.stdout
    report['make']=dict(path=str(pathlib.Path(make).resolve()),sha256=hashlib.sha256(pathlib.Path(make).resolve().read_bytes()).hexdigest(),version=version.stdout.decode())
    env=os.environ.copy();env.pop('MAKEFLAGS',None);env.pop('MFLAGS',None);env.update(LC_ALL='C',LANG='C')
    compiler_pairs=[
        ('HEPTA_COMPILER','core-compiler'),('HEPTA_KERNEL_COMPILER_DIR','kernel-compiler-dir'),
        ('HEPTA_LINK_VIEWS_COMPILER_DIR','views-compiler-dir'),('HEPTA_LINK_SUBVIEWS_COMPILER_DIR','subviews-compiler-dir'),
        ('HEPTA_LINK_DISJOINT_COMPILER_DIR','disjoint-compiler-dir'),('HEPTA_SYSCALL_CAPTURE_COMPILER_DIR','capture-compiler-dir'),
        ('HEPTA_USER_FRAME_COMPILER_DIR','user-frame-compiler-dir'),('HEPTA_IRQ_USER_COMPILER_DIR','irq-compiler-dir'),
        ('HEPTA_VM_VIEWS_COMPILER_DIR','vm-views-compiler-dir'),('HEPTA_USER_VIEWS_COMPILER_DIR','user-views-compiler-dir'),
        ('HEPTA_ANONCALL_COMPILER_DIR','anoncall-compiler-dir'),('HEPTA_BOOTCALL_COMPILER_DIR','bootcall-compiler-dir'),
        ('HEPTA_TLS_SNAPSHOT_COMPILER','tls-snapshot-compiler'),('HEPTA_KERNEL_TLS_COMPILER_REPORT','kernel-tls-compiler-report'),
        ('HEPTA_TLSCALL_COMPILER_DIR','tlscall-compiler-dir')]
    values={name:'/NONBLOCK_STATIC_INPUTS/'+flag for name,flag in compiler_pairs}
    values.update(PYTHON=sys.executable,QEMU='/NONBLOCK_STATIC_INPUTS/qemu',QEMU_BINARY='/NONBLOCK_STATIC_INPUTS/qemu-binary',
        DISK_INIT_NONBLOCK_RUNTIME_OUTPUT=str(root/'cache105'))
    common=[name+'='+value for name,value in values.items()]
    commands=[
        ('default104',['disk-init-runtime']),
        ('explicit105',['disk-init-runtime','DISK_INIT_RUNTIME_ENSURER=tools/ensure_disk_init_nonblock_runtime.py']),
        ('full102-matrix',['test-disk-init-nonblock-default-matrix'])]
    for name,tail in commands:
        argv=[make,'--no-print-directory','--just-print',*common,*tail]
        result=subprocess.run(argv,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
        (root/(name+'.stdout')).write_bytes(result.stdout)
        (root/(name+'.stderr')).write_bytes(result.stderr)
        item=dict(name=name,argv=argv,returncode=result.returncode,stdout=result.stdout.decode(),stderr=result.stderr.decode(),
            stdout_sha256=hashlib.sha256(result.stdout).hexdigest(),stderr_sha256=hashlib.sha256(result.stderr).hexdigest())
        report['cases'].append(item)
        print(json.dumps(dict(event='make-result',**item),sort_keys=True),flush=True)
        assert result.returncode==0,(name,result.returncode)
        assert not result.stderr,(name,result.stderr)
        joined=result.stdout.decode().replace('\\\n',' ')
        ensurers=[shlex.split(line) for line in joined.splitlines() if re.match(r'^\S+\s+-B\s+tools/ensure_disk_init_(?:nonblock_)?runtime\.py\b',line)]
        wanted='tools/ensure_disk_init_runtime.py' if name=='default104' else 'tools/ensure_disk_init_nonblock_runtime.py'
        assert len(ensurers)==(2 if name=='full102-matrix' else 1),(name,ensurers)
        for words in ensurers:
            assert words[2]==wanted,(name,words[:3])
            for variable,flag in compiler_pairs:
                assert words[words.index('--'+flag)+1]==values[variable],(name,flag,words)
            if name=='full102-matrix':
                assert words[words.index('--output')+1]==values['DISK_INIT_NONBLOCK_RUNTIME_OUTPUT']
        item['ensurer_commands']=len(ensurers);item['all15_compiler_arguments_inherited']=True
        if name=='full102-matrix':
            recursive=[shlex.split(line) for line in joined.splitlines() if line.startswith(make+' ')]
            assert len(recursive)==2,recursive
            assert recursive[0][-1]=='test-disk-init-runtime-cache'
            assert recursive[1][-101:]==payload['remaining_targets']
            assert '--jobs=2' in recursive[1] and '--keep-going' in recursive[1]
            for row in recursive:
                assert 'DISK_INIT_RUNTIME_ENSURER=tools/ensure_disk_init_nonblock_runtime.py' in row
                assert 'DISK_INIT_RUNTIME_OUTPUT='+values['DISK_INIT_NONBLOCK_RUNTIME_OUTPUT'] in row
            expected=collections.Counter()
            for row in payload['targets']:
                expected.update(row['direct_scripts'])
            actual=collections.Counter(re.findall(r'^\S+\s+(?:(?:-I|-S|-B)\s+)*((?:tests|tools)/[A-Za-z0-9_./-]+\.py)(?=\s|$)',joined,re.M))
            actual.pop('tools/ensure_disk_init_nonblock_runtime.py',None)
            assert actual==expected,dict(expected=expected,actual=actual)
            item.update(cache_serial_first=True,targets=102,remaining_targets=101,exact_original_target_order=True,
                all_original_direct_script_commands_rendered=True,parallelism=2,keep_going=True)
        item['status']='PASS'
    for row in report['files']:
        raw=(root/row['path']).read_bytes()
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
    report.update(status='PASS',all_staged_sources_reread=True,default_still104=True,explicit105_routing=True,full102_make_syntax_only=True)
except BaseException as error:
    report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
finally:
    (root/'validation-report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(event='final',status=report['status'],root=str(root),error=report.get('error'),traceback=report.get('traceback'),make=report.get('make'),cases=[{k:v for k,v in row.items() if k not in ('stdout','stderr','argv')} for row in report['cases']],report_sha256=hashlib.sha256((root/'validation-report.json').read_bytes()).hexdigest(),native_builds=0,guest_executions=0),sort_keys=True),flush=True)
raise SystemExit(0 if report['status']=='PASS' else 1)
