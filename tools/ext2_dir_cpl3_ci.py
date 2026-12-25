#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retained-program checks and real small-file controls for separate CPL3 CI."""
from __future__ import annotations
import argparse, ast, hashlib, importlib, json, os, shlex, stat, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
BASELINE=ROOT/'tests/fixtures/native_ext2_dir_fd_owner_workflow_df9cbf56.yml'
WORKFLOW=ROOT/'.github/workflows/native-ext2-dir-cpl3.yml'
BASELINE_GIT='df9cbf56c63bc0ce3532bf47bef5b031accaf3ab'
PREFIX='build/ext2-dir-cpl3-ci'
CAPSULE='validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2'
PRODUCERS=('bootstrap_hia','bootstrap_hia_kernel_checked','bootstrap_hia_link_views',
 'bootstrap_hia_link_subviews','bootstrap_hia_link_disjoint','bootstrap_hia_user_views',
 'bootstrap_hia_syscall_capture')
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(path.stat().st_mode))

def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')

def baseline(raw=None):
    raw=BASELINE.read_bytes() if raw is None else raw
    assert len(raw)==51199
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==BASELINE_GIT
    return raw.decode()

def steps(text):
    lines=text.splitlines();indices=[i for i,l in enumerate(lines) if l.startswith('      - name: ')]
    result={}
    for j,a in enumerate(indices):
        b=indices[j+1] if j+1<len(indices) else len(lines)
        name=lines[a][14:];assert name not in result
        result[name]='\n'.join(lines[a:b]).rstrip('\n')+'\n'
    return result

def retarget(text):
    return text.replace('ext2-dirfd-ci','ext2-dir-cpl3-ci').replace(
      'ext2-dirfd-core','ext2-dir-cpl3-core').replace('ext2-dirfd-kernel','ext2-dir-cpl3-kernel')

def body(step):
    marker='        run: |\n';assert step.count(marker)==1
    lines=step.split(marker,1)[1].splitlines()
    assert all(not l or l.startswith('          ') for l in lines)
    return ''.join((l[10:] if l else '')+'\n' for l in lines)

def heredoc(text,opener,delimiter):
    lines=text.splitlines(keepends=True);assert lines.count(opener+'\n')==1
    start=lines.index(opener+'\n')+1
    end=next(i for i in range(start,len(lines)) if lines[i]==delimiter+'\n')
    return ''.join(lines[start:end])

def program(name,text=None):
    current=steps(WORKFLOW.read_text() if text is None else text)
    title,opening,delimiter=PROGRAMS[name]
    return heredoc(body(current[title]),opening,delimiter)

def literal_flags(path):
    """Only interpret literal argparse-name construction, never execute source."""
    found=set()
    def value(n,env):
        if isinstance(n,ast.Name):return env.get(n.id)
        if isinstance(n,ast.BinOp) and isinstance(n.op,ast.Add):
            a,b=value(n.left,env),value(n.right,env)
            return a+b if isinstance(a,str) and isinstance(b,str) else None
        try:return ast.literal_eval(n)
        except (ValueError,TypeError):return None
    def visit(nodes,env):
        for n in nodes:
            if isinstance(n,ast.Assign):
                for t in n.targets:
                    if isinstance(t,ast.Name):env[t.id]=value(n.value,env)
            if isinstance(n,ast.FunctionDef):
                if n.name=='main':visit(n.body,dict(env))
                continue
            if isinstance(n,ast.For):
                values=value(n.iter,env)
                if isinstance(n.target,ast.Name) and isinstance(values,(tuple,list)):
                    for item in values:visit(n.body,dict(env,**{n.target.id:item}))
                visit(n.orelse,dict(env));continue
            if isinstance(n,ast.If):
                visit(n.body,dict(env));visit(n.orelse,dict(env));continue
            for c in ast.walk(n):
                if isinstance(c,ast.Call) and isinstance(c.func,ast.Attribute) and c.func.attr=='add_argument' and c.args:
                    v=value(c.args[0],env)
                    if isinstance(v,str) and v.startswith('--'):found.add(v)
    visit(ast.parse(Path(path).read_bytes()).body,{})
    return found


DATA=json.loads("{\"retained\":[\"Check out the exact kernel sources\",\"Check out the released Core authoring tree\",\"Check out the released Kernel authoring tree\",\"Prepare separate raw command records\",\"Reproduce the unchanged Core compiler lock\",\"Reproduce the unchanged Kernel compiler lock and original qualification\",\"Reproduce the unchanged Views compiler lock\",\"Reproduce the unchanged Subviews compiler lock\",\"Reproduce the unchanged Disjoint compiler lock\",\"Reproduce the unchanged User-view compiler lock and original qualification\",\"Restore and qualify the exact published QEMU runtime\",\"Recheck complete source and fixed repository identities after all stages\",\"Archive all actual output with complete byte, mode and link readback\",\"Retain the fully checked archive and its readback\",\"Retain raw partial evidence if complete archival failed\"],\"new_steps\":{\"controls\":\"      - name: Check exact CI retention, command contracts and failure records\\n        run: |\\n          bash build/ext2-dir-cpl3-ci/run-stage.sh ci-controls 180 \\\\\\n            python3 -I -S -B tools/ext2_dir_cpl3_ci.py --check --smoke-output build/ext2-dir-cpl3-ci/ci-controls\\n\",\"capture\":\"      - name: Reproduce the unchanged Capture compiler lock from the Kernel tree\\n        run: |\\n          bash build/ext2-dir-cpl3-ci/run-stage.sh capture-bootstrap 600 \\\\\\n            python3 -I -S -B tools/bootstrap_hia_syscall_capture.py \\\\\\n              --root .toolchain/ext2-dir-cpl3-kernel \\\\\\n              --base-compiler-dir build/ext2-dir-cpl3-ci/compilers/kernel \\\\\\n              --output build/ext2-dir-cpl3-ci/compilers/capture\\n\",\"entry\":\"      - name: Prepare ten fresh original CPL3 terminal compilations\\n        run: |\\n          bash build/ext2-dir-cpl3-ci/run-stage.sh cpl3-entry 900 \\\\\\n            python3 -I -S -B tools/prepare_ext2_dir_owned_count_budget_cpl3.py \\\\\\n              --kernel-compiler-dir build/ext2-dir-cpl3-ci/compilers/kernel \\\\\\n              --capture-compiler-dir build/ext2-dir-cpl3-ci/compilers/capture \\\\\\n              --output build/ext2-dir-cpl3-ci/entry\\n\",\"graph\":\"      - name: Compile and admit the exact fifteen-object CPL3 graph\\n        run: |\\n          bash build/ext2-dir-cpl3-ci/run-stage.sh cpl3-graph 1200 \\\\\\n            python3 -I -S -B tests/ext2_dir_owned_count_budget_cpl3_build.py \\\\\\n              --core-compiler build/ext2-dir-cpl3-ci/compilers/core/native-compiler-rebuilt-2 \\\\\\n              --views-compiler-dir build/ext2-dir-cpl3-ci/compilers/views \\\\\\n              --kernel-compiler-dir build/ext2-dir-cpl3-ci/compilers/kernel \\\\\\n              --disjoint-compiler-dir build/ext2-dir-cpl3-ci/compilers/disjoint \\\\\\n              --user-views-compiler-dir build/ext2-dir-cpl3-ci/compilers/user-views \\\\\\n              --entry-report build/ext2-dir-cpl3-ci/entry/report.json \\\\\\n              --output build/ext2-dir-cpl3-ci/graph\\n\",\"native\":\"      - name: Execute eight bounded count families through real CPL3 on PC and Q35\\n        run: |\\n          bash build/ext2-dir-cpl3-ci/run-stage.sh cpl3-guests 1800 \\\\\\n            python3 -I -S -B tests/test_ext2_dir_owned_count_budget_cpl3.py \\\\\\n              --graph-report build/ext2-dir-cpl3-ci/graph/report.json \\\\\\n              --core-compiler build/ext2-dir-cpl3-ci/compilers/core/native-compiler-rebuilt-2 \\\\\\n              --qemu build/ext2-dir-cpl3-ci/qualified-qemu/runtime/run-qemu \\\\\\n              --qemu-binary build/ext2-dir-cpl3-ci/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \\\\\\n              --output build/ext2-dir-cpl3-ci/native\\n\",\"saved\":\"      - name: Independently reobserve all saved CPL3 registers, bytes and stack proofs\\n        run: |\\n          bash build/ext2-dir-cpl3-ci/run-stage.sh cpl3-saved 900 \\\\\\n            python3 -I -S -B tests/test_ext2_dir_owned_count_budget_cpl3.py \\\\\\n              --verify-only build/ext2-dir-cpl3-ci/native/report.json \\\\\\n              --output build/ext2-dir-cpl3-ci/saved\\n\"},\"header\":\"name: Native ext2 directory CPL3 copyout\\n\\non:\\n  workflow_dispatch:\\n  push:\\n    branches: [main]\\n    paths:\\n      - .github/workflows/native-ext2-dir-cpl3.yml\\n      - src/**\\n      - tools/**\\n      - tests/**\\n      - compatibility/**\\n      - docs/native-ext2-dir-cpl3-ci.md\\n      - validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2/**\\n  pull_request:\\n    paths:\\n      - .github/workflows/native-ext2-dir-cpl3.yml\\n      - src/**\\n      - tools/**\\n      - tests/**\\n      - compatibility/**\\n      - docs/native-ext2-dir-cpl3-ci.md\\n      - validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2/**\\n\\npermissions:\\n  contents: read\\n\\nconcurrency:\\n  group: native-ext2-dir-cpl3-${{ github.ref }}\\n  cancel-in-progress: false\\n\\njobs:\\n  native-directory-cpl3:\\n    runs-on: ubuntu-24.04\\n    timeout-minutes: 240\\n    defaults:\\n      run:\\n        shell: bash\\n    steps:\\n\",\"order\":[\"Check out the exact kernel sources\",\"Check out the released Core authoring tree\",\"Check out the released Kernel authoring tree\",\"Prepare separate raw command records\",\"Capture exact source, lock and host-tool identities\",\"Check exact CI retention, command contracts and failure records\",\"Reproduce the unchanged Core compiler lock\",\"Reproduce the unchanged Kernel compiler lock and original qualification\",\"Reproduce the unchanged Views compiler lock\",\"Reproduce the unchanged Subviews compiler lock\",\"Reproduce the unchanged Disjoint compiler lock\",\"Reproduce the unchanged User-view compiler lock and original qualification\",\"Reproduce the unchanged Capture compiler lock from the Kernel tree\",\"Restore and qualify the exact published QEMU runtime\",\"Prepare ten fresh original CPL3 terminal compilations\",\"Compile and admit the exact fifteen-object CPL3 graph\",\"Execute eight bounded count families through real CPL3 on PC and Q35\",\"Independently reobserve all saved CPL3 registers, bytes and stack proofs\",\"Recheck complete source and fixed repository identities after all stages\",\"Archive all actual output with complete byte, mode and link readback\",\"Retain the fully checked archive and its readback\",\"Retain raw partial evidence if complete archival failed\"]}")

PROGRAMS={
 'logger':('Prepare separate raw command records',"cat > "+PREFIX+"/run-stage.sh <<'SH'",'SH'),
 'qemu':('Restore and qualify the exact published QEMU runtime',"cat > "+PREFIX+"/restore-qemu.py <<'PY'",'PY'),
 'capture':('Capture exact source, lock and host-tool identities',"python3 -I -S -B - <<'PY'",'PY'),
 'readback':('Recheck complete source and fixed repository identities after all stages',"python3 -I -S -B - <<'PY'",'PY'),
 'archive':('Archive all actual output with complete byte, mode and link readback',"python3 -I -S -B - <<'PY'",'PY')}

def check_contract(text=None):
    target=WORKFLOW.read_text() if text is None else text
    assert target[:target.index('      - name: ')]==DATA['header']
    original=steps(baseline());current=steps(target)
    assert list(current)==DATA['order']
    for name in DATA['retained']:
        expected=retarget(original[name])
        if name=='Prepare separate raw command records':
            expected+=('          install -d -m 0700 '+PREFIX+'/temporary\n'
              '          printf \'TMPDIR=%s/'+PREFIX+'/temporary\\n\' "$PWD" >> "$GITHUB_ENV"\n')
        if name in (PROGRAMS['readback'][0],PROGRAMS['archive'][0]):
            expected=expected.replace('heptakernel.ext2-dir-fd-owner-ci-','heptakernel.ext2-dir-cpl3-ci-')
        if name.startswith('Retain '):
            expected=expected.replace('heptakernel-ext2-dir-fd-owner','heptakernel-ext2-dir-cpl3')
        assert current[name]==expected,('complete retained step',name)
    for expected in DATA['new_steps'].values():
        name=next(iter(steps(expected)));assert current[name]==expected,('new step',name)
    name=PROGRAMS['capture'][0];old=retarget(original[name])
    start=old.index('          import ext2_dir_fd_owner_support as native')
    end=old.index('          assert sys.platform',start);imports=old[start:end]
    expected=old[:start]+('          import ext2_dir_fd_owner_support as native\n'
       '          import ext2_dir_cpl3_ci as ci\n')+old[end:]
    start=expected.index('          sources = ');end=expected.index('          rows = {}',start)
    source_block=expected[start:end]
    expected=expected[:start]+'          sources = set(ci.source_paths())\n'+expected[end:]
    expected=expected.replace('schema="heptakernel.ext2-dir-fd-owner-ci-inputs.v1"',
       'schema="heptakernel.ext2-dir-cpl3-ci-inputs.v1"').replace('contract=native.check_contract(),',
       'contract=dict(owner=native.check_contract(), ci=ci.check_contract()),')
    assert current[name]==expected,'complete source-capture derivation'
    inverse=expected.replace(
       '          import ext2_dir_fd_owner_support as native\n          import ext2_dir_cpl3_ci as ci\n',
       imports).replace('          sources = set(ci.source_paths())\n',source_block).replace(
       'schema="heptakernel.ext2-dir-cpl3-ci-inputs.v1"','schema="heptakernel.ext2-dir-fd-owner-ci-inputs.v1"').replace(
       'contract=dict(owner=native.check_contract(), ci=ci.check_contract()),','contract=native.check_contract(),')
    assert inverse==old
    programs={}
    for key in ('logger','qemu','readback','archive'):
        title,opening,delimiter=PROGRAMS[key]
        raw=program(key,target)
        prior=heredoc(body(original[title]),opening.replace('ext2-dir-cpl3-ci','ext2-dirfd-ci'),delimiter)
        inverse=raw.replace('heptakernel.ext2-dir-cpl3-ci-','heptakernel.ext2-dir-fd-owner-ci-').replace('ext2-dir-cpl3-ci','ext2-dirfd-ci')
        assert inverse==prior,(key,'full original program')
        programs[key]=dict(original_bytes=len(prior.encode()),original_sha256=sha(prior.encode()),
                          derived_bytes=len(raw.encode()),derived_sha256=sha(raw.encode()),complete_inverse=True)
    commands=[]
    for name,step in current.items():
        if '        run: |\n' not in step:continue
        raw=body(step)
        if not raw.startswith('bash '+PREFIX+'/run-stage.sh '):continue
        argv=shlex.split(raw.replace('\\\n',' '))
        assert argv[4:8]==['python3','-I','-S','-B']
        assert '--candidate' not in argv and '--qualification-only' not in argv
        flags={a for a in argv[9:] if a.startswith('--')}
        assert flags<=literal_flags(ROOT/argv[8]),(argv[8],flags)
        commands.append(dict(name=name,stage=argv[2],timeout_seconds=int(argv[3]),argv=argv[4:]))
    profiles=[r for r in commands if Path(r['argv'][4]).stem in PRODUCERS]
    assert len(profiles)==7 and {Path(r['argv'][4]).stem for r in profiles}==set(PRODUCERS)
    return dict(schema='heptakernel.ext2-dir-cpl3-ci-contract.v1',baseline_git_blob=BASELINE_GIT,
      baseline_sha256=sha(BASELINE.read_bytes()),complete_retained_steps=len(DATA['retained']),
      retained_programs=programs,complete_source_capture_inverse=True,commands=commands,
      compiler_profiles=7,planned_entry_compilations=10,planned_graph_compilations=24,
      planned_fresh_guests=16,planned_saved_new_guests=0,hosted_execution_claimed=False)


def local_import_closure(paths):
    seen,pending=set(),list(paths)
    while pending:
        path=Path(pending.pop()).resolve()
        if path in seen:continue
        assert path.is_file() and path.is_relative_to(ROOT),str(path)
        seen.add(path)
        if path.suffix!='.py':continue
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[x.name for x in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+x.name for x in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return seen

def source_paths():
    sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
    modules={n:importlib.import_module(n) for n in (
       'test_ext2_dir_owned_count_budget_cpl3','prepare_ext2_dir_owned_count_budget_cpl3',
       'ext2_dir_owned_count_budget_cpl3_build','disk_init_syscall_start_build_support',
       'bootstrap_hia_syscall_capture','ext2_dir_owned_copyout_guest_support')}
    runner=modules['test_ext2_dir_owned_count_budget_cpl3']
    prep=modules['prepare_ext2_dir_owned_count_budget_cpl3']
    result=set(runner.source_paths())|set(prep.source_inventory(
       modules['ext2_dir_owned_count_budget_cpl3_build'],modules['disk_init_syscall_start_build_support'],
       modules['bootstrap_hia_syscall_capture'],modules['ext2_dir_owned_copyout_guest_support']))
    for name in PRODUCERS:
        module=importlib.import_module(name)
        reader=getattr(module,'input_paths',None)
        if reader is not None:result.update(reader())
        for value in vars(module).values():
            if isinstance(value,Path) and value.is_relative_to(ROOT) and value.is_file():result.add(value)
    result.update(local_import_closure(ROOT/'tools'/(name+'.py') for name in PRODUCERS))
    result.update(ROOT/p for p in (
       'tools/bootstrap_hia_kernel.py','tools/hia_kernel_rf_overlay.py','tools/hia_user_frame_overlay.py',
       'compatibility/hia-kernel-rf-toolchain-lock.json','compatibility/hia-user-frame-toolchain-lock.json',
       'tools/ext2_dir_cpl3_ci.py','tests/test_ext2_dir_cpl3_ci.py','docs/native-ext2-dir-cpl3-ci.md',
       '.github/workflows/native-ext2-dir-cpl3.yml','tests/fixtures/native_ext2_dir_fd_owner_workflow_df9cbf56.yml'))
    result.update(ROOT/CAPSULE/p for p in (
       'archive-parts.json','manifest.json','raw-evidence.tar.xz.part-00','raw-evidence.tar.xz.part-01','raw-evidence.tar.xz.part-02'))
    return sorted(Path(p).resolve() for p in result)

def run_record(output,name,argv,*,cwd,env=None,timeout=30):
    directory=output/name;directory.mkdir(parents=True,exist_ok=False)
    row=dict(argv=[str(a) for a in argv],cwd=str(cwd),timeout_seconds=timeout,status='RUNNING',
             started_unix=time.time(),env_overrides=env or {})
    write_json(directory/'command.json',row)
    stdout=stderr=b''
    try:
        result=subprocess.run(row['argv'],cwd=cwd,env=dict(os.environ,**(env or {})),
                              capture_output=True,timeout=timeout)
        row.update(returncode=result.returncode,timed_out=False)
        stdout,stderr=result.stdout,result.stderr
    except BaseException as error:
        row.update(returncode=None,error=repr(error),timed_out=isinstance(error,subprocess.TimeoutExpired))
        if isinstance(error,subprocess.TimeoutExpired):
            stdout,stderr=error.stdout or b'',error.stderr or b''
        raise
    finally:
        (directory/'stdout').write_bytes(stdout);(directory/'stderr').write_bytes(stderr)
        row.update(finished_unix=time.time(),stdout=identity(directory/'stdout'),stderr=identity(directory/'stderr'))
        row['status']='PASS' if row.get('returncode')==0 else 'FAIL'
        write_json(directory/'status.json',row)
    return result

def smoke(output):
    output=Path(output).resolve();output.mkdir(parents=True,mode=0o700,exist_ok=False)
    report=dict(schema='heptakernel.ext2-dir-cpl3-ci-smoke.v1',status='FAIL',controls=[],
      new_hia_compilations=0,new_native_subject_calls=0,new_guest_executions=0,hosted_workflow_executions=0)
    def passed(name,**kw):report['controls'].append(dict(name=name,status='PASS',**kw))
    try:
        write_json(output/'contract.json',check_contract())
        passed('complete-retained-program-inverses-and-real-cli-definitions')
        source=WORKFLOW.read_text()
        for name,old,new in (
          ('wrong-capture-root','--root .toolchain/ext2-dir-cpl3-kernel \\\n              --base-compiler-dir',
           '--root .toolchain/ext2-dir-cpl3-core \\\n              --base-compiler-dir'),
          ('changed-timeout','--kill-after=30s','--kill-after=31s')):
            changed=source.replace(old,new,1);assert changed!=source,name
            try:check_contract(changed)
            except AssertionError:passed(name)
            else:raise AssertionError('changed workflow accepted: '+name)
        bad=bytearray(BASELINE.read_bytes());bad[-2]^=1
        try:baseline(bytes(bad))
        except AssertionError:passed('baseline-complete-byte-refusal')
        else:raise AssertionError('changed baseline accepted')
        toy=output/'logger-work';target=toy/PREFIX
        (target/'logs').mkdir(parents=True);logger=target/'run-stage.sh';logger.write_text(program('logger'))
        assert run_record(output,'logger-syntax',['bash','-n',logger],cwd=toy).returncode==0
        timeout_probe=run_record(output,'timeout-implementation',['timeout','--version'],cwd=toy)
        assert timeout_probe.returncode==0
        version=timeout_probe.stdout.decode()
        if 'GNU coreutils' in version:timeout_exit=124
        elif 'uutils coreutils' in version:timeout_exit=137
        else:raise AssertionError('unsupported smoke timeout implementation: '+version)
        report['timeout_implementation']=dict(version=version,timeout_negative_exit=timeout_exit,
            scope='Expected negative-control status only; original command records remain FAIL.')
        for name,budget,code,expected in (
          ('success',5,"import sys;sys.stdout.buffer.write(b'O'*65537);sys.stderr.buffer.write(b'E'*33001)",0),
          ('nonzero',5,"import sys;print('partial stdout',flush=True);print('partial stderr',file=sys.stderr,flush=True);sys.exit(7)",7),
          ('timeout',1,"import time,sys;print('before timeout',flush=True);print('before timeout stderr',file=sys.stderr,flush=True);time.sleep(10)",timeout_exit)):
            actual=run_record(output,'logger-'+name,['bash',logger,name,str(budget),sys.executable,'-I','-S','-B','-c',code],
                              cwd=toy,timeout=10)
            assert actual.returncode==expected,(name,actual.returncode)
            row=json.loads((target/'logs'/name/'status.json').read_bytes())
            assert row['timeout_wrapper_exit_code']==expected and row['status']==('PASS' if expected==0 else 'FAIL')
            for stream in ('stdout','stderr'):
                raw=(target/'logs'/name/stream).read_bytes()
                assert len(raw)==row[stream]['bytes'] and sha(raw)==row[stream]['sha256']
            if name=='success':
                assert (target/'logs'/name/'stdout').read_bytes()==b'O'*65537
                assert (target/'logs'/name/'stderr').read_bytes()==b'E'*33001
            else:assert (target/'logs'/name/'stdout').read_bytes()
            passed('original-logger-'+name,observed_exit=expected)
        for negative in (False,True):
            name='archive-external-link-refusal' if negative else 'archive-full-byte-mode-link-readback'
            cwd=output/name;payload=cwd/PREFIX;payload.mkdir(parents=True)
            data=payload/'binary';data.write_bytes(bytes(range(256))*17);data.chmod(0o751)
            (payload/'empty').write_bytes(b'');(payload/'directory').mkdir(mode=0o710)
            link=payload/'link'
            link.symlink_to('/etc/passwd' if negative else 'binary')
            script=cwd/'archive.py';script.write_text(program('archive'))
            # Keep the real rejection logs and exact test-input description,
            # then remove only this deliberately inadmissible fixture link.
            # It must not poison the enclosing CI archive. The production
            # archiver's external-link refusal remains unchanged.
            if negative:
                fixture=dict(path=link.relative_to(output).as_posix(),
                    kind='symlink',target=os.readlink(link),
                    mode=stat.S_IMODE(link.lstat().st_mode),removed=False)
                write_json(cwd/'rejected-link.json',fixture)
            try:
                result=run_record(output,name+'-command',[sys.executable,'-I','-S','-B',script],cwd=cwd)
            finally:
                if negative:
                    assert link.is_symlink() and os.readlink(link)==fixture['target']
                    link.unlink()
                    fixture['removed']=True
                    write_json(cwd/'rejected-link.json',fixture)
            receipt=cwd/'build/ext2-dir-cpl3-ci-evidence.json'
            if negative:assert result.returncode!=0 and not receipt.exists()
            else:
                row=json.loads(receipt.read_bytes())
                assert result.returncode==0 and row['status']=='PASS' and row['complete_hash_size_mode_link_inventory_readback']
            passed(name,observed_exit=result.returncode)
        # Synthetic Git repositories exercise the exact saved-source reader.
        # Their commits are never labeled as Hepta/HeptaKernel qualification.
        cwd=output/'readback-work';payload=cwd/PREFIX
        (payload/'environment').mkdir(parents=True);(payload/'source').mkdir()
        repos={}
        for name,directory in (('kernel',cwd),('core-authoring',cwd/'core'),('kernel-authoring',cwd/'kernel')):
            directory.mkdir(exist_ok=True)
            (directory/'input.bin').write_bytes((name+'\n').encode())
            for i,argv in enumerate((
              ['git','init','-q',str(directory)],
              ['git','-C',str(directory),'add','input.bin'],
              ['git','-C',str(directory),'-c','user.name=CI control','-c','user.email=ci-control@example.invalid','commit','-qm','synthetic control'])):
                assert run_record(output,'readback-'+name+'-'+str(i),argv,cwd=cwd).returncode==0
            head=run_record(output,'readback-'+name+'-head',['git','-C',str(directory),'rev-parse','HEAD'],cwd=cwd)
            tree=run_record(output,'readback-'+name+'-tree',['git','-C',str(directory),'ls-tree','-r','-z','HEAD'],cwd=cwd)
            assert head.returncode==tree.returncode==0
            treefile=payload/'environment'/(name+'.git-tree');treefile.write_bytes(tree.stdout)
            repos[name]=dict(path=str(directory),commit=head.stdout.decode().strip(),tree=identity(treefile))
        source=cwd/'input.bin';(payload/'source/input.bin').write_bytes(source.read_bytes())
        inputs=dict(schema='heptakernel.ext2-dir-cpl3-ci-inputs.v1',repositories=repos,sources={'input.bin':identity(source)})
        write_json(payload/'environment/inputs.json',inputs)
        expected=sha((payload/'environment/inputs.json').read_bytes())
        script=cwd/'readback.py';script.write_text(program('readback'))
        for changed in (False,True):
            name='saved-source-change-refusal' if changed else 'saved-source-and-three-real-git-tree-readback'
            if changed:source.write_bytes(source.read_bytes()+b'changed\n')
            result=run_record(output,name,[sys.executable,'-I','-S','-B',script],cwd=cwd,
                              env={'EXPECTED_INPUT_SHA256':expected})
            assert (result.returncode!=0) if changed else (result.returncode==0)
            passed(name,observed_exit=result.returncode,synthetic_repositories=True)
        report['status']='PASS'
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:
        report['control_count']=len(report['controls']);write_json(output/'report.json',report)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--smoke-output',type=Path)
    parser.add_argument('--extract',choices=('logger','qemu','capture','readback','archive'))
    parser.add_argument('--output',type=Path)
    parser.add_argument('--inventory',type=Path)
    args=parser.parse_args()
    assert __debug__ and not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    if args.check:print(json.dumps(check_contract(),sort_keys=True),flush=True)
    if args.extract:
        assert args.output and not args.output.exists()
        args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(program(args.extract))
    if args.inventory:
        rows={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        assert not args.inventory.exists();args.inventory.parent.mkdir(parents=True,exist_ok=True)
        write_json(args.inventory,dict(schema='heptakernel.ext2-dir-cpl3-ci-sources.v1',sources=rows,
                   source_count=len(rows),new_hia_compilations=0,new_guest_executions=0))
    if args.smoke_output:
        result=smoke(args.smoke_output)
        print(json.dumps(dict(status=result['status'],controls=result['control_count'],
             new_hia_compilations=0,new_guest_executions=0)),flush=True)
    assert args.check or args.extract or args.inventory or args.smoke_output

if __name__=='__main__':
    main()
