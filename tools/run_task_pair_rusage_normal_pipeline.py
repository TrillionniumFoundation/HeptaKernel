#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run a fixed 32-guest matrix in an isolated source and evidence directory."""
from pathlib import Path
import argparse, hashlib, json, os, signal, subprocess, sys, time, traceback
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def save(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('manifest','source','output','core-compiler','disjoint-compiler-dir','qemu','qemu-binary'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--manifest-sha256',required=True)
    p.add_argument('--budget',type=int,default=3600);a=p.parse_args()
    assert 0<a.budget<=3600
    raw=a.manifest.read_bytes();assert sha(raw)==a.manifest_sha256;m=json.loads(raw)
    assert m['schema']=='heptakernel.task-pair-rusage-normal-pipeline-inputs.v1'
    root=a.source.resolve();output=a.output.resolve();output.mkdir(parents=True,exist_ok=False)
    run=output/'commands';run.mkdir();start=time.monotonic();rows=[]
    state=dict(status='STARTED',source_commit=m['source_commit'],source_tree=m['source_tree'],budget_seconds=a.budget,
        default_wait4_qualified=False,scheduler_resource_sampling_qualified=False,full_linux_acceptance='HOLD')
    save(output/'report.json',state)
    def remaining():
        left=a.budget-(time.monotonic()-start);assert left>0,'Original complete-pipeline budget exhausted';return left
    def command(name,args,limit):
        args=list(map(str,args));began=time.monotonic();allowed=min(remaining(),limit)
        print(json.dumps(dict(stage=name,state='START',elapsed_seconds=began-start)),flush=True)
        save(run/(name+'.command.json'),dict(args=args,cwd=str(root),timeout_seconds=allowed))
        child=subprocess.Popen(args,cwd=root,env=os.environ.copy(),stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,start_new_session=True)
        try:stdout,stderr=child.communicate(timeout=allowed)
        except subprocess.TimeoutExpired as e:
            os.killpg(child.pid,signal.SIGTERM)
            try:stdout,stderr=child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid,signal.SIGKILL);stdout,stderr=child.communicate()
            (run/(name+'.stdout')).write_bytes(stdout);(run/(name+'.stderr')).write_bytes(stderr)
            row=dict(name=name,status='TIMEOUT',elapsed_seconds=time.monotonic()-began)
            rows.append(row);save(run/(name+'.result.json'),row);raise
        (run/(name+'.stdout')).write_bytes(stdout);(run/(name+'.stderr')).write_bytes(stderr)
        row=dict(name=name,exit_code=child.returncode,elapsed_seconds=time.monotonic()-began,
            stdout=identity(run/(name+'.stdout')),stderr=identity(run/(name+'.stderr')))
        rows.append(row);save(run/(name+'.result.json'),row);print(json.dumps(row,sort_keys=True),flush=True)
        assert child.returncode==0,row
        return stdout
    def sources():
        def git(*args):return subprocess.check_output(['git',*args],cwd=root,timeout=min(remaining(),60)).decode().strip()
        assert git('rev-parse','HEAD')==m['source_commit'] and git('rev-parse','HEAD^{tree}')==m['source_tree']
        assert git('status','--porcelain=v1','-uno')==''
        tree={}
        for item in subprocess.check_output(['git','ls-tree','-rz','HEAD'],cwd=root,timeout=min(remaining(),60)).split(b'\0'):
            if item:
                meta,name=item.split(b'\t',1);tree[name.decode()]=meta.decode().split()
        for name,row in m['files'].items():
            assert not Path(name).is_absolute() and '..' not in Path(name).parts
            path=root/name;assert path.is_file() and not path.is_symlink()
            b=path.read_bytes();oid=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
            assert (len(b),sha(b),oid)==(row['bytes'],row['sha256'],row['git_blob'])
            assert tree[name]==[row['git_mode'],'blob',oid]
        return dict(files=len(m['files']),bytes=sum(x['bytes'] for x in m['files'].values()),unchanged=True)
    try:
        before=sources();save(output/'sources-before.json',before)
        compiler=identity(a.core_compiler);qemu=identity(a.qemu);binary=identity(a.qemu_binary)
        assert compiler['sha256']==m['core_compiler_sha256']
        assert binary['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
        assert qemu['sha256']==m['qemu_wrapper_sha256']
        save(output/'producers-before.json',dict(core=compiler,qemu=qemu,qemu_binary=binary))
        py=[sys.executable,'-I','-S','-B']
        native=output/'native';images=output/'images';prepared=output/'prepared';guests=output/'guests'
        command('derivation',py+[root/'tools/derive_task_pair_rusage_guest.py'],120)
        command('arithmetic-proof-controls',py+[root/'tests/test_task_pair_rusage_stack_arithmetic.py',
            '--output',output/'arithmetic-controls'],120)
        command('qemu-version',[a.qemu,'--version'],60)
        command('native-build',py+[root/'tests/task_pair_rusage_build_support.py','--core-compiler',a.core_compiler,
            '--disjoint-compiler-dir',a.disjoint_compiler_dir,'--output',native],600)
        command('native-independent-readback',py+[root/'tests/task_pair_rusage_build_support.py','--verify-only',native/'report.json'],300)
        command('images-build',py+[root/'tests/task_pair_rusage_normal_guest_build_support.py',
            '--native-report',native/'report.json','--output',images],900)
        command('model-prepare',py+[root/'tests/test_task_pair_rusage_normal_guest.py',
            '--image-report',images/'report.json','--prepare-only','--output',prepared],600)
        command('model-independent-readback',py+[root/'tests/test_task_pair_rusage_normal_guest.py','--verify-prepared',prepared],600)
        command('normal-pc-q35-guests',py+[root/'tests/test_task_pair_rusage_normal_guest.py',
            '--image-report',images/'report.json','--qemu-binary',a.qemu,'--output',guests],900)
        command('guest-independent-readback',py+[root/'tests/test_task_pair_rusage_normal_guest.py','--verify-existing',guests],600)
        observed=json.loads((guests/'report.json').read_bytes())
        assert observed['status']=='PASS' and observed['guest_executions']==32 and observed['actual_owner_entry_calls']==240
        assert observed['bounded_task_pair_runtime_qualified'] and not observed['development_filtered']
        after=sources();assert before==after;save(output/'sources-after.json',after)
        assert identity(a.core_compiler)==compiler and identity(a.qemu)==qemu and identity(a.qemu_binary)==binary
        state.update(status='PASS',guest_executions=32,actual_owner_entry_calls=240,
            bounded_task_pair_runtime_qualified=True,source_checks=after,guest_report=identity(guests/'report.json'))
    except BaseException as e:
        state.update(status='FAIL',error=repr(e),actual_total_entries_known=False);traceback.print_exc();raise
    finally:
        state.update(commands=rows,elapsed_seconds=time.monotonic()-start);save(output/'report.json',state)
if __name__=='__main__':main()
