#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute unchanged exec-fetch and two-stage exec-prepare recipes.

The producer records EXECUTED after original mains and whole-object binding.
Independent saved-catalog qualification uses a separate reader and receipt.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
if sys.flags.optimize or not __debug__:
    raise SystemExit('Original exec acquisition requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_descriptors_support as roots
require,identity,read=roles.require,roles.identity,roles.read_receipt
SCRIPTS=('tests/test_disk_init_exec_fetch.py','tests/disk_init_exec_prepare_build_support.py',
         'tests/test_disk_init_exec_prepare.py')
TARGETS=('test-native-disk-init-exec-fetch','test-native-disk-init-exec-prepare')


def select(path):
    candidate,matrix,built,binding=roles.select(path)
    original=candidate.BASELINE_ROOT.resolve();base=roles.strict_json(read(binding['baseline_report']))
    modules={}
    for index,name in enumerate(SCRIPTS):
        require((original/name).read_bytes()==(ROOT/name).read_bytes(),'Original execution source changed: '+name)
        modules[name]=roles.load_module('_exec_acquire_original_'+str(index),original/name)
        require(modules[name].ROOT==original,'Exec acquisition original source role changed')
    wrapper=roles.load_module('_exec_acquire_original_wrapper',original/native.ORIGINAL_WRAPPER)
    require(wrapper.ROOT==original and wrapper.retained is candidate.runtime,'Original wrapper verifier changed')
    recipes={}
    for target in TARGETS:
        found=[]
        for root in (original,ROOT):
            text=(root/'tools/disk_init_runtime.mk').read_text().replace('\\\n',' ')
            rows=re.findall(r'^'+re.escape(target)+r':([^\n]*)\n((?:\t[^\n]*\n)+)',text,re.M)
            require(len(rows)==1 and rows[0][0].split()==['disk-init-runtime'],'Exec target dependencies changed')
            found.append(dict(prerequisites=['disk-init-runtime'],commands=[' '.join(x.split()) for x in rows[0][1].splitlines()]))
        require(found[0]==found[1],'Original/current exec recipe differs')
        recipes[target]=found[0]
    require(len(recipes[TARGETS[0]]['commands'])==1 and len(recipes[TARGETS[1]]['commands'])==2,
            'Complete original three-stage recipe is required')
    compilers={name:base['native']['compiler_identities'][name] for name in ('core','views','disjoint')}
    for row in compilers.values():read(row)
    sources=roles.source_inputs(candidate,matrix,built,Path(__file__))
    paths=set(candidate.runtime.source_paths())|roots.module_sources(wrapper,original)
    for module in modules.values():paths|=roots.module_sources(module,original)
    for p in sorted(paths):
        name=str(p.relative_to(original))
        if name!='tools/disk_init_runtime.mk':require(p.read_bytes()==(ROOT/name).read_bytes(),'Unreviewed original dependency: '+name)
        sources[str(p)]=identity(p)
    for p in (Path(native.__file__),Path(roots.__file__),Path(roots.trace.__file__),native.WORKFLOW,ROOT/'tools/disk_init_runtime.mk'):
        sources[str(p.resolve())]=identity(p)
    return candidate,matrix,built,base,original,binding,modules,recipes,compilers,dict(sorted(sources.items()))


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'Use -I -S -B')
    candidate,matrix,built,base,original,binding,modules,recipes,compilers,sources=select(args.runtime_report)
    output=roots.admit_output(args.output,roots.protected_output_roots(built,base,sources,compilers))
    output.mkdir(parents=True,exist_ok=False)
    env=dict(PATH=os.environ['PATH'],TMPDIR=os.environ.get('TMPDIR','/tmp'))
    require(Path(env['TMPDIR']).is_absolute(),'Exec acquisition TMPDIR must be absolute')
    tools={name:identity(shutil.which(name)) for name in ('cc','ld','mke2fs','debugfs','e2fsck')}
    tools['python']=identity(sys.executable)
    report=dict(schema='heptakernel.runtime102-exec-acquire-producer.v1',status='FAIL',output=str(output),
        runtime_report=binding['runtime_report'],runtime_image=built['executable']['image'],selection=binding,
        recipes=recipes,compilers=compilers,tools=tools,source_inputs=sources,
        input_snapshots=candidate.save_inputs(output,sources),launches={},full_linux_acceptance='HOLD',
        runtime_qualified=False,default_profile_changed=False,full_runtime_consumer_matrix_qualified=False,
        native_catalog_independently_qualified=False,original_mains_executed=False,original_make_executed=False,
        validator_functions_replaced=False,historical_reports_rewritten=False,guest_executions=0,
        inputs_frozen_monotonic_ns=time.monotonic_ns(),actual_command=list(sys.orig_argv))
    children=[]
    def save():candidate.write_json(output/'report.json',report)
    def start(label,script,arguments,wrapped=True):
        command=[tools['python']['path'],'-I','-S','-B']
        if wrapped:
            command += [str(original/native.ORIGINAL_WRAPPER),'--profile','frozen-open',
                        '--profile-report',binding['baseline_report']['path'],'--']
        command += [str(original/script),*arguments]
        row=dict(command=command,cwd=str(original),environment=env,timeout_seconds=2400,
            automatic_retry=False,started_monotonic_ns=time.monotonic_ns(),timed_out=False,
            execution_mode='original-frozen-open-wrapper' if wrapped else 'original-direct-builder')
        stdout,stderr=output/(label+'.stdout'),output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            process=subprocess.Popen(command,cwd=original,env=env,stdout=out,stderr=err,start_new_session=True)
        row['pid']=process.pid;report['launches'][label]=row
        item=(process,row,stdout,stderr);children.append(item);save();return item
    def finish(item):
        process,row,stdout,stderr=item
        try:row['returncode']=process.wait(timeout=max(0,2400-(time.monotonic_ns()-row['started_monotonic_ns'])/1e9))
        except subprocess.TimeoutExpired:row['timed_out']=True;raise
        row.update(finished_monotonic_ns=time.monotonic_ns(),stdout=identity(stdout),stderr=identity(stderr))
        save();require(row['returncode']==0,'Original exec process failed: '+str(row['command']))
    try:
        baseline=binding['baseline_report']['path']
        common=['--runtime-report',baseline,'--core-compiler',compilers['core']['path'],
                '--disjoint-compiler-dir',str(Path(compilers['disjoint']['path']).parent)]
        fetch=start('fetch',SCRIPTS[0],[*common,'--output',str(output/'fetch')])
        prepare=start('prepare-build',SCRIPTS[1],[*common,'--views-compiler-dir',
            str(Path(compilers['views']['path']).parent),'--output',str(output/'prepare-native')],wrapped=False)
        finish(prepare)
        host=start('prepare-host',SCRIPTS[2],['--native-report',str(output/'prepare-native'/'report.json'),
            '--output',str(output/'prepare-host')])
        finish(fetch);finish(host)
        fetch_report=roles.strict_json((output/'fetch'/'report.json').read_bytes())
        prepare_report=roles.strict_json((output/'prepare-native'/'report.json').read_bytes())
        host_report=roles.strict_json((output/'prepare-host'/'report.json').read_bytes())
        require(fetch_report['status']==host_report['status']=='PASS' and prepare_report['status']=='COMPILED',
                'Original three-stage terminal reports differ')
        modules[SCRIPTS[0]].native.verify_coordinator(fetch_report['native'],base['native'])
        modules[SCRIPTS[1]].verify(prepare_report)
        whole=built['executable']['executable_binding']['images'][0]['native']
        report['new_graph_bindings']={}
        for label,component,count in [('fetch',fetch_report['native'],2),('prepare',prepare_report,3)]:
            records=native.bind_component(component['graph'],'usercopy_providers_report',whole)
            require(len(records)==count,'Exec acquisition component graph size differs')
            report['new_graph_bindings'][label]=dict(objects=records,shared_library=component['shared_library'])
        for row in (*sources.values(),*tools.values(),*compilers.values()):read(row)
        require(candidate.verify(binding['runtime_report']['path'],rerun_stack=True,rerun_baseline=True)==built,
                'Candidate changed during original execution')
        report.update(status='EXECUTED',original_mains_executed=True,actual_original_processes=3,
            original_reports={name:identity(output/name/'report.json') for name in ('fetch','prepare-native','prepare-host')},
            finished_monotonic_ns=time.monotonic_ns())
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        for process,row,stdout,stderr in children:
            if process.poll() is None:
                row['cancelled_by_producer']=True
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                process.wait()
            row['returncode']=process.returncode
            row.setdefault('finished_monotonic_ns',time.monotonic_ns())
            row.update(stdout=identity(stdout),stderr=identity(stderr))
        report['artifact_files']=native.census(output,('report.json',));save()
    print(json.dumps(dict(status=report['status'],actual_original_processes=3,
        native_catalog_independently_qualified=False,guest_executions=0,full_linux_acceptance='HOLD'),sort_keys=True))


if __name__=='__main__':main()
