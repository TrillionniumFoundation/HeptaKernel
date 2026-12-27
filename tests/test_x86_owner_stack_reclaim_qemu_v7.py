#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual PC/Q35 owned-task lifecycle, native reclaim, and genuine phase dumps."""
from __future__ import annotations
import argparse,json,os,shutil,socket,subprocess,sys,time,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import x86_owner_stack_reclaim_v7 as v7
import test_x86_owner_registration_retire_qemu_v6 as prior
require,identity,read,write=v7.require,v7.identity,v7.read,v7.write
SCHEMA='heptakernel.owner-stack-reclaim-qemu.v7'
DEBUG={'native':b'TRHSP','wrong-generation':b'TRHN','live-frame-root':b'TRHR','old-stack-target':b'TRX'}


def source_inputs(repository):
    result=prior.source_inputs(repository)
    paths=[Path(__file__),Path(v7.__file__),Path(repository)/v7.SOURCE,Path(repository)/v7.FIXTURE,
           Path(repository)/v7.LINKER,Path(repository)/v7.RECYCLE,
           Path(repository)/'tests/test_x86_owner_stack_reclaim_v7.py']
    for path in paths:
        if path.is_file():result[str(path.resolve())]=identity(path)
    return dict(sorted(result.items()))


def command(machine,built,tools,folder,fd):
    return prior.command(machine,built,tools,folder,fd)


def run_machine(machine,built,tools,folder,report,timeout=120):
    original=v7.v5.MODULES['test_x86_owner_current_frame_qemu']
    trace=v7.v5.MODULES['x86_owner_current_frame_guest_evidence']
    folder.mkdir();parent,child=socket.socketpair();process=monitor=None
    stdout,stderr=(folder/'qemu.stdout').open('wb'),(folder/'qemu.stderr').open('wb')
    fd=child.fileno();argv=command(machine,built,tools,folder,fd)
    launch=dict(machine=machine,case=built['case'],command=argv,qmp_fd=fd,started_monotonic_ns=time.monotonic_ns(),
        timeout_seconds=timeout,image=built['image'],points=built['binding']['points'])
    write(folder/'launch.json',launch)
    record=dict(launch=identity(folder/'launch.json'),snapshots=[],poll_commands=[],actual_process_started=False,
        **{k:launch[k] for k in ('machine','case','command','started_monotonic_ns','timeout_seconds')})
    report['guest_attempts'].append(record)
    try:
        process=subprocess.Popen(argv,stdout=stdout,stderr=stderr,pass_fds=(fd,));record['actual_process_started']=True
        child.close();monitor=original.QMP(parent,folder/'qmp.jsonl',folder/'qmp-wire.jsonl')
        require(monitor.command('stop')=={},'QMP initial stop failed')
        require(monitor.command('cont')=={},'QMP initial cont failed')
        deadline=time.monotonic()+timeout
        def await_debug(wanted):
            while time.monotonic()<deadline:
                require(process.poll() is None,'Native lifetime guest exited before observation')
                debug=(folder/'debug.log').read_bytes() if (folder/'debug.log').exists() else b''
                require(wanted.startswith(debug),'Guest failure or missed finite phase: '+repr(debug)+' expected '+repr(wanted))
                if debug==wanted:return
                time.sleep(0.005)
            raise ValueError('Guest lifetime phase did not arrive before the deadline')
        def capture(phase):
            require(monitor.command('stop')=={},'QMP phase stop failed')
            cpu=monitor.human('info registers');status=monitor.command('query-status');pic=monitor.human('info pic')
            require(status['running'] is False and status['status']=='paused','Guest phase was not paused')
            snapshot=dict(phase=phase,cpu_text=cpu,cpu=trace.cpu_state(cpu),pic_text=pic,
                          stopped_monotonic_ns=time.monotonic_ns(),dumps=[])
            record['snapshots'].append(snapshot);s=built['binding']['symbols']
            for name,address,size in [('image',s['__kernel_start'],s['__bss_start']-s['__kernel_start']),
                ('bss',s['__bss_start'],s['__bss_end']-s['__bss_start'])]:
                snapshot['dumps'].append(monitor.dump(address,size,folder/(phase+'-'+name+'.bin'),name))
            # A missed PAUSE is an original FAIL, with actual registers/dumps
            # retained. Never synthesize a snapshot or infer it from completion.
            v7.snapshot_bytes(snapshot,built['binding'],phase)
        await_debug(b'TR');capture('pre')
        require(monitor.command('cont')=={},'QMP resume from pre-reclaim failed')
        if built['case']=='native':
            await_debug(b'TRHS');capture('scrub')
            require(monitor.command('cont')=={},'QMP resume from scrub failed')
        await_debug(DEBUG[built['case']]);time.sleep(0.01);capture('final')
        require(monitor.command('quit')=={},'QMP quit failed')
        record['returncode']=process.wait(timeout=10);require(record['returncode']==0,'QEMU quit exit differs')
    except Exception as exc:record['error']=str(exc);raise
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        record['process_returncode']=process.returncode if process else None
        if monitor:monitor.close()
        else:parent.close()
        child.close();stdout.close();stderr.close();record['finished_monotonic_ns']=time.monotonic_ns()
        for key,name in [('qmp_journal','qmp.jsonl'),('qmp_wire','qmp-wire.jsonl'),('hardware_log','hardware.log'),
            ('stdout','qemu.stdout'),('stderr','qemu.stderr'),('debug','debug.log')]:
            if (folder/name).is_file():record[key]=identity(folder/name)
        write(folder/'machine.json',record)
    return record


def verify_machine(record,built,tools):
    protocol=v7.v5.MODULES['runtime103_qmp_binding'];trace=v7.v5.MODULES['x86_owner_current_frame_guest_evidence']
    require(set(record)=={'launch','snapshots','poll_commands','actual_process_started','machine','case','command',
        'started_monotonic_ns','timeout_seconds','returncode','process_returncode','finished_monotonic_ns',
        'qmp_journal','qmp_wire','hardware_log','stdout','stderr','debug'},'Guest record inventory differs')
    launch=protocol.strict_json(read(record['launch']));folder=Path(record['launch']['path']).parent
    for key,name in [('qmp_journal','qmp.jsonl'),('qmp_wire','qmp-wire.jsonl'),('hardware_log','hardware.log'),
        ('stdout','qemu.stdout'),('stderr','qemu.stderr'),('debug','debug.log')]:
        require(record[key]['path']==str(folder/name),'Guest artifact role changed')
    require(protocol.strict_json((folder/'machine.json').read_bytes())==record,'Saved machine record differs')
    require(record['actual_process_started'] is True and record['returncode']==record['process_returncode']==0 and
        record['machine'] in ('pc','q35') and record['case']==built['case'] and record['poll_commands']==[] and
        0<record['timeout_seconds']<=180 and set(launch)=={'machine','case','command','qmp_fd','started_monotonic_ns','timeout_seconds','image','points'} and
        type(launch['qmp_fd']) is int and launch['qmp_fd']>=3 and launch['image']==built['image'] and
        launch['points']==built['binding']['points'] and all(record[k]==launch[k] for k in
        ('machine','case','command','started_monotonic_ns','timeout_seconds')),'Invalid actual guest launch/exit binding')
    require(record['command']==command(record['machine'],built,tools,folder,launch['qmp_fd']),'Actual QEMU command differs')
    require(not read(record['stdout']) and not read(record['stderr']) and read(record['debug'])==DEBUG[built['case']],
            'Actual debug or process diagnostics differ')
    qmp=trace.qmp_binding(record)
    rows=[protocol.strict_json(line) for line in read(record['qmp_journal']).splitlines()];pending={}
    for row in rows:
        value=row['value']
        if row['kind']=='request':pending[value['id']]=value
        elif row['kind']=='response' and 'return' in value:
            request=pending.pop(value['id'])
            if request['execute'] in ('qmp_capabilities','stop','cont','quit'):
                require(value['return']=={},'Nonempty QMP control acknowledgement')
    require(not pending,'Unanswered QMP request')
    phases=['pre','scrub','final'] if built['case']=='native' else ['pre','final']
    require([s['phase'] for s in record['snapshots']]==phases,'Actual physical phase ordering differs')
    for snapshot in record['snapshots']:
        for dump in snapshot['dumps']:
            require(dump['file']['path']==str(folder/(snapshot['phase']+'-'+dump['name']+'.bin')),
                    'Physical phase artifact belongs to another run or stop')
    executed=v7.execution(read(record['hardware_log']),built['binding'],record['snapshots'][0]['cpu'])
    observed=v7.physical(record['snapshots'],built['binding'],executed)
    return dict(status='PASS',machine=record['machine'],case=record['case'],qmp=qmp,execution=executed,
        physical=observed,actual_guest_executions=1,actual_hardware_irqs=8,
        closed_caller_physical_reclamation_claimed=built['case']=='native')


def census(folder):return prior.census(folder)


def verify(report,repository):
    require(report['schema']==SCHEMA and report['status']=='PASS','Lifetime report is not PASS')
    require(type(v7.OBJECT_SHA256) is str and len(v7.OBJECT_SHA256)==64,'Combined native provider was not qualified')
    require(report['sources']==source_inputs(repository),'Frozen lifetime source closure changed')
    require(set(report['tools'])=={'cc','ld','objcopy','objdump','nm','readelf','python','qemu','qemu_binary'},'Tool inventory changed')
    for row in report['tools'].values():read(row)
    require(report['tools']['python']==identity(Path(sys.executable).resolve()),'Active Python identity changed')
    require(Path(report['compiler']['path']).name==Path(report['rf_compiler']['path']).name=='compiler-rebuilt-2' and
        report['compiler']['sha256']=='b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78' and
        report['rf_compiler']['sha256']=='79002b59b2fc6ad16a2a3a450935f9b3e70c1648df6549a88c391bca3cbf50cd',
        'Exact native compiler execution role changed')
    require(report['source_derivation']==v7.source_binding(repository),'Native source relation changed')
    require(report['base_qualification']==prior.recycle.bootstrap.validate_compiler(Path(report['compiler']['path']).parent),
        'Base compiler qualification changed')
    rf=v7.v5.MODULES['bootstrap_hia_kernel_rf']
    require(report['rf_qualification']==rf.validate_compiler(Path(report['rf_compiler']['path']).parent),'RF compiler changed')
    read(report['compiler']);read(report['rf_compiler'])
    require(report['qemu_runtime']==prior.recycle.qemu_runtime(report['qemu_runtime']['directory']),'Pinned QEMU capsule changed')
    require(report['tools']['qemu']==report['qemu_runtime']['wrapper'] and report['tools']['qemu_binary']==report['qemu_runtime']['binary'],
        'Actual QEMU command does not use the retained capsule')
    for row in report['artifacts'].values():read(row)
    cases,machines=report['selection']['cases'],report['selection']['machines']
    require(cases and len(cases)==len(set(cases)) and all(x in v7.CASES for x in cases) and
        machines and len(machines)==len(set(machines)) and all(x in ('pc','q35') for x in machines),'Invalid campaign selection')
    require(report['actual_compiler_executions']==len(report['compiler_attempts'])==12+2*len(cases) and
        all(x['actual_process_started'] is True and x['returncode']==0 and not read(x['stderr']) for x in report['compiler_attempts']),
        'Actual native compiler execution inventory differs')
    require(report['actual_guest_executions']==len(report['guest_attempts'])==len(cases)*len(machines),
        'Actual guest execution inventory differs')
    require([b['case'] for b in report['builds']]==cases,'Build case inventory differs')
    root=Path(report['output_root'])
    require(root.parent==Path(report['execution_root']) and report['artifacts']==census(root),'Complete evidence census changed')
    require(set(report['shared_providers'])=={'schedule','restore','irq','old_owner','prior_registration','recycler'},
            'Shared provider roles changed')
    original=v7.v5.MODULES['test_x86_owner_current_frame_qemu'];attempts=[]
    for name,(source,source_hash,object_hash,renames) in original.PROVIDERS.items():
        native=(Path(repository)/source).read_bytes();require(v7.sha(native)==source_hash,'Frozen provider source changed')
        compiler=report['rf_compiler']['path'] if name=='irq' else report['compiler']['path']
        attempts+=v7.v6.verify_provider(report['shared_providers'][name],native,compiler,root/'shared'/name,renames,report['tools'],object_hash)
    extras=[('old_owner',(Path(repository)/v7.v6.PARENT_SOURCE).read_bytes(),v7.v6.aliases(repository),
             'dd0896a43748b0f7f5c9c94f13382a7ef1998b872067aa09f695d05beff490f8'),
            ('prior_registration',(Path(repository)/v7.v6.SOURCE).read_bytes(),{},v7.v6.OBJECT_SHA256['native']),
            ('recycler',v7.alpha.normalize((Path(repository)/v7.RECYCLE).read_text())[0].encode(),{},None)]
    for name,source,renames,wanted in extras:
        attempts+=v7.v6.verify_provider(report['shared_providers'][name],source,report['compiler']['path'],
            root/'shared'/name,renames,report['tools'],wanted)
    results=[]
    for built in report['builds']:
        case=built['case'];folder=root/case
        require(set(built['providers'])=={'schedule','restore','irq','owner'} and
            all(built['providers'][k]==report['shared_providers'][k] for k in ('schedule','restore','irq')),
            'Actual case provider assignment differs')
        for key,name in [('fixture','observer.S'),('observer','observer.o'),('guest','guest.elf'),('image','guest32.elf')]:
            require(built[key]['path']==str(folder/name),'Case artifact role differs')
        require(read(built['fixture']).decode()==v7.fixture_text((Path(repository)/v7.v6.FIXTURE).read_text(),case,repository),
            'Actual compiled fixture differs from the exact case')
        expected=(Path(repository)/v7.SOURCE).read_bytes()
        attempts+=v7.v6.verify_provider(built['providers']['owner'],expected,report['compiler']['path'],folder/'owner',
            v7.aliases(repository),report['tools'],v7.OBJECT_SHA256)
        require(built['provider_relation']==v7.provider_relation(built['providers']['owner'],report['shared_providers'],report['tools']),
                'Complete provider relation differs')
        with tempfile.TemporaryDirectory(prefix='v7-replay-',dir=report['execution_root']) as temporary:
            v7.replay_image(built,repository,report['tools'],Path(temporary)/case)
        rebound=v7.image_binding(built['guest']['path'],built['image']['path'],built['observer']['path'],
            built['providers'],repository,report['tools'],case)
        require(rebound==built['binding'],'Complete physical/native/caller image binding changed')
        runs=[r for r in report['guest_attempts'] if r['case']==case]
        require([r['machine'] for r in runs]==machines,'Machine case assignment differs')
        for record in runs:
            require(record['launch']['path']==str(root/(case+'-'+record['machine'])/'launch.json'),
                    'Actual guest case/machine path assignment differs')
            results.append(verify_machine(record,built,report['tools']))
    require(attempts==report['compiler_attempts'],'Native compiler attempts reordered or substituted')
    require(results==report['results'],'Saved physical/execution conclusions differ')
    return dict(status='PASS',actual_guest_executions=report['actual_guest_executions'],
        actual_compiler_executions=report['actual_compiler_executions'],replay_new_guest_executions=0,
        replay_new_hia_compiler_executions=0,replay_assembly_executions=len(cases),replay_link_executions=len(cases),
        replay_conversion_executions=len(cases),full_pc_q35_campaign=cases==list(v7.CASES) and machines==['pc','q35'],
        closed_caller_only=True,production_default_changed=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir',type=Path);parser.add_argument('--rf-compiler-dir',type=Path)
    parser.add_argument('--qemu-runtime',type=Path);parser.add_argument('--output',type=Path)
    parser.add_argument('--cases',nargs='+',choices=v7.CASES,default=list(v7.CASES))
    parser.add_argument('--machines',nargs='+',choices=('pc','q35'),default=['pc','q35'])
    parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args();v7.v5.configure(ROOT)
    if args.verify_report:
        print(json.dumps(verify(json.loads(args.verify_report.read_bytes()),ROOT),sort_keys=True));return
    require(all((args.compiler_dir,args.rf_compiler_dir,args.qemu_runtime,args.output)),'Missing campaign paths')
    output=args.output.resolve();require(not output.exists(),'Use a fresh output directory');output.mkdir(parents=True)
    qemu=prior.recycle.qemu_runtime(args.qemu_runtime)
    selected={n:identity(Path(shutil.which(n)).resolve()) for n in ('cc','ld','objcopy','objdump','nm','readelf')}
    selected.update(python=identity(Path(sys.executable).resolve()),qemu=qemu['wrapper'],qemu_binary=qemu['binary'])
    report=dict(schema=SCHEMA,status='FAIL',execution_root=str(output.parent),output_root=str(output),sources=source_inputs(ROOT),
        source_derivation=v7.source_binding(ROOT),tools=selected,compiler=identity(args.compiler_dir.resolve()/'compiler-rebuilt-2'),
        rf_compiler=identity(args.rf_compiler_dir.resolve()/'compiler-rebuilt-2'),
        base_qualification=prior.recycle.bootstrap.validate_compiler(args.compiler_dir.resolve()),
        rf_qualification=v7.v5.MODULES['bootstrap_hia_kernel_rf'].validate_compiler(args.rf_compiler_dir.resolve()),
        qemu_runtime=qemu,selection=dict(cases=args.cases,machines=args.machines),compiler_attempts=[],guest_attempts=[],
        builds=[],results=[],actual_compiler_executions=0,actual_guest_executions=0,closed_caller_only=True)
    try:
        shared=v7.shared_providers(ROOT,report['compiler']['path'],report['rf_compiler']['path'],output/'shared',report['compiler_attempts'],selected)
        report['shared_providers']=shared
        for case in args.cases:
            built=v7.build_case(ROOT,case,report['compiler']['path'],shared,output/case,report['compiler_attempts'],selected)
            report['builds'].append(built)
            for machine in args.machines:
                row=run_machine(machine,built,selected,output/(case+'-'+machine),report)
                result=verify_machine(row,built,selected);report['results'].append(result)
                print(json.dumps(dict(case=case,machine=machine,status='PASS',
                    reclaimed_pages=result['physical']['reclaimed_body_pages'])),flush=True)
        report['actual_compiler_executions']=sum(x['actual_process_started'] for x in report['compiler_attempts'])
        report['actual_guest_executions']=sum(x['actual_process_started'] for x in report['guest_attempts'])
        report['artifacts']=census(output);report['status']='PASS'
        replay=verify(report,ROOT)
    except Exception as exc:report['status']='FAIL';report['error']=str(exc);raise
    finally:
        report['actual_compiler_executions']=sum(x['actual_process_started'] for x in report['compiler_attempts'])
        report['actual_guest_executions']=sum(x['actual_process_started'] for x in report['guest_attempts'])
        report['artifacts']=census(output);write(output/'report.json',report)
    print(json.dumps(replay,sort_keys=True))


if __name__=='__main__':main()
