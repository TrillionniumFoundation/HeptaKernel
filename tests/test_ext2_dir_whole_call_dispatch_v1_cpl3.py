#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact retained-provider link, new native dispatcher compiles and guest run.

A prior R2 archive supplies only immutable source/compiler/provider inputs.
No prior guest result is assigned to this graph. The new dispatcher is actually
compiled twice, both link images are rechecked, the original capacity proof
runs on each new ELF, and both chosen boards execute new read-only guests.
"""
from __future__ import annotations
import argparse,gzip,hashlib,json,subprocess,sys,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('CPL3 qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_whole_call_dispatch_v1_cpl3_build as build
import ext2_dir_whole_call_dispatch_v1_cpl3_observer as observer
import ext2_dir_whole_call_dispatch_v1_cpl3_stack as stack
import test_ext2_dir_whole_call_cpl3 as original
identity,sha,write=build.identity,build.sha,build.write_json
SCHEMA='heptakernel.directory-whole-call-dispatch-v1-cpl3.v1'
CAPSULE_SHA='5b21030b84fd8c9c2dfb0d76c0400e16a0eb9135ab3955856b5880e3f730ad3c'
MANIFEST_SHA='f2d14a0abe0fb737b5ad9c8d5ac68de6272d2f2635fc2521efcb73598f20194d'
ORIGINAL_GRAPH_SHA='90ec8bf9ed074c1f34fbed29ab66c227e17f30feaea5e61261cc01d78c0610b6'
PUBLISHED_DISPATCH_OBJECT_SHA='ab8a0f76827e810610f563f2bba5f530d0e355c0b72cabca524837b4a5dc2150'
command_for=original.command_for

def source_paths():
    return sorted(set(build.source_paths())|set(stack.source_paths())|
        {Path(__file__).resolve(),Path(observer.__file__).resolve(),
        ROOT/'tests/test_ext2_dir_whole_call_dispatch_v1_cpl3_controls.py',
        ROOT/'tools/recover_ext2_dir_whole_call_dispatch_v1_cpl3.py'})

def source_binding():
    return {str(p.relative_to(ROOT)):identity(p) for p in source_paths()}

def freeze_sources(output,sources):
    for name,row in sources.items():
        p=ROOT/name;data=p.read_bytes()
        assert identity(p)==row
        dest=output/'inputs'/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
        assert dest.read_bytes()==data

def verify_sources(report):
    assert source_binding()==report['sources']
    for name,row in report['sources'].items():
        assert (Path(report['output'])/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()

def retained_graph(capsule,manifest,extract,output):
    assert identity(capsule)['sha256']==CAPSULE_SHA
    assert identity(manifest)['sha256']==MANIFEST_SHA
    rows=json.loads(gzip.decompress(manifest.read_bytes()))['files']
    unchanged_sources={n.removeprefix('source/'):v for n,v in rows.items() if n.startswith('source/')}
    assert len(unchanged_sources)==329
    for name,v in unchanged_sources.items():
        current=identity(ROOT/name)
        assert (current['sha256'],current['bytes'])==(v['sha256'],v['bytes'])
    old=extract/'runs/graph-r1/report.json'
    assert identity(old)['sha256']==ORIGINAL_GRAPH_SHA
    graph=json.loads(old.read_bytes());assert graph['status']=='COMPILED' and set(graph['objects'])==set(build.ORDER)
    # Resolve only exact immutable archive members; original absolute paths
    # never act as current filesystem lookup locations.
    by_path={};by_digest={}
    for name,row in rows.items():
        by_path.setdefault(row['original_path'],[]).append((name,row))
        by_digest.setdefault((row['sha256'],row['bytes']),[]).append((name,row))
    def resolve(value):
        candidates=by_path.get(value['path'],[])+by_digest.get((value['sha256'],value['bytes']),[])
        # The public R2 manifest includes duplicate exact source aliases;
        # identity here is full-byte SHA-256 and length, never the old path.
        for name,row in candidates:
            path=extract/name
            if not path.is_file():continue
            if (row['sha256'],row['bytes'])!=(value['sha256'],value['bytes']):continue
            actual=identity(path)
            assert (actual['sha256'],actual['bytes'])==(value['sha256'],value['bytes'])
            return actual
        raise AssertionError(('unresolved exact archived member',value['sha256'],value['bytes']))
    objects={}
    for name,record in graph['objects'].items():
        if name=='copyout':continue
        objects[name]={k:resolve(record[k]) for k in ('object','linked_object','source','compiler')}
        objects[name].update(binding=record['binding'],compile_outputs=[resolve(v) for v in record['compile_outputs']],
            identical_real_compilations=record['identical_real_compilations'])
    compiler=resolve(graph['objects']['copyout']['compiler'])
    subject=build.caller.compile_source(output/'dispatcher',Path(compiler['path']))
    assert subject['object']['sha256']==PUBLISHED_DISPATCH_OBJECT_SHA
    objects['copyout']=dict(object=subject['object'],linked_object=subject['object'],
        source=subject['source'],compiler=subject['compiler'],binding=subject['contract'],
        identical_real_compilations=2,compile_outputs=[r['stdout'] for r in subject['runs']])
    result=dict(status='BOUND',linked_object_count=15,objects=objects,dispatcher_compile=subject,
        actual_subject_compilations=2,retained_original_provider_objects=14,
        original_provider_fresh_compiles_claimed=False,old_guest_results_credited=False,
        exact_original_source_closure_matches_current=len(unchanged_sources),
        original_graph_sha256=ORIGINAL_GRAPH_SHA,capsule_sha256=CAPSULE_SHA,manifest_sha256=MANIFEST_SHA)
    result['ordinary_bindings']=build.verify_graph(result)
    write(output/'graph.json',result)
    return result

def verify_build(built, case, graph):
    case=build.apply_user(case,built['user'])
    build.verify_graph(graph)
    for key in ('observer', 'linked', 'image'):
        assert identity(built[key]['path']) == built[key]
    for row in built['inputs']['input_files'].values():
        assert identity(row['path']) == row
    assert built['image_input'] == dict(bytes=len(case['image']), sha256=sha(case['image']))
    actual = build.executable_binding(graph['objects'], Path(built['linked']['path']).read_bytes(),
        Path(built['image']['path']).read_bytes(), case)
    assert actual == built['binding']


def run_board(output, board, case, built, graph, qemu):
    case=build.apply_user(case,built['user'])
    output.mkdir()
    disk, debug, trace = (output/name for name in ('filesystem.ext2', 'debug.log', 'trace.bin'))
    report = dict(status='FAIL', board=board, case=case['name'], guest_launch_attempted=False,
        guest_process_started=False, guest_return_code=None, timed_out=False,
        readonly_disk=True, networking_enabled=False, injected_providers=False)
    save = lambda: write(output/'report.json', report)
    try:
        verify_build(built, case, graph)
        disk.write_bytes(case['image']); disk.chmod(0o400)
        report['disk'] = identity(disk)
        argv = command_for(output, board, built, qemu)
        command = dict(argv=argv, cwd=str(ROOT), timeout_seconds=600, started_unix=time.time())
        write(output/'qemu.command.json', command)
        report.update(command=command, guest_launch_attempted=True, guest_process_started=None); save()
        stdout, stderr = b'', b''
        try:
            process = subprocess.Popen(argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            report['guest_process_started'] = True; save()
            try:
                stdout, stderr = process.communicate(timeout=600)
            except BaseException as error:
                if process.poll() is None: process.kill()
                stdout, stderr = process.communicate()
                report.update(guest_return_code=process.returncode,
                    timed_out=isinstance(error, subprocess.TimeoutExpired))
                raise
            report['guest_return_code'] = process.returncode
        finally:
            (output/'qemu.stdout').write_bytes(stdout); (output/'qemu.stderr').write_bytes(stderr)
            report.update(finished_unix=time.time(), final_disk=identity(disk),
                disk_unchanged=disk.read_bytes() == case['image'])
            for name, path in (('trace', trace), ('debug', debug)):
                if path.exists(): report[name] = identity(path)
            save()
        assert process.returncode == 33, (board, case['name'], process.returncode, stderr)
        assert debug.read_bytes() == b'DIRDISPATCH1_PASS\n', debug.read_bytes()
        result = observer.observe(trace.read_bytes(), case, built['binding'],
            Path(built['linked']['path']).read_bytes())
        assert report['disk'] == report['final_disk'] and report['disk_unchanged']
        verify_build(built, case, graph)
        report.update(status='PASS', observation=result)
    except BaseException as error:
        report['error'] = repr(error); raise
    finally: save()
    return report



def run(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    sources=source_binding()
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),sources=sources,
        builds={},guest_results=[],actual_guest_executions=0,actual_subject_compilations=0,
        default_runtime_integrated=False,cpl3_entry_qualified=False,full_linux_acceptance='HOLD')
    save=lambda:write(output/'report.json',report)
    save()
    freeze_sources(output,sources)
    try:
        graph=retained_graph(args.capsule.resolve(),args.manifest.resolve(),args.extract.resolve(),output)
        report['graph']=identity(output/'graph.json');report['actual_subject_compilations']=2
        save()
        core=args.extract.resolve()/'dependencies/compilers/core/native-compiler-rebuilt-2'
        assert identity(core)['sha256']=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
        gate_library,gate,gate_receipt=build.common.make_gate(core,output/'gate')
        report['gate']=gate_receipt
        report['admission']=build.base.admit_ordinary(output/'admission',graph,gate)
        save()
        if not args.link_only:
            assert args.qemu and args.qemu_binary
            report['qemu']=build.fd_runner.qemu_qualification(args.qemu,args.qemu_binary);save()
        for n in ('builds','stack','guests'):(output/n).mkdir()
        for case in observer.cases():
            verify_sources(report)
            built=build.link_case(output/'builds'/case['name'],case,graph)
            proof=stack.prove(output/'graph.json',output/'builds'/case['name']/'report.json',
                output/'stack'/case['name'])
            assert proof['status']=='PASS' and proof['native']['required_with_margin']<=262144
            report['builds'][case['name']]=built;save()
            print(json.dumps(dict(case=case['name'],linked_stack='PASS',
                required_with_margin=proof['native']['required_with_margin'])),flush=True)
            if not args.link_only:
                with ThreadPoolExecutor(max_workers=2) as executor:
                    jobs=[executor.submit(run_board,output/'guests'/(case['name']+'-'+board),
                        board,case,built,graph,str(args.qemu.resolve())) for board in ('pc','q35')]
                    errors=[]
                    for job in jobs:
                        try:job.result()
                        except BaseException as error:errors.append(error)
                report['guest_results']=[json.loads(p.read_bytes()) for p in sorted((output/'guests').glob('*/report.json'))]
                report['actual_guest_executions']=sum(r['guest_process_started'] is True for r in report['guest_results'])
                save()
                if errors:raise errors[0]
            verify_sources(report)
        assert len(report['builds'])==10
        if args.link_only:
            report.update(status='LINKED',linked_stack_qualified=True,cpl3_entry_qualified=False)
        else:
            assert len(report['guest_results'])==20 and all(r['status']=='PASS' for r in report['guest_results'])
            report.update(status='PASS',linked_stack_qualified=True,cpl3_entry_qualified=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report

def verify_saved(report_path,output):
    output.mkdir(parents=True,exist_ok=False)
    report=json.loads(report_path.read_bytes())
    assert report['schema']==SCHEMA and report['status']=='PASS'
    verify_sources(report)
    graph_path=Path(report['graph']['path'])
    assert identity(graph_path)==report['graph']
    graph=json.loads(graph_path.read_bytes());build.verify_graph(graph)
    results=[]
    for case in observer.cases():
        built=report['builds'][case['name']];verify_build(built,case,graph)
        link=Path(built['linked']['path']).parent/'report.json'
        decoder=Path(report['output'])/'stack'/case['name']/'objdump.stdout'
        saved_stack=stack.prove(graph_path,link,output/('stack-'+case['name']),decoder)
        assert saved_stack['status']=='PASS' and saved_stack['new_decoder_invocations']==0
        actual_case=build.apply_user(case,built['user'])
        for board in ('pc','q35'):
            guest=next(g for g in report['guest_results'] if g['case']==case['name'] and g['board']==board)
            assert guest['status']=='PASS' and guest['guest_process_started'] and guest['guest_return_code']==33
            assert not guest['timed_out'] and guest['readonly_disk'] and not guest['networking_enabled']
            assert guest['disk']==guest['final_disk'] and identity(guest['disk']['path'])==guest['disk']
            assert Path(guest['disk']['path']).read_bytes()==actual_case['image']
            assert identity(guest['debug']['path'])==guest['debug']
            assert Path(guest['debug']['path']).read_bytes()==b'DIRDISPATCH1_PASS\n'
            assert identity(guest['trace']['path'])==guest['trace']
            actual=observer.observe(Path(guest['trace']['path']).read_bytes(),actual_case,built['binding'],
                Path(built['linked']['path']).read_bytes())
            assert actual==guest['observation']
            results.append(dict(case=case['name'],board=board,native_returns=actual['native_returns'],
                capture_entries=actual['actual_cpl3_capture_entries'],user_returns=actual['actual_cpl3_user_returns']))
    assert len(results)==20
    verify_sources(report)
    result=dict(status='PASS',verified_saved_guests=20,verified_saved_stacks=10,
        new_guest_executions=0,new_compiler_invocations=0,new_native_calls=0,results=results,
        report=identity(report_path))
    write(output/'report.json',result)
    return result

def main():
    parser=argparse.ArgumentParser()
    for n in ('capsule','manifest','extract'):
        parser.add_argument('--'+n,type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--verify-saved',type=Path)
    parser.add_argument('--link-only',action='store_true')
    parser.add_argument('--qemu',type=Path)
    parser.add_argument('--qemu-binary',type=Path)
    args=parser.parse_args()
    if args.verify_saved:
        result=verify_saved(args.verify_saved.resolve(),args.output.resolve())
        print(json.dumps(dict(status=result['status'],verified_saved_guests=result['verified_saved_guests'],
            new_guest_executions=0)))
    else:
        assert args.capsule and args.manifest and args.extract
        result=run(args)
        print(json.dumps(dict(status=result['status'],builds=len(result['builds']),
            actual_compiles=result['actual_subject_compilations'],actual_guests=result['actual_guest_executions'])))

if __name__=='__main__':main()
