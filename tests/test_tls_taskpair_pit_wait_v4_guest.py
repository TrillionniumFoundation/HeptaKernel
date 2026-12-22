#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run actual nonzero-TLS PIT retention after a real parent wait4 blocks."""
from __future__ import annotations
import argparse,ast,json,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'tests'),str(ROOT/'tools')]
import test_tls_taskpair_v2 as prior
import default_task_tls_authority_pit_v3_build_support as authority
import tls_taskpair_transfer_pit_v3_build_support as transfer
import test_default_task_pit_guest as zero
import author_tls_taskpair_pit_wait_v4_guest as fixture
from virtio_blk_legacy_support import elf,section_bytes_at
sha,identity=zero.sha,zero.identity
BOOT=ROOT/'tests/fixtures/tls_taskpair_pit_wait_v4.S'
IRQ=ROOT/'tests/fixtures/tls_taskpair_pit_wait_v4_irq.inc.S'
LINKER=ROOT/'tests/fixtures/tls_taskpair_v2.ld'
SCHEMA='heptakernel.tls-taskpair-pit-wait-v4-guest.v1'
REPORTS=('native','transport','authority','transfer','pit_guest')


def cases():
    return {'retain':dict(PIT_ROUNDS=2),'repeated':dict(PIT_ROUNDS=16),
        'direction-flags':dict(PIT_ROUNDS=8,PIT_FLAGS=0x602),
        'arithmetic-flags':dict(PIT_ROUNDS=8,PIT_FLAGS=0xad7),
        'schedule-control':dict(PIT_ROUNDS=2,PIT_STAY_SKIP_SCHEDULE=1),
        'pending-transfer-control':dict(PIT_ROUNDS=2,PIT_STAY_OBSERVE_CONTROL=1)}


def command(out,label,argv,expected=0,pass_fds=(),timeout=90):
    argv=list(map(str,argv));r=subprocess.run(argv,capture_output=True,pass_fds=pass_fds,timeout=timeout)
    stdout,stderr=(out/(label+'.'+key) for key in ('stdout','stderr'))
    stdout.write_bytes(r.stdout);stderr.write_bytes(r.stderr)
    row=dict(argv=argv,returncode=r.returncode,expected=expected,stdout=identity(stdout),stderr=identity(stderr))
    zero.write_json(out/(label+'.command.json'),row)
    assert r.returncode==expected,(label,r.returncode,r.stderr[-3000:])
    assert not r.stderr,(label,r.stderr)
    return row


def qualifications(paths):
    reports={name:json.loads(Path(path).read_bytes()) for name,path in paths.items()}
    prior.native.verify(reports['native']);prior.transport.verify(reports['transport'])
    authority.verify(reports['authority']);transfer.verify(reports['transfer'])
    # Its retained input set includes loaded local modules. Run the unchanged
    # saved verifier in its original isolated process so this larger caller
    # cannot add unrelated TLS modules to that earlier frozen inventory.
    replay=subprocess.run([sys.executable,'-I','-S','-B',str(ROOT/'tests/test_default_task_pit_guest.py'),
        '--verify',str(paths['pit_guest'])],capture_output=True,timeout=120)
    assert replay.returncode==0 and not replay.stderr,(replay.returncode,replay.stderr[-3000:])
    saved=json.loads(replay.stdout)
    assert saved['status']=='PASS' and saved['new_guest_executions']==0 and saved['replayed_executions']==14
    original,new,revised=reports['native'],reports['authority'],reports['transfer']
    assert original['core_compiler']==new['core_compiler']==revised['core_compiler']
    assert original['disjoint_compiler']==new['disjoint_compiler']==revised['disjoint_compiler']
    for role in ('raw_wait','task_terminal'):
        observed=identity(new['objects'][role]['path'])
        assert all(original['objects'][role][key]==observed[key] for key in ('bytes','sha256'))
    assert new['objects']['transfer']['object_sha256']==revised['object']['sha256']
    return reports


def source_inputs(reports):
    import tls_taskpair_pit_wait_v4_guest_observer
    fixture.check()
    paths={BOOT,IRQ,LINKER,fixture.BASE,fixture.IRQ_BASE,Path(__file__).resolve()}
    for report in reports.values():
        for name in report['source_inputs']:
            path=ROOT/name
            if path.is_file():paths.add(path)
    pending=[Path(__file__).resolve(),Path(tls_taskpair_pit_wait_v4_guest_observer.__file__).resolve()]
    seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        seen.add(path);paths.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node,ast.Import):names=[v.name for v in node.names]
            elif isinstance(node,ast.ImportFrom):
                prefix=node.module or '';names=[prefix] if prefix else []
                names += [prefix+'.'+v.name if prefix else v.name for v in node.names if v.name!='*']
            else:continue
            for name in names:
                for base in (ROOT,ROOT/'tools',ROOT/'tests'):
                    item=(base/Path(*name.split('.')).with_suffix('.py')).resolve()
                    if item.is_file() and ROOT in item.parents:pending.append(item);break
    return {str(p.relative_to(ROOT)):identity(p) for p in sorted(paths)}


def objects(reports):
    before=reports['native'];changed=reports['authority'];new_transfer=reports['transfer']
    typed=dict(before['objects'])
    typed['task_authority']=identity(changed['objects']['task_authority']['path'])
    typed['transfer']=new_transfer['object']
    raw=[reports['transport']['modules'][name]['object'] for name,_,_,_ in prior.transport.SPECS]
    previous=reports['pit_guest']['images']['roundtrip']['objects']
    for name in ('irq-switch','observe','pic-init','pic-eoi','pit-arm'):
        row=previous[name];actual=identity(row['path']);assert actual['sha256']==row['object_sha256']
        raw.append(actual)
    assert len(typed)==11 and len(raw)==10
    return typed,raw


def image_binding(paths,linked,converted,transport,defines,name):
    raws=[Path(row['path']).read_bytes() for row in paths]
    for row,raw in zip(paths,raws,strict=True):assert sha(raw)==row['sha256']
    a,b=Path(linked).read_bytes(),Path(converted).read_bytes()
    parsed,other=elf(a),elf(b)
    assert parsed['bits']==64 and other['bits']==32
    load_a,load_b=prior.loads(a,parsed),prior.loads(b,other);assert load_a==load_b
    s={key:row['value'] for key,row in parsed['symbols'].items()}
    assert s=={key:row['value'] for key,row in other['symbols'].items()}
    allocated=lambda p:{n:(v['address'],v['size'],v['flags'],v['type'],v['data']) for n,v in p['sections'].items() if v['flags']&2}
    assert allocated(parsed)==allocated(other)
    binding=prior.bind_all(raws,a)
    assert binding.pop('all_sixteen_complete_texts_bound') is True
    binding['complete_object_count']=len(raws)
    observer=prior.bind_observer(Path(transport).read_bytes(),a)
    n=prior.text_size(raws);assert s['subject_text_end']-s['subject_text_begin']==n==s['TLS_SUBJECT_BYTES']
    assert section_bytes_at(parsed,s['protected_config'],4096)==prior.configuration(s)
    assert section_bytes_at(parsed,s['gs_descriptor'],32)==prior.words(s['syscall_callback'],s['syscall_top'],s['irq_callback'],s['pit_header'])
    assert s['protected_config']==0x600000 and s['transfer_config']==0x600100
    for stem,size in (('boot',65536),('syscall',262144),('irq',262144),('fault',16384)):
        assert s[stem+'_top']-s[stem+'_stack']==size and s[stem+'_top']%16==0
    assert s['pit_rows_end']-s['pit_rows']==(defines['PIT_ROUNDS']+1)*32768
    assert s['user_page_end']-s['user_page']==4096
    return dict(name=name,defines=defines,symbols=s,objects=paths,subject_bytes=n,
        subject_sha256=sha(section_bytes_at(parsed,s['subject_text_begin'],n)),
        bindings=binding,transport_binding=observer,loads=load_a,
        elf=identity(linked),image=identity(converted),transport=identity(transport))


def measure_stacks(image):
    raw=Path(image['elf']['path']).read_bytes();parsed=elf(raw);s=image['symbols']
    assert s['fixture_functions_end']<=s['irq_fixture_start']<s['irq_fixture_end']<=s['subject_text_begin']
    regions=((s['fixture_functions_start'],s['irq_fixture_end']),
             (s['subject_text_begin'],s['subject_text_end']))
    decoder=shutil.which('objdump');ins={}
    for start,end in regions:ins.update(prior.stack.decode(section_bytes_at(parsed,start,end-start),start,decoder))
    analyzer=prior.stack.Analyzer(ins,regions,s,-1,262144)
    values={name:analyzer.function(s[name])['bytes'] for name in ('prepare_pair','syscall_callback','irq_callback')}
    maximum=dict(boot=8+values['prepare_pair'],syscall=160+8+values['syscall_callback'],irq=160+8+values['irq_callback'])
    required={key:3*value+4096 for key,value in maximum.items()}
    assert required['boot']<=65536 and required['syscall']<=262144 and required['irq']<=262144
    return dict(maximum_bytes=maximum,required_bytes=required,functions=values,
        capacities=dict(boot=65536,syscall=262144,irq=262144,fault=16384),
        multiplier=3,reserve=4096,fault_recovery_not_qualified=True,
        native_irq_and_syscall_terminals_qualified_separately=True,decoder=identity(decoder))


def build_image(out,name,defines,typed,raw,core):
    directory=out/name;directory.mkdir()
    caller,linked,converted=(directory/n for n in ('transport.o','kernel.elf','multiboot.elf'))
    typed_order=[typed[role] for role in prior.native.ROLES]
    # Admission determines the exact native link order and metadata sequence.
    with prior.prelink.admitted_objects(directory/'admission',[r['path'] for r in typed_order],
            [r['sha256'] for r in typed_order],core) as admitted:
        graph=admitted['inventory']
        assert (graph['objects'],graph['records'],graph['calls'])==(11,57,21)
        ordered=[typed_order[i] for i in graph['order']]
        all_objects=ordered+raw
        n=prior.text_size([Path(row['path']).read_bytes() for row in all_objects])
        assembled=command(directory,'assemble',['gcc','-c','-m64','-nostdlib','-fno-pie',
            '-DTLS_SUBJECT_BYTES_VALUE='+str(n),*(f'-D{k}={v}' for k,v in defines.items()),'-o',caller,BOOT])
        with prior.prelink.sealed_objects([Path(r['path']) for r in raw],[r['sha256'] for r in raw]) as sealed:
            linked_cmd=command(directory,'link',['ld','-nostdlib','--no-undefined','-z','noexecstack',
                '-z','max-page-size=0x1000','-T',LINKER,'-o',linked,caller,
                *admitted['paths'],*sealed['paths']],
                pass_fds=tuple(admitted['descriptors'])+tuple(sealed['descriptors']))
            assert admitted['seals']==sealed['seals']==15
            prior.prelink.verify_originals([Path(r['path']) for r in raw],sealed['payloads'])
    converted_cmd=command(directory,'convert',['objcopy','-O','elf32-i386',linked,converted])
    image=image_binding(all_objects,linked,converted,caller,defines,name)
    image['stack']=measure_stacks(image)
    image['admission']=dict(graph=graph,seal_mask=15,original_order=typed_order,
        gate_output=identity(directory/'admission/gate-output.bin'),
        bundle=identity(directory/'admission/objects.bundle'))
    image['commands']=[assembled,linked_cmd,converted_cmd]
    return image


def check_run(out,board,image,qemu):
    import tls_taskpair_pit_wait_v4_guest_observer as observer
    row=command(out,board,zero.guest_arguments(out,board,image,qemu),expected=33,timeout=90)
    frames,trace=out/(board+'.frames'),out/(board+'.trace')
    raw,text=frames.read_bytes(),trace.read_text()
    checks=(observer.check_control(raw,text,image) if image['name'].endswith('-control')
            else observer.check(raw,text,image))
    return dict(name=image['name'],board=board,status='PASS',process=row,
        frames=identity(frames),trace=identity(trace),checks=checks)


def verify(path):
    path=Path(path).resolve();report=json.loads(path.read_bytes())
    assert report['schema']==SCHEMA and report['status']=='PASS'
    paths={name:row['path'] for name,row in report['reports'].items()}
    for row in report['reports'].values():assert identity(row['path'])==row
    reports=qualifications(paths)
    assert source_inputs(reports)==report['source_inputs']
    for row in report['input_copies'].values():assert identity(row['path'])==row
    for row in report['tools'].values():assert identity(row['path'])==row
    assert report['tools']['qemu_binary']['sha256']==zero.QEMU_SHA256
    import tls_taskpair_pit_wait_v4_guest_observer as observer
    for name,image in report['images'].items():
        assert image['name']==name and image['defines']==cases()[name]
        for key in ('elf','image','transport'):assert identity(image[key]['path'])==image[key]
        current=image_binding(image['objects'],image['elf']['path'],image['image']['path'],
            image['transport']['path'],image['defines'],name)
        assert all(image[key]==value for key,value in current.items())
        assert measure_stacks(image)==image['stack']
        gate=image['admission'];ids=gate['original_order']
        payloads=[Path(row['path']).read_bytes() for row in ids]
        assert Path(gate['bundle']['path']).read_bytes()==prior.prelink.bundle(payloads)
        assert prior.prelink.inspect_order(payloads,Path(gate['gate_output']['path']).read_bytes())==gate['graph']
        for key in ('bundle','gate_output'):assert identity(gate[key]['path'])==gate[key]
        assert (gate['graph']['objects'],gate['graph']['records'],gate['graph']['calls'])==(11,57,21)
        for cmd in image['commands']:
            assert cmd['returncode']==cmd['expected']==0
            for key in ('stdout','stderr'):assert identity(cmd[key]['path'])==cmd[key]
    for row in report['executions']:
        image=report['images'][row['name']];directory=Path(image['image']['path']).parent
        assert row['status']=='PASS' and row['process']['returncode']==33
        assert row['process']['argv']==zero.guest_arguments(directory,row['board'],image,report['tools']['qemu_wrapper']['path'])
        for key in ('frames','trace'):assert identity(row[key]['path'])==row[key]
        for key in ('stdout','stderr'):assert identity(row['process'][key]['path'])==row['process'][key]
        raw=Path(row['frames']['path']).read_bytes();text=Path(row['trace']['path']).read_text()
        check=(observer.check_control(raw,text,image) if row['name'].endswith('-control') else observer.check(raw,text,image))
        assert row['checks']==check
    expected={(name,board) for name in report['images'] for board in report['boards']}
    assert len(report['executions'])==len(expected)
    assert {(row['name'],row['board']) for row in report['executions']}==expected
    return dict(status='PASS',saved_executions=len(expected),new_guest_executions=0,
                source_inputs=len(report['source_inputs']))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in REPORTS:parser.add_argument('--'+name.replace('_','-')+'-report',type=Path)
    for name in ('qemu','qemu-binary','output','verify'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--case',action='append',choices=tuple(cases()))
    parser.add_argument('--board',action='append',choices=('pc','q35'))
    args=parser.parse_args()
    if not __debug__:parser.error('Assertions required')
    if args.verify:print(json.dumps(verify(args.verify),sort_keys=True));return 0
    for name in (*[n+'_report' for n in REPORTS],'qemu','qemu_binary','output'):
        value=getattr(args,name)
        if value is None:parser.error(name+' is required')
        setattr(args,name,value.resolve())
    assert identity(args.qemu_binary)['sha256']==zero.QEMU_SHA256
    out=args.output;out.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',images={},executions=[],boards=args.board or ['pc','q35'],
        default_runtime_connected=False,full_linux_acceptance='HOLD')
    try:
        paths={name:getattr(args,name+'_report') for name in REPORTS}
        reports=qualifications(paths)
        report['reports']={name:identity(path) for name,path in paths.items()}
        report['tools']={name:identity(shutil.which(name)) for name in ('gcc','ld','objcopy','objdump')}
        report['tools'].update(qemu_wrapper=identity(args.qemu),qemu_binary=identity(args.qemu_binary))
        report['source_inputs']=source_inputs(reports);report['input_copies']={}
        for name,row in report['source_inputs'].items():
            dest=out/'inputs'/name;dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(Path(row['path']).read_bytes());report['input_copies'][name]=identity(dest)
        typed,raw=objects(reports)
        selected=args.case or list(cases())
        assert len(selected)==len(set(selected)) and len(report['boards'])==len(set(report['boards']))
        for name in selected:
            image=build_image(out,name,cases()[name],typed,raw,reports['native']['core_compiler']['path'])
            report['images'][name]=image;zero.write_json(out/'report.json',report)
            for board in report['boards']:
                row=check_run(out/name,board,image,args.qemu);report['executions'].append(row)
                zero.write_json(out/'report.json',report);print(name,board,'PASS',flush=True)
        assert source_inputs(reports)==report['source_inputs']
        report['status']='PASS';zero.write_json(out/'report.json',report)
        print(json.dumps(verify(out/'report.json'),sort_keys=True),flush=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));zero.write_json(out/'report.json',report);raise
    return 0


if __name__=='__main__':raise SystemExit(main())
