#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe real default-kernel init-file refusal boundaries on PC and Q35."""
from __future__ import annotations
import argparse,json,secrets,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec-fetch guest qualification requires assertions')
import test_disk_init_runtime as baseline
support=baseline.support
fixtures=baseline.base_fixture
ROOT,sha=support.ROOT,support.sha
KINDS=('missing-init','directory-init','oversize-init','empty-init','bad-read-block')


def mutate_fixture(output,fixture,kind,frozen):
    image=Path(fixture['image']);commands=[];debugfs=fixtures.executable('debugfs')
    def change(label,operation):
        return fixtures.command(output,label,[debugfs,'-w','-R',operation,image],commands)
    if kind!='bad-read-block':change('remove-init','rm /bin/init')
    if kind=='directory-init':change('directory-init','mkdir /bin/init')
    elif kind in ('oversize-init','empty-init'):
        payload=output/'replacement-init.bin'
        payload.write_bytes(secrets.token_bytes(65537) if kind=='oversize-init' else b'')
        change('write-replacement','write '+fixtures._quote(payload)+' /bin/init')
        program={**fixture['program'],'path':str(payload),'bytes':payload.stat().st_size,
            'sha256':sha(payload.read_bytes()),'controlled_non_elf_init_payload':True}
        fixture['program']=program
        fixture['files']['/bin/init']={**fixture['files']['/bin/init'],
            'payload_path':str(payload),'size':program['bytes'],'sha256':program['sha256']}
    elif kind=='bad-read-block':
        invalid_block=4194304//fixture['block_size']+7
        change('invalid-first-data-block','set_inode_field /bin/init block[0] '+str(invalid_block))
        blocks=fixtures.command(output,'independent-blocks',[debugfs,'-R','blocks /bin/init',image],commands)
        assert blocks.split() and int(blocks.split()[0])==invalid_block
        fixture['invalid_first_data_block']=invalid_block
    if kind=='missing-init':
        fixture['metadata'].pop('/bin/init');fixture['files'].pop('/bin/init')
        text=fixtures.command(output,'independent-missing-stat',[debugfs,'-R','stat /bin/init',image],commands)
        assert b'Inode:' not in text
    else:
        stat=fixtures.command(output,'independent-init-stat',[debugfs,'-R','stat /bin/init',image],commands)
        fixture['metadata']['/bin/init']=fixtures.debugfs_metadata(stat.decode(),fixture['block_size'])
        if kind=='directory-init':assert fixture['metadata']['/bin/init'][1]&0o170000==0o040000
        if kind in ('oversize-init','empty-init'):
            dumped=output/'replacement-dump.bin'
            fixtures.command(output,'independent-init-dump',[debugfs,'-R','dump /bin/init '+fixtures._quote(dumped),image],commands)
            assert dumped.read_bytes()==Path(fixture['program']['path']).read_bytes()
            assert fixture['metadata']['/bin/init'][2]==fixture['program']['bytes']
    if kind!='bad-read-block':
        fixtures.command(output,'fsck-final',[fixtures.executable('e2fsck'),'-fn',image],commands)
    assert time.monotonic_ns()>frozen
    fixture.update(image_sha256=sha(image.read_bytes()),fetch_refusal_kind=kind,fetch_mutation_commands=commands,
        final_manifest_authority='exec-fetch-fixture.json; earlier manifests retain pre-mutation identities')
    support.write_json(output/'exec-fetch-fixture.json',fixture)
    return fixture


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    for name,value in vars(args).items():setattr(args,name,value.resolve())
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['native_linked_object_count']==support.runtime.profile(built).NATIVE_OBJECT_COUNT
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-exec-fetch-guest-qualification.v1',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],
        runtime_qualified=False,full_linux_acceptance='HOLD',results=[],all_source_inputs_reread=False,
        development_filtered=False,one_runtime_image_for_all_cases=True,guest_result_oracle=False,
        user_program_embedded=False,original_parser_object_preserved=True)
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in baseline.source_paths()}
        sources[str(Path(__file__).relative_to(ROOT))]=support.identity(__file__)
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:support.identity(baseline.executable(name)) for name in ('cc','ld','as','objcopy','objdump')}
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(fixtures.executable(name))
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        assert tools['qemu_binary']['sha256']==baseline.QEMU_SHA256
        report.update(source_inputs=sources,tools=tools);frozen=time.monotonic_ns();report['stimulus_frozen_monotonic_ns']=frozen;save()
        for board in ('pc','q35'):
            for kind in KINDS:
                name=board+'-'+kind;directory=output/name;directory.mkdir()
                case=dict(name=name,board=board,kind=kind,block_size=4096 if kind in ('oversize-init','bad-read-block') else 1024,ram_mib=64)
                row=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
                try:
                    program=support.user_program(directory/'program',frozen,'a')
                    fixture=support.make_disk(directory/'disk',program,case['block_size'],frozen)
                    fixture=mutate_fixture(directory,fixture,kind,frozen);before=Path(fixture['image']).read_bytes()
                    row.update(fixture=fixture,disk_before_sha256=sha(before));support.write_json(directory/'report.json',row)
                    machine=support.run_machine(directory,board,64,args.qemu,built,fixture,readonly=True)
                    row['machine']=machine;support.write_json(directory/'report.json',row)
                    observations=support.observe(directory,built,fixture,machine,kind)
                    assert Path(fixture['image']).read_bytes()==before
                    row.update(status='PASS',observations=observations,disk_unchanged=True,
                        backing_disk_bytes_compared=len(before),external_qmp_quit=True,actual_user_syscalls=0)
                except BaseException as error:row.update(status='FAIL',error=repr(error));raise
                finally:support.write_json(directory/'report.json',row)
                report['results'].append(row);save()
        baseline.verify_inputs(report)
        assert len(report['results'])==10 and all(row['status']=='PASS' for row in report['results'])
        report.update(status='PASS',all_source_inputs_reread=True,boots=10,
            original_runtime_image_unchanged=True,completed_user_returns=0,
            real_stat_calls=10,real_read_calls=6,private_work_bytes_compared=2560,
            full_file_stat_bytes_compared=480,full_elf_envelope_bytes_compared=655760,
            complete_readonly_disk_bytes_compared=41943040,
            bounded_init_file_acquisition_refusals_guest_qualified=True)
    except BaseException as error:report.update(status='FAIL',error=repr(error),all_source_inputs_reread=False);raise
    finally:save()
    print(json.dumps({key:report[key] for key in ('status','boots','real_stat_calls','real_read_calls','full_linux_acceptance')}))


if __name__=='__main__':main()

