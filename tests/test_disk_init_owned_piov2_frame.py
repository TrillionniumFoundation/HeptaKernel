#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute owned preadv2/pwritev2 against independent RWF and memory semantics."""
from __future__ import annotations
import argparse,copy,ctypes as C,gzip,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Owned piov2 checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_owned_iovec_frame as common
import test_disk_init_usercopy_frame as prior
import disk_init_usercopy_frame_build_support as native
import disk_init_usercopy_providers_build_support as providers
import disk_init_owned_piov2_model as oracle
import test_disk_init_owned_piov_frame as positional
import disk_init_owned_iovec_model as import_model
import vfs_iovec_model as old
import userviews_contract as contract
M,PAGE=oracle.U64,oracle.PAGE
identity,sha=native.identity,native.sha


def cases():
    for case in positional.cases():
        case=copy.deepcopy(case);case['rwf']=0;case['retained_positional_case']=True
        case['spec']['name']='rwf-'+case['spec']['name']
        yield case
    for case in common.cases():
        case=copy.deepcopy(case);case['original']=False;case['offset']=M
        case['high_argument']=0xfedcba9876543210;case['rwf']=0;case['retained_sequential_case']=True
        case['spec']['name']='current-'+case['spec']['name']
        yield case
    for writing in (0,1):
        def item(name,offset=7,rwf=0,**settings):
            spec=dict(name=('pwritev2-' if writing else 'preadv2-')+name,op=writing,
                vectors=[(old.rel(8199),3),(old.rel(12295),5)],size=64,cursor=37)
            spec.update(settings)
            return dict(base=common.ANON,pages=4,spec=spec,offset=offset,
                high_argument=M,rwf=rwf)
        flags=(0,1,2,4,7,0x10,0x20,0x100,0x137,8,0x40,0x80,0xc8,0x30,
               0x38,0x230,0x200,M,1<<32,(1<<32)|0x10,(1<<32)|0x30)
        for offset in (7,M):
            for persistent in (0,1024):
                for flag in flags:
                    yield item('flag-'+str(offset)+'-'+str(persistent)+'-'+str(flag),offset,flag,flags=persistent)
            for flag in (0x200,0x30,0x38,0x100,0x20):
                stem=str(offset)+'-'+str(flag)
                yield item('zero-count-'+stem,offset,flag,pointer=M,count=0)
                yield item('zero-total-'+stem,offset,flag,vectors=[(import_model.USER_MAX,0)])
                yield item('read-eof-still-flags-'+stem,offset,flag,size=0)
                yield item('bad-fd-before-flags-'+stem,offset,flag,fd=7,pointer=M,count=1025)
                yield item('wrong-mode-before-flags-'+stem,offset,flag,mode=1 if writing else 2,pointer=M,count=1)
                yield item('table-fault-before-flags-'+stem,offset,flag,pointer=M,count=1)
                yield item('negative-length-before-flags-'+stem,offset,flag,vectors=[(0,1<<63)])
                yield item('range-before-flags-'+stem,offset,flag,vectors=[(import_model.USER_MAX,1)])
                c=item('selected-total-before-flags-'+stem,oracle.SIGNED_MAX-1 if offset!=M else M,flag,cursor=oracle.SIGNED_MAX-1)
                yield c
        for offset in (0xffffffff,0xffffffff00000001,1<<32,1<<63,M-1):
            for flag in (0,0x10,0x200):
                yield item('full-offset-'+str(offset)+'-'+str(flag),offset,flag)
        for high in (0,1,1<<32,1<<63,M):
            c=item('r8-is-ignored-'+str(high),5,0x100);c['high_argument']=high;yield c
        for offset in (64,M):
            for persistent,flag in ((0,0),(0,0x10),(1024,0),(1024,0x20)):
                stem=str(offset)+'-'+str(persistent)+'-'+str(flag)
                yield item('sparse-first-fault-'+stem,offset,flag,flags=persistent,size=8,cursor=64,vectors=[(old.rel(20000),8)])
                yield item('sparse-prefix-'+stem,offset,flag,flags=persistent,size=8,cursor=64,vectors=[(old.rel(8199),3),(old.rel(20000),8)])
                c=item('sparse-alias-ofd-'+stem,offset,flag,flags=persistent,size=8,cursor=64)
                c['alias_fd']=True;yield c
        for offset in (7,M):
            for gen in (M-1,M):
                for flag in (0,0x10,0x20,0x200):
                    stem=str(offset)+'-'+str(gen)+'-'+str(flag)
                    for resource in ('ofd_generation','inode_generation'):
                        c=item(resource+'-'+stem,offset,flag);c[resource]=gen;yield c
                        c=item(resource+'-zero-'+stem,offset,flag,count=0,pointer=M);c[resource]=gen;yield c
                        c=item(resource+'-eof-'+stem,offset,flag,size=0);c[resource]=gen;yield c
            for active,mode in ((0,3),(1,1),(1,3),(2,3)):
                c=item('pin-tail-'+str(offset)+'-'+str(active)+'-'+str(mode),offset,0x100,mode=mode)
                c['pin_active']=active;c['pin_epoch']=M;yield c
            for field,value in (('pin_magic',0),('pin_epoch',0),('pin_active',3),('pin_version',99)):
                c=item('invalid-'+field+'-'+str(offset),offset,0x200,pointer=M,count=1025)
                c[field]=value;yield c


def prepare_model(case,model):
    if 'ofd_generation' in case:model.ofds[0][0]=case['ofd_generation']
    if 'inode_generation' in case:model.inodes[0][0]=case['inode_generation']
    if case.get('alias_fd'):
        model.fds[1]=[model.fds[1][0]+1,0,False];model.ofds[0][5]+=1
    active=case.get('pin_active',0)
    version=model.inodes[active-1][0] if 0<active<=2 else 0
    model.owned_pin=(case.get('pin_magic',oracle.PIN_MAGIC),case.get('pin_epoch',1),
        active,case.get('pin_version',version))


def encode_state(model):
    return model.encode()+prior.words(*model.owned_pin)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--providers-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();built=native.verify(json.loads(args.native_report.read_bytes()))
    owners=providers.verify(json.loads(args.providers_report.read_bytes()))
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-piov2-caller.v1',status='FAIL',runtime_qualified=False,
        actual_privileged_calls=0,full_linux_acceptance='HOLD',native_report=identity(args.native_report),providers_report=identity(args.providers_report))
    try:
        paths=set(native.source_paths())|set(providers.source_paths())|{Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            name=getattr(module,'__file__',None)
            if name:
                path=Path(name).resolve()
                if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
        report['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in sorted(paths)}
        for name,row in report['source_inputs'].items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld')}
        report['tools']['python']=identity(Path(sys.executable).resolve())
        report['commands']=[]
        doubles=prior.DOUBLES
        for name in ('vfs_write_preflight','vfs_read_stage','native_vfs_write_commit','vfs_read_commit','vfs_pio_preflight','vfs_pread_stage','vfs_pio_commit'):
            doubles,count=re.subn(r'uint64_t '+name+r'\([^}]+}\n','',doubles);assert count==1
        for name in ('open_owner_rwf','ram_file_positional'):
            doubles,count=re.subn(r'uint32_t '+name+r'\([^}]+}\n','',doubles);assert count==1
        src=out/'doubles.c';src.write_text(doubles);obj=out/'doubles.o';shared=out/'caller.so'
        objects=owners['vfs']['object_paths']+owners['positional']['object_paths']+owners['rwf']['object_paths']
        assert len(objects)==12
        commands=[[report['tools']['cc']['path'],'-O2','-fPIC','-fno-stack-protector','-c',str(src),'-o',str(obj)],
            [report['tools']['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack','-o',str(shared),built['native']['path'],*objects,str(obj)]]
        for index,argv in enumerate(commands):
            completed=subprocess.run(argv,capture_output=True,timeout=60)
            (out/f'command-{index}.stdout').write_bytes(completed.stdout)
            (out/f'command-{index}.stderr').write_bytes(completed.stderr)
            report['commands'].append(dict(argv=argv,returncode=completed.returncode,
                stdout_sha256=sha(completed.stdout),stderr_sha256=sha(completed.stderr)))
            assert completed.returncode==0,completed.stderr
        report['linked_binding']=contract.linked_binding(Path(built['native']['path']).read_bytes(),shared,imports=native.IMPORTS,exports=native.EXPORTS)
        library=C.CDLL(str(shared));fn=library.native_disk_init_usercopy_frame
        fn.argtypes,fn.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint32
        library.install_observer.argtypes=[prior.CALLBACK];library.install_observer.restype=None
        parsed=contract.elf(shared.read_bytes());load=C.cast(fn,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value'];section=parsed['sections']['.text']
        assert C.string_at(load+section['address'],section['size'])==section['data']
        rows=[]
        with gzip.open(out/'calls.jsonl.gz','wt') as trace:
            for case in cases():
                offset=case['offset']&M
                flags=case['rwf']&M
                reference=lambda *args:oracle.operate(*args,offset,flags)
                row=common.run_case(case,fn,library,reference=reference,syscall_numbers=(327,328),
                    extra_registers=dict(r10=offset,r8=case['high_argument'],r9=flags),
                    require_descriptor_graph_unchanged=offset!=M,
                    prepare_model=lambda model:prepare_model(case,model),encode_state=encode_state)
                row.update(offset=offset,rwf_flags=flags,high_argument=case['high_argument'],
                    complete_descriptor_and_ofd_graph_unchanged=offset!=M,complete_pin_tail_unchanged=True)
                rows.append(row);trace.write(json.dumps(row,sort_keys=True)+'\n')
        assert C.string_at(load+section['address'],section['size'])==section['data']
        native.verify(json.loads(args.native_report.read_bytes()));providers.verify(json.loads(args.providers_report.read_bytes()))
        assert identity(args.native_report)==report['native_report']
        assert identity(args.providers_report)==report['providers_report']
        for row in report['tools'].values():assert identity(row['path'])==row
        for name,row in report['source_inputs'].items():assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_caller_calls=len(rows),real_scalar_provider_objects=6,real_positional_provider_objects=4,real_rwf_provider_objects=2,
            retained_positional_corpus_cases=sum(bool(c.get('retained_positional_case')) for c in cases()),
            retained_sequential_corpus_cases=sum(bool(c.get('retained_sequential_case')) for c in cases()),
            all_explicit_descriptor_and_ofd_graphs_unchanged=True,all_pin_tails_unchanged=True,
            maximum_completed_import=max(r['immutable_vectors'] for r in rows),
            instrumented_copy_calls=sum(len(r['events']) for r in rows),
            complete_loaded_text_unchanged=True,all_source_inputs_reread=True,
            all_tools_and_report_identities_reread=True,trace=identity(out/'calls.jsonl.gz'))
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),all_source_inputs_reread=False,
            all_tools_and_report_identities_reread=False);raise
    finally:native.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','native_caller_calls','retained_positional_corpus_cases','retained_sequential_corpus_cases','maximum_completed_import')}))


if __name__=='__main__':main()
