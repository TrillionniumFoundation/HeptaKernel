#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute owned preadv/pwritev with real caller and retained native PIO owners."""
from __future__ import annotations
import argparse,copy,ctypes as C,gzip,json,re,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Owned piov checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_owned_iovec_frame as common
import test_disk_init_usercopy_frame as prior
import disk_init_usercopy_frame_build_support as native
import disk_init_usercopy_providers_build_support as providers
import disk_init_owned_piov_model as oracle
import disk_init_owned_iovec_model as import_model
import vfs_iovec_model as old
import userviews_contract as contract
M,PAGE=oracle.U64,oracle.PAGE
identity,sha=native.identity,native.sha


def cases():
    for case in common.cases():
        case=copy.deepcopy(case);case['original']=False;case['retained_vector_case']=True
        case['offset']=case['spec'].get('cursor',0);case['high_argument']=0xfedcba9876543210
        case['spec']['name']='positioned-'+case['spec']['name']
        yield case
    for writing in (0,1):
        def item(name,offset=0,**settings):
            spec=dict(name=('pwritev-' if writing else 'preadv-')+name,op=writing,
                vectors=[(old.rel(8199),3),(old.rel(12295),5)],size=64,cursor=37)
            spec.update(settings)
            return dict(base=common.ANON,pages=4,spec=spec,offset=offset,high_argument=0xffffffffffffffff)
        for offset in (M,1<<63,(1<<63)+1):
            yield item('negative-offset-before-valid-input-'+str(offset),offset)
            yield item('negative-offset-before-bad-fd-'+str(offset),offset,fd=7)
            yield item('negative-offset-before-zero-count-'+str(offset),offset,pointer=M,count=0)
            yield item('negative-offset-before-large-count-'+str(offset),offset,pointer=M,count=1025)
        yield item('full-width-offset',1<<32)
        yield item('explicit-offset-unrelated-to-cursor',7)
        yield item('huge-shared-cursor-ignored',0,cursor=oracle.SIGNED_MAX)
        yield item('offset-plus-logical-total-overflow',oracle.SIGNED_MAX-1)
        yield item('zero-count-at-max-offset',oracle.SIGNED_MAX,pointer=M,count=0)
        yield item('zero-total-at-max-offset',oracle.SIGNED_MAX,vectors=[(import_model.USER_MAX,0)])
        yield item('bad-range-before-offset-plus-count',oracle.SIGNED_MAX,vectors=[(1<<63,1)])
        yield item('negative-length-before-offset-plus-count',oracle.SIGNED_MAX,vectors=[(0,1<<63)])
        yield item('append-offset-overflow-before-eof',oracle.SIGNED_MAX,flags=1)
        yield item('append-uses-eof-while-cursor-stays',7,flags=1)
        yield item('append-full-width-offset',1<<32,flags=1)
        for high in (0,1,0x100000000,1<<63,M):
            case=item('ignored-high-offset-word-'+str(high),5);case['high_argument']=high;yield case
        yield item('sparse-first-byte-fault',64,size=8,vectors=[(old.rel(20000),8)])
        yield item('sparse-positive-prefix',64,size=8,vectors=[(old.rel(8199),3),(old.rel(20000),8)])
        case=item('data-positive-before-readonly',11,vectors=[(old.rel(12285),9)])
        case['rights']={3:(True,False)};yield case


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--providers-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();built=native.verify(json.loads(args.native_report.read_bytes()))
    owners=providers.verify(json.loads(args.providers_report.read_bytes()))
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-owned-piov-caller.v1',status='FAIL',runtime_qualified=False,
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
        src=out/'doubles.c';src.write_text(doubles);obj=out/'doubles.o';shared=out/'caller.so'
        objects=owners['vfs']['object_paths']+owners['positional']['object_paths']
        assert len(objects)==10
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
                reference=lambda *args:oracle.operate(*args,offset)
                row=common.run_case(case,fn,library,reference=reference,syscall_numbers=(295,296),
                    extra_registers=dict(r10=offset,r8=case['high_argument']),require_descriptor_graph_unchanged=True)
                row.update(offset=offset,high_argument=case['high_argument'],complete_descriptor_and_ofd_graph_unchanged=True)
                rows.append(row);trace.write(json.dumps(row,sort_keys=True)+'\n')
        assert C.string_at(load+section['address'],section['size'])==section['data']
        native.verify(json.loads(args.native_report.read_bytes()));providers.verify(json.loads(args.providers_report.read_bytes()))
        assert identity(args.native_report)==report['native_report']
        assert identity(args.providers_report)==report['providers_report']
        for row in report['tools'].values():assert identity(row['path'])==row
        for name,row in report['source_inputs'].items():assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_caller_calls=len(rows),real_scalar_provider_objects=6,real_positional_provider_objects=4,
            retained_vector_corpus_cases=sum(bool(c.get('retained_vector_case')) for c in cases()),
            all_descriptor_and_ofd_graphs_unchanged=True,
            maximum_completed_import=max(r['immutable_vectors'] for r in rows),
            instrumented_copy_calls=sum(len(r['events']) for r in rows),
            complete_loaded_text_unchanged=True,all_source_inputs_reread=True,
            all_tools_and_report_identities_reread=True,trace=identity(out/'calls.jsonl.gz'))
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),all_source_inputs_reread=False,
            all_tools_and_report_identities_reread=False);raise
    finally:native.write_json(out/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','native_caller_calls','retained_vector_corpus_cases','maximum_completed_import')}))


if __name__=='__main__':main()
