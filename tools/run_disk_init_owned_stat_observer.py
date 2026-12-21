#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the corrected metadata observer against a retained, strictly verified image.

This explicit adapter selects only an independent Python observer. All native
verifiers execute from the runtime's original source directory without function
replacement, source-path rewriting or receipt modification. The receipt records
both source domains and every imported repository module's actual __file__.
"""
from __future__ import annotations
import argparse,hashlib,importlib,importlib.util,json,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Observer overlay requires assertions')
ROOT=Path(__file__).resolve().parents[1]
MODEL='disk_init_owned_stat_runtime_support'
SCHEMA='heptakernel.disk-init-owned-stat-observer-overlay.v1'


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def write(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2)+'\n')


def load_file(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    assert spec is not None and spec.loader is not None
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module
    spec.loader.exec_module(module);return module


def module_origins(native_root):
    result={}
    for name,module in tuple(sys.modules.items()):
        filename=getattr(module,'__file__',None)
        if not filename:continue
        path=Path(filename).resolve()
        if path.is_file() and (path.is_relative_to(native_root) or path.is_relative_to(ROOT)):
            result[name]=dict(domain='native-source' if path.is_relative_to(native_root) else 'observer-source',
                file=identity(path))
    return result


def check_inputs(native_root,built):
    result={}
    for relative,row in built['source_inputs'].items():
        original=native_root/relative;observer=ROOT/relative
        assert original.resolve()==Path(row['path']).resolve(),('foreign native source',relative)
        assert identity(original)==row,('native source identity',relative)
        other=identity(observer)
        assert (other['bytes'],other['sha256'])==(row['bytes'],row['sha256']),('observer changes a native build input',relative)
        result[relative]=dict(native=row,observer_copy=other)
    assert len(result)==553 and built['native_linked_object_count']==101
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('runtime-source-root','runtime-report','qemu','qemu-binary','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--owned-paths',action='store_true')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    native_root=args.runtime_source_root
    assert native_root!=ROOT
    assert (native_root/'tools/build_disk_init_runtime.py').is_file()
    assert not args.output.exists()
    receipt=args.output.with_name(args.output.name+'-observer-binding.json')
    assert not receipt.exists()
    report_bytes=args.runtime_report.read_bytes();built=json.loads(report_bytes)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    source_binding=check_inputs(native_root,built)
    saved_path=list(sys.path);saved_argv=list(sys.argv);previous_model=sys.modules.get(MODEL)
    selected_name='_heptakernel_owned_stat_overlay_consumer'
    previous_consumer=sys.modules.get(selected_name)
    report=dict(schema=SCHEMA,status='FAIL',native_source_root=str(native_root),observer_source_root=str(ROOT),
        runtime_report=identity(args.runtime_report),image=built['executable']['image'],
        native_build_inputs=source_binding,native_objects=101,native_source_inputs=553,
        native_build_inputs_byte_identical=True,native_verifier_replaced=False,native_source_paths_rewritten=False,
        native_receipt_modified=False,observer_selection_only=True,guest_executions=0,full_linux_acceptance='HOLD',
        original_failure_not_erased=True,owned_pathname_workloads=args.owned_paths,
        consumer_report=str(args.output/'report.json'),command=[str(Path(__file__).resolve()),*saved_argv[1:]])
    started=time.monotonic();frozen_modules={};functions={}
    try:
        sys.path[:0]=[str(native_root/'tests'),str(native_root/'tools')]
        for name in ('build_disk_init_runtime','disk_init_runtime_support','disk_init_pmm_observer',
                     'disk_init_usercopy_runtime_support','test_x86_vfs_path_stat','test_x86_vfs_newfstatat',
                     'test_disk_init_runtime','ext2_fixture_support','test_x86_virtio_blk_legacy'):
            module=importlib.import_module(name)
            assert Path(module.__file__).resolve().is_relative_to(native_root),(name,module.__file__)
        runtime=sys.modules['build_disk_init_runtime']
        assert runtime.ROOT==native_root
        verified=runtime.verify_runtime(args.runtime_report)
        assert verified==built and args.runtime_report.read_bytes()==report_bytes
        report['original_native_preflight_before_observer_selection']=True
        model=load_file(MODEL,ROOT/'tests/disk_init_owned_stat_runtime_support.py')
        consumer=load_file(selected_name,ROOT/'tests/test_disk_init_owned_stat_runtime.py')
        assert consumer.support.runtime is runtime and consumer.oracle is model
        assert consumer.ROOT==native_root
        assert Path(model.__file__).resolve()==ROOT/'tests/disk_init_owned_stat_runtime_support.py'
        assert Path(consumer.__file__).resolve()==ROOT/'tests/test_disk_init_owned_stat_runtime.py'
        for name,module in tuple(sys.modules.items()):
            filename=getattr(module,'__file__',None)
            if not filename or not Path(filename).resolve().is_relative_to(native_root):continue
            for attribute in ('verify','verify_runtime','verify_build','verify_component','verify_inputs','source_paths'):
                value=getattr(module,attribute,None)
                if callable(value):functions[(name,attribute)]=value
        assert functions[('build_disk_init_runtime','verify_runtime')] is runtime.verify_runtime
        frozen_modules=module_origins(native_root)
        for name,row in frozen_modules.items():
            if row['domain']=='observer-source':
                assert Path(row['file']['path']) in (
                    ROOT/'tests/disk_init_owned_stat_runtime_support.py',
                    ROOT/'tests/test_disk_init_owned_stat_runtime.py',
                    Path(__file__).resolve()),('unexpected observer module',name)
        report.update(module_origins=frozen_modules,selected_observer=identity(model.__file__),
            selected_consumer=identity(consumer.__file__),runner=identity(__file__),
            native_verifier=identity(runtime.__file__),preserved_verifier_functions=len(functions),
            inputs_frozen_before_guest=True)
        write(receipt,report)
        sys.argv=[str(consumer.__file__),'--runtime-report',str(args.runtime_report),
            '--qemu',str(args.qemu),'--qemu-binary',str(args.qemu_binary),'--output',str(args.output),
            '--observer-source-root',str(ROOT)]
        if args.owned_paths:sys.argv.append('--owned-paths')
        report['consumer_argv']=list(sys.argv);write(receipt,report)
        consumer.main()
        original=json.loads((args.output/'report.json').read_bytes())
        assert original['status']=='PASS' and original['boots']==4 and original['runtime_qualified'] is True
        assert original['runtime_report']==report['runtime_report'] and original['runtime_image']==report['image']
        assert original['observer_inputs'] and original['native_source_root']==str(native_root)
        assert module_origins(native_root)==frozen_modules, 'repository modules changed during execution'
        assert check_inputs(native_root,built)==source_binding
        assert args.runtime_report.read_bytes()==report_bytes
        for (name,attribute),function in functions.items():
            assert getattr(sys.modules[name],attribute) is function,(name,attribute,'verifier changed')
        report.update(status='PASS',guest_executions=4,actual_syscalls=original['actual_syscalls'],
            completed_returns=original['completed_returns'],consumer_report_identity=identity(args.output/'report.json'),
            all_modules_and_native_source_copies_reread=True,
            original_consumer_preflight_and_final_native_verification_retained=True,
            elapsed=time.monotonic()-started)
    except BaseException as error:
        report.update(error=repr(error),traceback=traceback.format_exc(),elapsed=time.monotonic()-started)
        raise
    finally:
        sys.path[:]=saved_path;sys.argv[:]=saved_argv
        if previous_model is None:sys.modules.pop(MODEL,None)
        else:sys.modules[MODEL]=previous_model
        if previous_consumer is None:sys.modules.pop(selected_name,None)
        else:sys.modules[selected_name]=previous_consumer
        report['import_and_argument_selection_restored']=True
        write(receipt,report)
    print(json.dumps(dict(status=report['status'],boots=report['guest_executions'],
        actual_syscalls=report['actual_syscalls'],observer_binding=str(receipt))))


if __name__=='__main__':main()
