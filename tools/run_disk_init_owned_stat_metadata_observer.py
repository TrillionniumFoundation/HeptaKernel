#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify a metadata observer overlay with retained native producer verifiers."""
from __future__ import annotations
import argparse,importlib,json,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Metadata observer overlay requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import run_disk_init_owned_stat_observer as overlay


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('runtime-source-root','runtime-report','original-path-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    for name,value in vars(args).items():setattr(args,name,value.resolve())
    native_root=args.runtime_source_root;assert native_root!=ROOT
    assert not args.output.exists()
    receipt=args.output.with_name(args.output.name+'-observer-binding.json');assert not receipt.exists()
    saved_path=list(sys.path);saved_argv=list(sys.argv);name='_heptakernel_owned_stat_metadata_observer'
    assert name not in sys.modules
    original_bytes=args.runtime_report.read_bytes();built=json.loads(original_bytes)
    copies=overlay.check_inputs(native_root,built)
    provider=built['native']['usercopy_providers_report']
    assert overlay.identity(provider['path'])==provider
    report=dict(schema='heptakernel.owned-stat-metadata-observer-overlay.v1',status='FAIL',
        native_source_root=str(native_root),observer_source_root=str(ROOT),
        runtime_report=overlay.identity(args.runtime_report),provider_report=provider,
        original_path_report=overlay.identity(args.original_path_report),
        native_build_inputs=copies,native_build_inputs_byte_identical=True,
        native_verifier_replaced=False,native_source_paths_rewritten=False,native_receipts_modified=False,
        observer_selection_only=True,guest_executions=0,full_linux_acceptance='HOLD',
        command=[str(Path(__file__).resolve()),*saved_argv[1:]],runner=overlay.identity(__file__))
    start=time.monotonic()
    try:
        sys.path[:0]=[str(native_root/'tests'),str(native_root/'tools')]
        for module_name in ('build_disk_init_runtime','disk_init_usercopy_providers_build_support',
            'vfs_path_stat_support','test_x86_vfs_path_stat','test_x86_vfs_newfstatat',
            'test_disk_init_pio_providers','hia_link_scalar_support'):
            module=importlib.import_module(module_name)
            assert Path(module.__file__).resolve().is_relative_to(native_root)
        runtime=sys.modules['build_disk_init_runtime']
        assert runtime.ROOT==native_root and runtime.verify_runtime(args.runtime_report)==built
        consumer=overlay.load_file(name,ROOT/'tests/test_disk_init_owned_stat_metadata.py')
        assert Path(consumer.native.__file__).resolve().is_relative_to(native_root)
        assert Path(consumer.original_build.__file__).resolve().is_relative_to(native_root)
        assert consumer.ROOT==ROOT
        modules=overlay.module_origins(native_root)
        functions={}
        for module_name,module in tuple(sys.modules.items()):
            filename=getattr(module,'__file__',None)
            if not filename or not Path(filename).resolve().is_relative_to(native_root):continue
            for attribute in ('verify','verify_runtime','verify_build','verify_component','source_paths'):
                value=getattr(module,attribute,None)
                if callable(value):functions[(module_name,attribute)]=value
        report.update(module_origins=modules,native_verifier=overlay.identity(runtime.__file__),
            selected_consumer=overlay.identity(consumer.__file__),preserved_verifier_functions=len(functions),
            original_full_native_preflight=True)
        overlay.write(receipt,report)
        sys.argv=[str(consumer.__file__),'--provider-report',provider['path'],
            '--original-path-report',str(args.original_path_report),'--output',str(args.output)]
        report['consumer_argv']=list(sys.argv);overlay.write(receipt,report)
        consumer.main()
        result=json.loads((args.output/'report.json').read_bytes());assert result['status']=='PASS'
        assert result['provider_report']==provider and result['original_path_report']==report['original_path_report']
        assert overlay.module_origins(native_root)==modules
        assert overlay.check_inputs(native_root,built)==copies
        assert args.runtime_report.read_bytes()==original_bytes
        for (module_name,attribute),function in functions.items():
            assert getattr(sys.modules[module_name],attribute) is function
        assert runtime.verify_runtime(args.runtime_report)==built
        report.update(status='PASS',total_native_calls=result['total_native_calls'],
            original_path_native_calls=result['original_path_native_calls'],
            complete_root_bytes_compared=result['complete_root_bytes_compared'],
            declared_path_semantic_upgrades=result['declared_path_semantic_upgrades'],
            all_modules_native_source_copies_and_artifacts_reread=True,
            original_full_native_final_verification=True,
            consumer_report=overlay.identity(args.output/'report.json'),elapsed=time.monotonic()-start)
    except BaseException as error:
        report.update(error=repr(error),traceback=traceback.format_exc(),elapsed=time.monotonic()-start);raise
    finally:
        sys.path[:]=saved_path;sys.argv[:]=saved_argv;sys.modules.pop(name,None)
        report['import_and_argument_selection_restored']=True;overlay.write(receipt,report)
    print(json.dumps(dict(status=report['status'],native_calls=report['total_native_calls'],binding=str(receipt))))


if __name__=='__main__':main()
