#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive explicit current103 entry gates around complete original stack controls."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Current103 control authoring requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import author_disk_init_path_stat_root_current as image_author
PINS={
 'tests/test_disk_init_syscall_exit_stack.py':dict(bytes=30681,sha256='b219e6f4ca8acd5709950dda8d96210677cf2b1da672af15738b4c159cfadc89'),
 'tests/test_disk_init_fault_stack.py':dict(bytes=21681,sha256='8fd04da196f9fbbfc4fd921bb09abe046a090aec32294203c3bce0acf973fc33'),
 'tests/test_disk_init_path_stat_root_current_boot_stack.py':dict(bytes=17480,sha256='0005195c3cc122fc26e5a652890cf20001955e2eecaaebf0e2ecd7ad7101bf8d')}
OUTPUTS={
 'syscall':ROOT/'tests/disk_init_path_stat_root_current_syscall_stack_controls.py',
 'fault':ROOT/'tests/disk_init_path_stat_root_current_fault_stack_controls.py'}
ORIGINALS={
 'syscall':ROOT/'tests/test_disk_init_syscall_exit_stack.py',
 'fault':ROOT/'tests/test_disk_init_fault_stack.py'}
IMPORTS="""import disk_init_path_stat_root_current_runtime_support as current
import author_disk_init_path_stat_root_current_controls as derivation
derivation.check()"""
SYSCALL_GATE="""        built=runtime.verify_runtime(image_report)
        native=built['native']
        runtime_count,required_callback_kind={loader_owner.SCHEMA:(100,'legacy'),
            dispatch_owner.SCHEMA:(101,'native-dispatch')}[native['schema']]
        assert built['native_linked_object_count']==native['linked_object_count']==runtime_count
        assert callback_kind==required_callback_kind"""
CURRENT_SYSCALL_GATE="""        admission=current.prerequisites(image_report,transport_report)
        built=admission['view']
        assert built['native_object_count']==103 and built['retained_object_count']==101
        assert built['legacy_runtime_report'] is False
        assert callback_kind=='native-dispatch'"""
COMMON=(
 ('runtime_report','image_report',9),
 ('import build_disk_init_runtime as runtime',IMPORTS,1),
 ('original_runtime_verified=True','explicit_current103_prerequisites_verified=True',1),
 ("parser.add_argument('--runtime-report',type=Path,required=True)",
  "parser.add_argument('--image-report',type=Path,required=True)\n    parser.add_argument('--transport-report',type=Path,required=True)",1))
SYSCALL=(
 ('import check_disk_init_syscall_exit_stack as proof',
  'import check_disk_init_path_stat_root_current_stack as proof',1),
 ("SCHEMA='heptakernel.disk-init-syscall-exit-stack-controls.v2'",
  "SCHEMA='heptakernel.path-stat-root-current-syscall-stack-controls.v1'",1),
 ('paths={Path(__file__).resolve(),*proof.source_paths(callback_kind=callback_kind)}',
  'paths={Path(__file__).resolve(),*proof.source_paths(callback_kind=callback_kind),*derivation.source_paths()}',1),
 ("def run_controls(image_report,output,*,expected_exit_kind=proof.KINDS[1],\n                 expected_callback_kind=proof.CALLBACK_KINDS[1],callback_kind='legacy'):",
  "def run_controls(image_report,transport_report,output,*,expected_exit_kind=proof.KINDS[1],\n                 expected_callback_kind=proof.CALLBACK_KINDS[1],callback_kind='native-dispatch'):",1),
 ('    image_report=Path(image_report).resolve();output=Path(output).resolve()',
  '    image_report=Path(image_report).resolve();output=Path(output).resolve()\n    transport_report=Path(transport_report).resolve()',1),
 ('        original_report=image_report.read_bytes()',
  '        original_report=image_report.read_bytes()\n        original_transport_report=transport_report.read_bytes()',1),
 (SYSCALL_GATE,CURRENT_SYSCALL_GATE,1),
 ("        result['image_report']=stack.identity(image_report)",
  "        result['image_report']=stack.identity(image_report)\n        result['transport_report']=stack.identity(transport_report)\n        result['control_source_derivation']=derivation.check()",1),
 ("heptakernel.disk-init-syscall-exit-stack-proof.v3",
  "heptakernel.disk-init-path-stat-root-current-stack-proof.v2",1),
 ("heptakernel.disk-init-syscall-exit-stack-proof.v2",
  "heptakernel.disk-init-path-stat-root-current-stack-proof.v1",1),
 ('proof.CAPTURE_EXPORT','proof.original.CAPTURE_EXPORT',1),
 ('        assert image_report.read_bytes()==original_report',
  '        assert image_report.read_bytes()==original_report\n        assert transport_report.read_bytes()==original_transport_report\n        assert current.prerequisites(image_report,transport_report)==admission',1),
 ("parser.add_argument('--dispatch-kind',choices=proof.CALLBACK_MODES,default='legacy')",
  "parser.add_argument('--dispatch-kind',choices=('native-dispatch',),default='native-dispatch')",1),
 ('result=run_controls(args.image_report,args.output,expected_exit_kind=args.exit_kind,',
  'result=run_controls(args.image_report,args.transport_report,args.output,expected_exit_kind=args.exit_kind,',1))
FAULT_COMMON=(
 ('runtime_report','image_report',9),
 ('import build_disk_init_runtime as runtime',IMPORTS,1),
 ('original_runtime_verified=True','explicit_current103_prerequisites_verified=True',1),
 ("parser.add_argument('--runtime-report', type=Path, required=True)",
  "parser.add_argument('--image-report', type=Path, required=True)\n    parser.add_argument('--transport-report', type=Path, required=True)",1))
FAULT=(
 ("SCHEMA = 'heptakernel.disk-init-fault-stack-controls.v2'",
  "SCHEMA = 'heptakernel.path-stat-root-current-fault-stack-controls.v1'",1),
 ('paths = {Path(__file__).resolve(), *fault.source_paths()}',
  'paths = {Path(__file__).resolve(), *fault.source_paths(), *derivation.source_paths()}',1),
 ('def run_controls(image_report, output, *, capture_kind=fault.CAPTURE_KINDS[0]):',
  'def run_controls(image_report, transport_report, output, *, capture_kind=fault.CAPTURE_KINDS[1]):',1),
 ('    image_report = Path(image_report).resolve()',
  '    image_report = Path(image_report).resolve()\n    transport_report = Path(transport_report).resolve()',1),
 ('        original_report = image_report.read_bytes()',
  '        original_report = image_report.read_bytes()\n        original_transport_report = transport_report.read_bytes()',1),
 ('        baseline_runtime = runtime.verify_runtime(image_report)',
  "        admission = current.prerequisites(image_report, transport_report)\n        baseline_runtime = admission['view']\n        assert baseline_runtime['native_object_count'] == 103 and baseline_runtime['retained_object_count'] == 101\n        assert baseline_runtime['legacy_runtime_report'] is False\n        assert capture_kind == fault.CAPTURE_KINDS[1]",1),
 ("        result['image_report'] = stack.identity(image_report)",
  "        result['image_report'] = stack.identity(image_report)\n        result['transport_report'] = stack.identity(transport_report)\n        result['control_source_derivation'] = derivation.check()",1),
 ('        assert image_report.read_bytes() == original_report',
  '        assert image_report.read_bytes() == original_report\n        assert transport_report.read_bytes() == original_transport_report\n        assert current.prerequisites(image_report, transport_report) == admission',1),
 ("parser.add_argument('--capture-kind', choices=fault.CAPTURE_KINDS, default=fault.CAPTURE_KINDS[0])",
  "parser.add_argument('--capture-kind', choices=(fault.CAPTURE_KINDS[1],), default=fault.CAPTURE_KINDS[1])",1),
 ('result = run_controls(args.image_report, args.output, capture_kind=args.capture_kind)',
  'result = run_controls(args.image_report, args.transport_report, args.output, capture_kind=args.capture_kind)',1))
require=image_author.require
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def check_originals():
    image_author.check()
    result={}
    for name,pin in PINS.items():
        row=identity(ROOT/name)
        require(row['bytes']==pin['bytes'] and row['sha256']==pin['sha256'],
                'Pinned original control source changed: '+name)
        result[name]=row
    return result

def transform(kind,raw):
    changes=(*COMMON,*SYSCALL) if kind=='syscall' else (*FAULT_COMMON,*FAULT)
    text=raw.decode()
    for old,new,count in changes:
        require(text.count(old)==count and new not in text,
                'Control derivation anchor differs: '+kind+': '+old[:90])
        text=text.replace(old,new)
    restored=text
    for old,new,count in reversed(changes):
        require(restored.count(new)==count,'Control inverse anchor differs: '+kind+': '+new[:90])
        restored=restored.replace(new,old)
    require(restored.encode()==raw,'Complete original control source inverse differs')
    return text.encode()

def render():
    check_originals()
    return {OUTPUTS[kind]:transform(kind,path.read_bytes()) for kind,path in ORIGINALS.items()}

def source_paths():
    return {Path(__file__).resolve(),*[ROOT/name for name in PINS],*OUTPUTS.values(),
            *image_author.source_paths()}

def check():
    originals=check_originals();generated=render()
    for path,wanted in generated.items():
        require(path.read_bytes()==wanted,'Complete derived control source differs: '+str(path))
    return dict(schema='heptakernel.path-stat-root-current-control-source.v1',status='SOURCE_BOUND',
        originals=originals,derived={str(p.relative_to(ROOT)):identity(p) for p in generated},
        complete_control_source_inverses=True,original_globals_mutated=False,
        original_mutation_bodies_preserved=True,entry_gates='explicit-current103-image-and-transport',
        legacy_runtime_report=False,expected_control_counts=dict(syscall=57,fault=40),
        changed_images_executed=0,native_owner_calls=0,guest_executions=0,
        runtime_qualified=False,full_linux_acceptance='HOLD')

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true');args=parser.parse_args(argv)
    if args.write:
        for path,raw in render().items():
            temporary=path.with_suffix(path.suffix+'.new');temporary.write_bytes(raw);temporary.replace(path)
    print(json.dumps(check(),sort_keys=True))

if __name__=='__main__':main()
