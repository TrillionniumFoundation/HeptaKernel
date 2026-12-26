#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test fixed RF machine and compiler provenance on copied actual artifacts."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('RF provenance controls require assertions')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rf-provider-report',type=Path,required=True)
    parser.add_argument('--build-report',type=Path,required=True)
    parser.add_argument('--checker',type=Path,required=True)
    parser.add_argument('--inspector',type=Path,required=True)
    parser.add_argument('--checker-root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    spec=importlib.util.spec_from_file_location('_rf_provenance_controls_checker',args.checker)
    checker=importlib.util.module_from_spec(spec);sys.modules[spec.name]=checker;spec.loader.exec_module(checker)
    args.output.mkdir(parents=True,exist_ok=False)
    baseline=checker.validate_rf_provider(args.rf_provider_report,args.checker_root,args.inspector)
    (args.output/'baseline.json').write_text(json.dumps(baseline,indent=2,sort_keys=True)+'\n')
    original=json.loads(args.rf_provider_report.read_bytes())
    build=json.loads(args.build_report.read_bytes())
    owner=build['providers']['owner']['object'];checker.read(owner)
    original_inputs={**baseline['inputs'],owner['path']:owner,
        str(args.build_report.resolve()):checker.identity(args.build_report),
        str(Path(__file__).resolve()):checker.identity(__file__)}
    qualification_root=Path(original['compiler']['path']).resolve().parent
    inspector=checker.module_at('_rf_controls_unchanged_inspector',args.inspector)
    base=inspector.load_base(args.checker_root)
    results=[]

    def clone_qualification(provider,directory):
        output=directory/'qualification'
        output.mkdir()
        count=0
        for name,row in baseline['inputs'].items():
            path=Path(name)
            if not path.is_relative_to(qualification_root):
                continue
            destination=output/path.relative_to(qualification_root)
            destination.parent.mkdir(parents=True,exist_ok=True)
            destination.write_bytes(checker.read(row));count+=1
        checker.require(count>=7,'incomplete qualification copy')
        provider['compiler']=checker.identity(output/'compiler-rebuilt-2')
        provider['compiler_report']=checker.identity(output/'report.json')
        for run in provider['compilations']:
            run['command']=[provider['compiler']['path']]
        return output,count

    cases={
        'fixed-complete-rf-mask':('RF provider source/compiler/whole-object identity differs',False),
        'wrong-source-profile':('RF provider source/compiler/whole-object identity differs',False),
        'qualified-b3-image':('Kernel-RF compiler identity mismatch: B3.image.bin',True),
        'exact-recorded-rflags':('RF exact qualified terminal contract differs',True),
        'complete-recorded-guards':('RF exact qualified terminal contract differs',True),
        'retained-refusal-evidence':('kernel-rf-refuse-attribute.json',True),
        'retained-old-profile-object':('extended-x86_native_irq_entry.stdout',True),
        'old-checker-rejects-rf-object':('raw IRQ export bytes differ',False)}
    for name,(expected,clone) in cases.items():
        directory=args.output/name;directory.mkdir()
        provider=copy.deepcopy(original)
        patches=[]
        copied_count=0
        qualified=None
        if clone:
            qualified,copied_count=clone_qualification(provider,directory)
        if name=='fixed-complete-rf-mask':
            path=directory/'rf-mutant.o'
            raw=bytearray(checker.read(provider['object']))
            section=base.elf(raw)['sections']['.text']
            at=section['offset']+240
            old=bytes.fromhex('48f7c228f5feff');new=bytes.fromhex('48f7c228f5fcff')
            checker.require(raw[at:at+7]==old,'RF flags mutation anchor differs')
            raw[at:at+7]=new;path.write_bytes(raw)
            provider['object']=checker.identity(path)
            provider['whole_text_sha256']=hashlib.sha256(
                raw[section['offset']:section['offset']+section['size']]).hexdigest()
            patches.append(dict(path=str(path),file_offset=at,old_hex=old.hex(),new_hex=new.hex(),
                                meaning='deliberately admit additional forbidden saved-flag bit 17'))
        elif name=='wrong-source-profile':
            source=args.checker_root/'src/x86_native_irq_entry.hepta'
            provider['source']=checker.identity(source)
            patches.append(dict(report_field='source',replacement=provider['source']))
        elif name=='qualified-b3-image':
            path=qualified/'B3.image.bin';raw=bytearray(path.read_bytes());old=raw[0];raw[0]^=1;path.write_bytes(raw)
            patches.append(dict(path=str(path),file_offset=0,old_byte=old,new_byte=raw[0]))
        elif name in ('exact-recorded-rflags','complete-recorded-guards'):
            path=qualified/'report.json';record=json.loads(path.read_bytes())
            if name=='exact-recorded-rflags':
                record['kernel_rf']['allowed_rflags']|=1<<17
                patches.append(dict(report_field='kernel_rf.allowed_rflags',value=record['kernel_rf']['allowed_rflags']))
            else:
                del record['kernel_rf']['guard_offsets']['post-flags-allowed']
                patches.append(dict(report_change='remove kernel_rf.guard_offsets.post-flags-allowed'))
            path.write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
            provider['compiler_report']=checker.identity(path)
            provider['compiler_qualification']['qualification_report_sha256']=provider['compiler_report']['sha256']
        elif name in ('retained-refusal-evidence','retained-old-profile-object'):
            path=qualified/expected;identity=checker.identity(path);path.unlink()
            patches.append(dict(deleted_copy=identity))
        provider_path=directory/'provider.json'
        provider_path.write_text(json.dumps(provider,indent=2,sort_keys=True)+'\n')
        observed=None
        exception=None
        try:
            if name=='old-checker-rejects-rf-object':
                inspector.inspect(owner['path'],original['object']['path'],args.checker_root,
                    owner['sha256'],original['object']['sha256'])
            else:
                checker.validate_rf_provider(provider_path,args.checker_root,args.inspector)
        except (ValueError,AssertionError,RuntimeError,FileNotFoundError) as exc:
            observed=str(exc);exception=type(exc).__name__
        checker.require(observed is not None and expected in observed,
                        name+': intended refusal absent: '+str(observed))
        if name in ('retained-refusal-evidence','retained-old-profile-object'):
            checker.require(exception=='FileNotFoundError','missing evidence failed at an unrelated gate')
        result=dict(name=name,status='PASS',expected_refusal=expected,observed_refusal=observed,
            exception=exception,provider_report=checker.identity(provider_path),patches=patches,
            complete_qualification_input_copies=copied_count,report_identities_refreshed_for_control=True)
        (directory/'result.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
        results.append(result);print(name+' PASS',flush=True)
    checker.require({p:checker.identity(p) for p in original_inputs}==original_inputs,
                    'original RF qualification or old checker inputs changed')
    report=dict(schema='heptakernel.owner-kernel-rf-provenance-controls.v1',status='PASS',
        control_count=len(results),controls=results,original_inputs=original_inputs,
        baseline=checker.identity(args.output/'baseline.json'),all_original_inputs_reread=True,
        target_executions=0,altered_compiler_executions=0,altered_object_executions=0,
        guest_executions=0,old_profile_definition_changed=False,complete_runtime_stack_qualified=False)
    path=args.output/'report.json';path.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',controls=len(results),report=checker.identity(path)),sort_keys=True))


if __name__=='__main__':
    main()
