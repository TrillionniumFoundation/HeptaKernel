#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Statically qualify the actual locked-compiler callback wrapper/provider graph.

Objects come from the verified fresh component build. Changed instructions are
unexecuted decoded controls; neither original nor changed libraries are loaded.
"""
from __future__ import annotations
import argparse
import copy
from dataclasses import replace
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Compiled callback stack qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_callback_dispatch_build_support as component
import check_disk_init_syscall_exit_stack as proof


def run(native_report,output):
    native_report,output=Path(native_report).resolve(),Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-callback-dispatch-compiled-stack.v1',status='FAIL',
        native_executions=0,guest_executions=0,privileged_host_executions=0,
        changed_image_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        receipt=component.identity(native_report)
        built=component.verify(json.loads(native_report.read_bytes()))
        paths=set(component.source_paths())|proof.source_paths(callback_kind='native-dispatch')|{Path(__file__).resolve()}
        sources={str(path.relative_to(ROOT)):component.identity(path) for path in sorted(paths)}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert component.sha(raw)==row['sha256'];target.write_bytes(raw)
        library=Path(built['shared_library']['path'])
        parsed=component.elf(library.read_bytes())
        section=parsed['sections']['.text']
        symbols={name:row['value'] for name,row in parsed['symbols'].items()}
        rows=[]
        for name,row in built['native_text_binding'].items():
            original=built['caller'] if name==component.EXPORT else built['providers'][component.PROVIDER]
            rows.append(dict(row,object=component.identity(original['path']),exports={name:symbols[name]}))
        owners=proof.bind_dispatch_objects(rows,symbols)
        decoder=Path(shutil.which('objdump')).resolve();decoder_id=component.identity(decoder)
        instructions=component.stack.decode(section['data'],section['address'],decoder)
        spans=[(row['text_base'],row['text_base']+row['text_bytes']) for row in rows]
        def analyzer(chosen=None):
            return component.stack.Analyzer(instructions if chosen is None else chosen,spans,symbols,-1,65536)
        analyzed=analyzer();dispatch=proof.analyze_dispatch(analyzed,symbols,owners)
        caller=owners[component.EXPORT];provider=owners[component.PROVIDER]
        entry=symbols[component.EXPORT];body=caller['text_base'];provider_entry=symbols[component.PROVIDER]
        assert entry-body==898 and caller['text_bytes']==997
        assert provider_entry-provider['text_base']==3890 and provider['text_bytes']==3979
        assert caller['relocations'][0]['offset']==683
        assert dispatch['calls']==[dict(address=body+983,target=body,caller_debt=136,bound=3352)]
        external=dispatch['provider_call']
        assert external==dict(address=body+682,target=provider_entry,caller_debt=968,bound=3208)
        assert dispatch['internal_functions']==[body,entry]
        assert [row['function'] for row in dispatch['provider_call_path']]==[entry,body]
        assert dispatch['provider_call_entry_debt']==136+8+968==1112
        assert dispatch['provider_call_entry_bound']==dispatch['bytes']==136+8+3208==3352
        assert analyzed.functions[(provider_entry,'native')]['bytes']==2232
        assert len(analyzed.functions)==7 and not analyzed.handoff_sites
        controls=[]
        def reject(name,operation):
            try:operation()
            except component.stack.ProofError as error:
                controls.append(dict(name=name,status='REJECT',reason=str(error),executed=False))
            else:raise AssertionError(('compiled callback control accepted',name))
        def redirected(address,target):
            changed=dict(instructions);call=changed[address]
            changed[address]=replace(call,raw=b'\xe8'+struct.pack('<i',target-call.following),operands=hex(target))
            return changed
        wrong=copy.deepcopy(owners);wrong[component.EXPORT]['relocations'][0]['offset']+=1
        reject('external-relocation-offset',lambda:proof.analyze_dispatch(analyzer(),symbols,wrong))
        reject('wrapper-bypasses-original-relocation',lambda:proof.analyze_dispatch(
            analyzer(redirected(body+983,provider_entry)),symbols,owners))
        reject('body-calls-provider-internal-body',lambda:proof.analyze_dispatch(
            analyzer(redirected(body+682,provider['text_base'])),symbols,owners))
        reject('recursive-export-wrapper',lambda:proof.analyze_dispatch(
            analyzer(redirected(body+983,entry)),symbols,owners))
        changed=dict(instructions)
        returns=[row for row in instructions.values() if body<=row.address<entry and row.operation=='ret']
        assert len(returns)==3
        for ret in returns:
            leave=changed[ret.address-1];assert leave.raw==b'\xc9'
            changed[leave.address]=replace(leave,raw=b'\x0f\x0b',operation='ud2',operands='')
        reject('internal-body-has-no-ordinary-return',lambda:proof.analyze_dispatch(analyzer(changed),symbols,owners))
        bad_rows=copy.deepcopy(rows)
        next(row for row in bad_rows if component.PROVIDER in row['exports'])['exports']['unbound_export']=provider_entry+1
        reject('provider-export-map-changed',lambda:proof.bind_dispatch_objects(bad_rows,symbols))
        wrong=copy.deepcopy(owners);wrong[component.PROVIDER]['text_base']=provider_entry
        reject('provider-internal-graph-leaves-bound-object',lambda:proof.analyze_dispatch(analyzer(),symbols,wrong))
        assert len(controls)==7
        assert component.identity(native_report)==receipt and component.identity(decoder)==decoder_id
        component.verify(built)
        for name,row in sources.items():
            assert component.identity(ROOT/name)==row
            assert component.sha((output/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',native_report=receipt,source_inputs=sources,decoder=decoder_id,
            compiler_identities=built['compilers'],caller=caller,provider=provider,
            dispatch=dispatch,functions=[row for _,row in sorted(analyzed.functions.items())],
            controls=controls,rejected_controls=7,
            export_wrapper_bytes_before_provider_body=144,external_provider_local_bound=3208,
            provider_entry_bound_from_dispatch=3352,callback_finish_peak_bytes=224+8+3352,
            standalone_required_stack_bytes=built['stack']['required_stack_bytes'],
            original_objects_and_loaded_text_unchanged=True,changed_image_files_retained=0,
            complete_runtime_proof_required=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:component.write_json(output/'report.json',report)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args.native_report,args.output)
    print(json.dumps({key:report[key] for key in ('status','rejected_controls',
        'provider_entry_bound_from_dispatch','callback_finish_peak_bytes','native_executions',
        'guest_executions','changed_image_executions')},sort_keys=True))


if __name__=='__main__':main()
