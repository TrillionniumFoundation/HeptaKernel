#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run an existing runtime consumer inside an explicit, verified provider selection.

The original main, validators and component reports remain authoritative. This
adapter brackets their entire execution, including their final input readback.
Its own receipt is a sibling of the consumer output, never an insertion into
the consumer's already frozen artifact manifest.
"""
from __future__ import annotations
import argparse
import ast
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime profile consumers require Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as retained
import build_disk_init_open_normalized_runtime as candidate
import disk_init_open_normalized_runtime_selection as selection
SCHEMA='heptakernel.disk-init-runtime-profile-consumer.v1'
PROFILES=('frozen-open','normalized-open')
MAKEFILE=ROOT/'tools/disk_init_runtime.mk'


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def option(arguments,name):
    prefix='--'+name
    positions=[i for i,value in enumerate(arguments) if value==prefix or value.startswith(prefix+'=')]
    if not positions:return None
    assert len(positions)==1,('duplicate consumer argument',prefix)
    i=positions[0];value=arguments[i]
    if value.startswith(prefix+'='):return value[len(prefix)+1:]
    assert i+1<len(arguments) and not arguments[i+1].startswith('--'),prefix
    return arguments[i+1]


def consumer_roles(consumer):
    """Read the existing recipes rather than maintaining a second role table."""
    relative=str(consumer.relative_to(ROOT))
    text=MAKEFILE.read_text().replace('\\\n',' ')
    matches=[]
    for line in text.splitlines():
        if not line.startswith('\t'):continue
        pattern=r'(?:^|\s)'+re.escape(relative)+r'(?:\s|$)'
        if re.search(pattern,line):matches.append(line)
    assert matches,('consumer is not an existing runtime recipe',relative)
    roles={}
    for line in matches:
        for argument,role in re.findall(r'--([a-z-]+-report)\s+\$\(call disk_init_component_report,([a-z_.]+)\)',line):
            assert argument not in roles or roles[argument]==role
            roles[argument]=role
    return roles


def reject_report_abbreviations(consumer,arguments,roles):
    """Argparse abbreviations must never bypass exact receipt-role binding."""
    full={'--runtime-report',*('--'+name for name in roles)}
    for node in ast.walk(ast.parse(Path(consumer).read_text(),filename=str(consumer))):
        if isinstance(node,ast.Constant) and isinstance(node.value,str):
            value=node.value
            if re.fullmatch(r'(?:--)?[a-z][a-z0-9-]*-report',value):
                full.add(value if value.startswith('--') else '--'+value)
    for value in arguments:
        if not value.startswith('--'):continue
        name=value.split('=',1)[0]
        if name not in full and any(option.startswith(name) for option in full):
            raise AssertionError(('abbreviated report option is not supported',name,sorted(full)))


def bind_arguments(consumer,arguments,runtime_path,runtime):
    roles=consumer_roles(consumer);bound={};independent={}
    reject_report_abbreviations(consumer,arguments,roles)
    value=option(arguments,'runtime-report')
    if value is not None:
        assert Path(value).resolve()==runtime_path,('wrong selected runtime report',value,runtime_path)
        bound['runtime-report']=identity(runtime_path)
    for argument,role in roles.items():
        value=option(arguments,argument)
        if value is None:continue
        row=runtime['native']
        for part in role.split('.'):row=row[part]
        expected=identity(row['path'])
        assert expected==row,(argument,role,'component receipt identity')
        actual=identity(value)
        assert actual==expected,(argument,role,'component does not belong to selected runtime')
        bound[argument]=dict(actual,role=role)
    for i,value in enumerate(arguments):
        if not value.startswith('--'):continue
        name=value[2:].split('=',1)[0]
        if not name.endswith('-report') or name in bound:continue
        path=option(arguments,name)
        if path is not None:independent[name]=identity(path)
    return dict(runtime_components=bound,independent_input_reports=independent)


def verify_profile(profile,path):
    path=Path(path).resolve()
    if profile=='normalized-open':
        wrapper,built=candidate.verify(path)
        return wrapper,Path(wrapper['runtime_report']['path']).resolve(),built
    assert profile=='frozen-open',profile
    assert not selection.ACTIVE
    assert selection.ordinary.PROVIDERS['opening']==(selection.frozen,'vfs_open_syscalls')
    assert selection.owned.open_owner is selection.frozen and selection.owned.OPEN_SOURCES['openat']==selection.frozen.SOURCE
    assert selection.frame_candidate.frame.ABI==selection.frame_candidate.ORIGINAL_ABI
    assert selection.frame_candidate.frame.author.PROVIDERS['vfs_open_syscalls']==selection.frame_candidate.OLD_NAME
    built=retained.verify_runtime(path)
    return None,path,built


def write_json(path,value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def execute(profile,profile_report,command,execution_report=None):
    assert profile in PROFILES and command
    consumer=Path(command[0])
    if not consumer.is_absolute():consumer=ROOT/consumer
    consumer=consumer.resolve()
    assert consumer.is_relative_to(ROOT/'tests') and consumer.suffix=='.py'
    arguments=list(command[1:])
    output_text=option(arguments,'output');assert output_text is not None,'consumer requires --output'
    output=Path(output_text).resolve()
    destination=(Path(execution_report).resolve() if execution_report else output.with_name(output.name+'-selection.json'))
    assert destination!=output/'report.json' and not destination.is_relative_to(output)
    assert not destination.exists(),'selection receipt already exists'
    receipt=dict(schema=SCHEMA,status='FAIL',profile=profile,consumer=identity(consumer),
        argv=[str(consumer),*arguments],output=str(output),
        profile_report=identity(profile_report),runtime_qualified=False,guest_credit_transferred=False,
        original_consumer_main_executed=False,validator_functions_replaced=False,
        historical_receipts_rewritten=False,consumer_artifact_manifest_modified=False,
        full_linux_acceptance='HOLD')
    functions=(retained.verify_runtime,candidate.verify)
    sources={str(path.relative_to(ROOT)):identity(path) for path in (
        Path(__file__).resolve(),MAKEFILE,consumer,Path(retained.__file__).resolve(),
        Path(candidate.__file__).resolve(),Path(selection.__file__).resolve())}
    receipt['source_inputs']=sources
    try:
        wrapper,runtime_path,built=verify_profile(profile,profile_report)
        receipt.update(runtime_report=identity(runtime_path),image=built['executable']['image'],
            native_linked_object_count=built['native_linked_object_count'],
            selection=wrapper['selection'] if wrapper else None,
            selected_open=wrapper['selected_open'] if wrapper else None,
            argument_binding=bind_arguments(consumer,arguments,runtime_path,built))
        destination.parent.mkdir(parents=True,exist_ok=True)
        write_json(destination,receipt)
        before_argv=sys.argv
        context=selection.selected() if profile=='normalized-open' else nullcontext()
        try:
            with context:
                if profile=='normalized-open':selection.assert_selected()
                sys.argv=[str(consumer),*arguments]
                receipt['original_consumer_main_executed']=True
                try:runpy.run_path(str(consumer),run_name='__main__')
                except SystemExit as error:
                    if error.code not in (None,0):raise
                if profile=='normalized-open':selection.assert_selected()
        finally:sys.argv=before_argv
        assert retained.verify_runtime is functions[0] and candidate.verify is functions[1]
        assert not selection.ACTIVE
        verify_profile(profile,profile_report)
        assert identity(profile_report)==receipt['profile_report']
        assert identity(runtime_path)==receipt['runtime_report']
        assert bind_arguments(consumer,arguments,runtime_path,built)==receipt['argument_binding']
        for row in sources.values():assert identity(row['path'])==row
        consumer_report=output/'report.json';result=json.loads(consumer_report.read_bytes())
        assert result['status'] in ('PASS','BUILT'),result.get('status')
        receipt.update(status='PASS',consumer_report=identity(consumer_report),
            consumer_status=result['status'],consumer_runtime_qualified=result.get('runtime_qualified'),
            full_runtime_preflight_and_readback=True,selection_restored=True,
            consumer_sources_and_argument_receipts_reread=True)
    except BaseException as error:
        receipt.update(status='FAIL',error=repr(error),selection_restored=not selection.ACTIVE)
        raise
    finally:
        destination.parent.mkdir(parents=True,exist_ok=True)
        write_json(destination,receipt)
    return receipt


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',choices=PROFILES,required=True)
    parser.add_argument('--profile-report',type=Path,required=True)
    parser.add_argument('--execution-report',type=Path)
    parser.add_argument('command',nargs=argparse.REMAINDER)
    args=parser.parse_args()
    command=args.command[1:] if args.command[:1]==['--'] else args.command
    if not command:parser.error('a consumer script and its original arguments are required after --')
    result=execute(args.profile,args.profile_report,command,args.execution_report)
    print(json.dumps({key:result[key] for key in ('schema','status','profile','consumer_status','runtime_qualified','guest_credit_transferred')}))


if __name__=='__main__':main()
