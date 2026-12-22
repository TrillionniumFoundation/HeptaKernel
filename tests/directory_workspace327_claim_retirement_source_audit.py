#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe real project opens/imports and pure model transitions; no HIA runs."""
from __future__ import annotations
import argparse,collections,ctypes,hashlib,json,lzma,os,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Source audit requires assertions')
ROOT=Path(__file__).resolve().parents[1]
DYNAMIC_ORIGINALS=(
    'src/default_task_workspace_activation.hepta',
    'src/disk_init_workspace_claim.hepta',
    'compatibility/disk-init-workspace-claim-abi.json',
    'tests/default_task_workspace_mapping_cases.py')
def identity(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write_json(path,value):
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def audit_hook(root,output,active,opened,writes,processes,native_loading):
    def audit(event,args):
        if not active[0]:return
        if event=='subprocess.Popen':
            processes.append(dict(executable=str(args[0]),argv=[str(x) for x in args[1]]))
            raise RuntimeError('Pure source audit refuses subprocess launch')
        if event in ('ctypes.dlopen','ctypes.dlsym','ctypes.dlsym/handle'):
            native_loading.append(dict(event=event,arguments=[repr(x) for x in args]))
            raise RuntimeError('Pure source audit refuses foreign library loading or symbol resolution')
        if event!='open' or not args or not isinstance(args[0],str):return
        path=Path(args[0]).resolve()
        if not path.is_relative_to(root) or path.is_relative_to(output):return
        flags=args[2] if len(args)>2 and isinstance(args[2],int) else 0
        if flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):writes.add(path)
        # CPython can attempt absent bytecode caches before reading source.
        if path.is_file():opened.add(path)
    return audit
def run(output):
    output=Path(output).resolve()
    assert output!=ROOT and not ROOT.is_relative_to(output)
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema='heptakernel.directory-workspace327-claim-retirement-source-open-audit.v1',
        status='RUNNING',output=str(output),root=str(ROOT),driver=identity(Path(__file__).resolve()),
        python=identity(Path(sys.executable).resolve()),python_version=sys.version,
        standard_ctypes_initialization_completed_before_audit=True,
        ctypes_source=identity(Path(ctypes.__file__).resolve()),
        pure_model_transitions=0,new_hia_compiler_processes=None,new_native_gate_calls=None,
        new_native_subject_calls=None,guest_executions=0)
    write_json(output/'report.json',result)
    active=[True];opened=set();writes=set();processes=[];native_loading=[];events=[]
    start=time.monotonic()
    sys.addaudithook(audit_hook(ROOT,output,active,opened,writes,processes,native_loading))
    try:
        sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
        import directory_workspace327_claim_retirement_runtime_support as runtime
        binding=runtime.source_binding()
        counts=collections.Counter();returns=collections.Counter();names=set()
        for sequence,case in enumerate(runtime.cases.cases(),1):
            assert case['name'] not in names;names.add(case['name'])
            code,after,info=runtime.cases.expected(case)
            counts[case['entry']]+=1;returns[str(code)]+=1
            events.append(dict(sequence=sequence,name=case['name'],entry=case['entry'],
                category=case['category'],return_u64_decimal=str(code),stage=info['stage'],
                complete_after_buffer_sha256=[hashlib.sha256(x).hexdigest() for x in after]))
            result['pure_model_transitions']+=1
        active[0]=False
        assert result['pure_model_transitions']==runtime.EXPECTED_CASES==2401
        assert dict(counts)==runtime.EXPECTED_ENTRIES
        modules={}
        for name,module in tuple(sys.modules.items()):
            filename=getattr(module,'__file__',None)
            if not filename:continue
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():modules[name]=path
        # Discovery itself is deliberately outside the observed interval.
        # Its read-through must not manufacture the audit's coverage.
        declared=set(runtime.source_paths())
        consumed=opened|set(modules.values())
        missing=sorted(consumed-declared)
        result.update(actual_project_reads=[str(p.relative_to(ROOT)) for p in sorted(opened)],
            loaded_project_modules={name:str(path.relative_to(ROOT)) for name,path in sorted(modules.items())},
            missing_declared_inputs=[str(p.relative_to(ROOT)) for p in missing],
            project_writes=[str(p.relative_to(ROOT)) for p in sorted(writes)],
            process_launch_attempts=processes,native_loading_attempts=native_loading,
            declared_source_count=len(declared),
            actual_project_read_count=len(opened),loaded_project_module_count=len(modules))
        assert not processes,processes
        assert not native_loading,native_loading
        assert not writes,writes
        assert not missing,missing
        controls=[]
        for relative in DYNAMIC_ORIGINALS:
            path=(ROOT/relative).resolve()
            assert path in opened and path in declared,relative
            missing_if_omitted=sorted(consumed-(declared-{path}))
            assert missing_if_omitted==[path],(relative,missing_if_omitted)
            controls.append(dict(omitted_declaration=relative,actual_open_observed=True,
                omitted_inventory_would_be_rejected=True))
        source_inputs={str(path):identity(path) for path in sorted(declared)}
        with lzma.open(output/'model-events.jsonl.xz','wt',encoding='utf-8',preset=0) as stream:
            for row in events:stream.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')
        write_json(output/'source-binding.json',binding)
        result.update(status='PASS',entries=dict(counts),returns=dict(returns),
            source_inputs=source_inputs,source_binding=identity(output/'source-binding.json'),
            model_events=identity(output/'model-events.jsonl.xz'),omission_controls=controls,
            complete_observed_project_reads_declared=True,all_loaded_project_modules_declared=True,
            new_hia_compiler_processes=0,new_native_gate_calls=0,new_native_subject_calls=0,
            observation_scope='After standard ctypes initialization, actual runtime import and source-binding reads plus all 2401 pure model transitions; subprocess launch and ctypes dlopen/dlsym refused; not a universal future-read proof')
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        active[0]=False
        result['process_launch_attempts']=processes
        result['native_loading_attempts']=native_loading
        result['elapsed_seconds']=time.monotonic()-start
        write_json(output/'report.json',result)
    return result
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True)
    args=parser.parse_args();result=run(args.output)
    fields=('schema','status','declared_source_count','actual_project_read_count','loaded_project_module_count',
        'pure_model_transitions','new_hia_compiler_processes','new_native_gate_calls','new_native_subject_calls','guest_executions')
    print(json.dumps({key:result[key] for key in fields},sort_keys=True))
if __name__=='__main__':main()
