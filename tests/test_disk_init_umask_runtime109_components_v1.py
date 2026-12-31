#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Regress saved-component isolation and damaged-evidence rejection; no target calls."""
from __future__ import annotations
import argparse,copy,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_umask_runtime109_components_v1 as component


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('initializer-build-report','initializer-execution-report','frame-build-report','frame-execution-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    init=component.read(args.initializer_build_report);frame=component.read(args.frame_build_report)
    init_host=component.read(args.initializer_execution_report);frame_host=component.read(args.frame_execution_report)
    inputs={name:component.identity(getattr(args,name)) for name in
        ('initializer_build_report','initializer_execution_report','frame_build_report','frame_execution_report')}
    initial=component.identity(component.__file__)
    ambient={str(p.relative_to(ROOT)) for p in component.init_build.source_paths()}
    assert set(init['source_inputs'])<ambient,'Regression must exercise additional ambient imports'
    static={'initializer':component.static_readback('initializer',args.initializer_build_report,init),
            'frame':component.static_readback('frame',args.frame_build_report,frame)}
    replay={'initializer':component.initializer_evidence(args.initializer_execution_report,init),
            'frame':component.frame_evidence(args.frame_execution_report,args.frame_build_report,frame)}
    controls=[]
    def save(name,value):
        path=output/(name+'.json');path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n');return path
    def reject(name,action):
        try:action()
        except ValueError as error:controls.append(dict(name=name,status='REJECTED',reason=str(error)))
        else:raise AssertionError('Damaged saved evidence accepted: '+name)
    def changed_artifact(name,section,mutate):
        report=copy.deepcopy(init_host)
        artifact=component.read(Path(report[section]['evidence']['path']));mutate(artifact)
        report[section]['evidence']=component.identity(save(name+'-artifact',artifact))
        return save(name,report)
    def duplicate_guard(value):value['allocated_rows'][1]=copy.deepcopy(value['allocated_rows'][0])
    path=changed_artifact('protected-duplicate-row','protected',duplicate_guard)
    reject('protected-duplicate-row',lambda:component.initializer_evidence(path,init))
    def change_shape(value):value['raw_rows'][0]['lengths'][0]=2
    path=changed_artifact('protected-wrong-full-width-length','protected',change_shape)
    reject('protected-wrong-full-width-length',lambda:component.initializer_evidence(path,init))
    def bool_status(value):value['allocated_rows'][0]['wait_status']=False
    path=changed_artifact('protected-noninteger-status','protected',bool_status)
    reject('protected-noninteger-status',lambda:component.initializer_evidence(path,init))
    value=copy.deepcopy(init_host);value['literal']['calls']-=1;path=save('initializer-section-count',value)
    reject('initializer-section-count',lambda:component.initializer_evidence(path,init))
    def forge_predecessor(value):
        row=value['rows'][2]
        owner=bytes.fromhex(row['before'][0]['hex']);owner=component.init_test.put(owner,48,1)
        row['before'][0]={'hex':owner.hex()};row['after'][0]={'hex':owner.hex()}
    path=changed_artifact('initializer-forged-predecessor','retained',forge_predecessor)
    reject('initializer-forged-predecessor',lambda:component.initializer_evidence(path,init))
    value=copy.deepcopy(frame_host);raw=bytearray.fromhex(value['cases'][0]['after'][0]);raw[0]^=1
    value['cases'][0]['after'][0]=raw.hex();path=save('frame-register-corruption',value)
    reject('frame-register-corruption',lambda:component.frame_evidence(path,args.frame_build_report,frame))
    value=copy.deepcopy(frame_host);value['actual_native_calls']-=1;path=save('frame-native-count',value)
    reject('frame-native-count',lambda:component.frame_evidence(path,args.frame_build_report,frame))
    value=copy.deepcopy(init);del value['source_inputs']['tests/test_fs_umask_owner_v1.py']
    path=save('initializer-missing-frozen-input',value)
    reject('initializer-missing-frozen-input',lambda:component.static_readback('initializer',path,value))
    assert len(controls)==8
    for row in inputs.values():component.checked(row)
    assert component.identity(component.__file__)==initial
    result=dict(schema='heptakernel.runtime109-component-reader-regression.v1',status='PASS',
        inputs=inputs,reader=initial,driver=component.identity(__file__),
        ambient_initializer_paths=len(ambient),canonical_initializer_paths=len(init['source_inputs']),
        static_readbacks=static,observation_replays=replay,corruption_controls=controls,
        new_native_calls=0,new_hia_compiler_invocations=0,guest_executions=0)
    save('report',result)
    print(json.dumps(dict(status='PASS',ambient_paths=len(ambient),canonical_paths=len(init['source_inputs']),
                         corruption_controls=len(controls),new_native_calls=0)))


if __name__=='__main__':main()
