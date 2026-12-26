#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mutation controls for a retained native fault-controls campaign; no execution."""
from __future__ import annotations
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import shutil

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--campaign',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();source=args.campaign.resolve();output=args.output.resolve()
    spec=importlib.util.spec_from_file_location('fault_native',Path(__file__).with_name('disk_init_fault_controls_native.py'))
    native=importlib.util.module_from_spec(spec);spec.loader.exec_module(native)
    positive=native.verify_saved(source)
    output.mkdir(parents=True,exist_ok=False)
    original=(source/'report.json').read_bytes()
    records=[]
    def altered(label,mutate):
        target=output/label;shutil.copytree(source,target)
        report=json.loads(original)
        def replace(name,data):
            raw=(json.dumps(data,sort_keys=True)+'\n').encode() if not isinstance(data,bytes) else data
            (target/name).write_bytes(raw)
            report['artifacts'][name]={'bytes':len(raw),'sha256':native.digest(raw)}
        mutate(target,report,replace)
        (target/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        try:native.verify_saved(target)
        except (RuntimeError,KeyError,ValueError,TypeError,OSError) as error:
            records.append({'name':label,'rejected':True,'error':str(error)})
        else:raise RuntimeError('Corruption was accepted: '+label)
    altered('omitted-artifact',lambda p,r,w:r['artifacts'].pop('host-refusals.stdout'))
    altered('unlisted-artifact',lambda p,r,w:(p/'unlisted.txt').write_text('unexpected'))
    def wrong_return(p,r,w):
        host=json.loads((p/'host-refusals.stdout').read_text())
        host['observations'][0]['return_u64']='0';w('host-refusals.stdout',host)
    altered('refreshed-wrong-refusal',wrong_return)
    def duplicate(p,r,w):
        host=json.loads((p/'host-refusals.stdout').read_text())
        host['observations'][1]=copy.deepcopy(host['observations'][0]);w('host-refusals.stdout',host)
    altered('refreshed-duplicate-observation',duplicate)
    altered('refreshed-guest-failure',lambda p,r,w:w('capture-pc.debug',b'HKFAULT:FAIL\n'))
    def wrong_machine(p,r,w):
        name='capture-pc.command.json';command=json.loads((p/name).read_text())
        command['argv'][command['argv'].index('-machine')+1]='q35,accel=tcg';w(name,command)
    altered('refreshed-wrong-machine',wrong_machine)
    altered('missing-machine',lambda p,r,w:r['guests'].pop())
    altered('false-host-control',lambda p,r,w:r.update(host_success_control_detected=False))
    if (source/'report.json').read_bytes()!=original:raise RuntimeError('Original report changed')
    if native.verify_saved(source)!=positive:raise RuntimeError('Original evidence changed')
    report={'schema':'heptakernel.fault-controls-saved-controls.v1','status':'PASS',
        'original_report_sha256':native.digest(original),'positive':positive,
        'controls':records,'rejected_controls':len(records),'native_execution_performed':False}
    (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'status':'PASS','rejected_controls':len(records),'native_execution_performed':False}))

if __name__=='__main__':main()
