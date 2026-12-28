#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject altered string evidence without recompiling or loading HIA subjects."""
from __future__ import annotations
import argparse
import copy
import gzip
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_linux_string_search_v2_native as subject
n=subject.native


def run(report_path,output):
    original=json.loads(report_path.read_bytes());output.mkdir(parents=True,exist_ok=False)
    names=[]
    def reject(label,edit):
        value=copy.deepcopy(original);edit(value)
        try: subject.verify_report(value)
        except (ValueError,KeyError,TypeError,AssertionError): names.append(label);return
        raise ValueError('Changed report accepted '+label)
    with patch.object(subject.C,'CDLL',side_effect=AssertionError('Saved reader loaded a library')), \
         patch.object(n,'build',side_effect=AssertionError('Saved reader compiled a subject')):
        accepted=subject.verify_report(copy.deepcopy(original))
        reject('native-bool',lambda r:r.update(native_calls=True))
        reject('native-count',lambda r:r.update(native_calls=r['native_calls']-1))
        reject('oracle-count',lambda r:r.update(linux_oracle_calls=r['linux_oracle_calls']-1))
        reject('missing-export',lambda r:r['native_calls_by_function'].pop('strrchr'))
        reject('omitted-full-roots',lambda r:r['observed'].update(complete_roots=False))
        reject('guest-credit',lambda r:r['scope'].update(guest_executions=1))
        reject('bool-zero-scope',lambda r:r['scope'].update(guest_executions=False))
        reject('adoption-credit',lambda r:r['scope'].update(default_runtime_integrated=True))
        reject('missing-source',lambda r:r['source_inputs'].pop('src/linux_string_search_v2.hepta'))
        reject('protected-count',lambda r:r['protected'].update(protected_calls=0))
        reject('source-runner',lambda r:r['runner'].update(sha256='0'*64))
        # Update the identity as well, requiring the semantic reader to reject the payload.
        for label,kind in [('wrong-result','result'),('bool-index','index'),('changed-payload','after_hex')]:
            path=output/(label+'.jsonl.gz')
            with gzip.open(original['journal']['path'],'rt',encoding='utf-8') as src,gzip.open(path,'xt',encoding='utf-8') as dest:
                first=json.loads(src.readline())
                if kind=='result': first[kind]^=1
                elif kind=='index': first[kind]=False
                else: first[kind][0]='00'+first[kind][0][2:]
                dest.write(subject.encoded(first)+'\n')
                for line in src: dest.write(line)
            reject(label,lambda r,p=path:r.update(journal=n.identity(p)))
    result=dict(schema='heptakernel.linux-string-search-v2-replay-controls.v1',status='PASS',
        runner=n.identity(__file__),original_report=n.identity(report_path),controls=names,
        controls_detected=len(names),original=accepted,new_subject_calls=0,new_subject_compiles=0,new_library_loads=0)
    (output/'executed-runner.py').write_bytes(Path(__file__).read_bytes())
    n.save(output/'report.json',result);print(subject.encoded(result))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.output: run(args.report.resolve(),args.output.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='hia-string-replay-') as folder:
            run(args.report.resolve(),Path(folder)/'controls')


if __name__=='__main__':main()
