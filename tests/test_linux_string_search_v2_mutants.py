#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Detect five separately compiled incorrect HIA string implementations."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_linux_string_search_v2_native as subject
n=subject.native


def variants():
    original=subject.author.source();mask=subject.MASK
    specs=[
        ('compare-magnitude','strcmp',f'negative:u64 = const() {{"value":{mask}}}',
         f'negative:u64 = const() {{"value":{mask-1}}}',[b'a\0',b'b\0'],[]),
        ('count-low32','strncmp','  branch valid loop(left,right,count,initial) invalid()',
         '  count_low:u32 = int.cast(count) {"mode":"wrap"}\n  count_narrow:u64 = int.cast(count_low) {"mode":"wrap"}\n  branch valid loop(left,right,count_narrow,initial) invalid()',
         [b'a\0',b'b\0'],[1<<32]),
        ('missing-nul-match','strchr','branch matched returned(oi) terminator(oa,oc,oi,observed)',
         'branch matched terminator(oa,oc,oi,observed) terminator(oa,oc,oi,observed)',[b'abc\0'],[0]),
        ('last-is-first','strrchr','  newest:u64 = select(matched,oi,olast)',
         f'  absent:u64 = const() {{"value":{mask}}}\n  no_last:bool = compare.eq(olast,absent)\n  take:bool = bool.and(matched,no_last)\n  newest:u64 = select(take,oi,olast)',[b'abac\0'],[97]),
        ('missing-nul-refusal','strcmp',f'invalid_result:u64 = const() {{"value":{subject.INVALID}}}',
         'invalid_result:u64 = const() {"value":0}',[b'aaa',b'aaa'],[]),
    ]
    for label,name,old,new,data,args in specs:
        start=original.index('fn '+subject.entry(name)+'(');end=original.index('\nend\n',start)+5
        body=original[start:end];n.require(body.count(old)==1,'Nonunique source control')
        yield label,name,original[:start]+body.replace(old,new)+original[end:],data,args


def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    (output/'executed-runner.py').write_bytes(Path(__file__).read_bytes())
    report=dict(schema='heptakernel.linux-string-search-v2-mutants.v1',status='FAIL',runner=n.identity(__file__),rows=[])
    try:
        for label,name,source,data,scalars in variants():
            folder=output/label;folder.mkdir();path=folder/'subject.hepta';path.write_text(source)
            built=n.build(folder/'build',path,subject.EXPORTS,args.core_compiler,args.disjoint_compiler_dir)
            loaded=n.Loaded(built);roots=[subject.Buffer(p) for p in data]
            expected=subject.corpus.expected(name,data,scalars)
            actual=loaded[subject.entry(name)](*subject.words(roots,scalars))
            n.require(actual!=expected,'Incorrect implementation escaped '+label)
            n.require(all(root.complete()==root.initial for root in roots),'Control changed a root')
            loaded.check()
            report['rows'].append(dict(label=label,name=name,args=scalars,data_hex=[x.hex() for x in data],
                expected=expected,actual=actual,detected=True,complete_roots_unchanged=True,
                build_report=n.identity(folder/'build/report.json')))
        report.update(status='PASS',incorrect_implementation_calls=len(report['rows']),production_calls=0,guest_executions=0)
    except BaseException as error: report['error']=repr(error);raise
    finally: n.save(output/'report.json',report)
    print(subject.encoded(dict(status=report['status'],incorrect_implementation_calls=len(report['rows']))))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--report',type=Path)
    parser.add_argument('--disjoint-compiler-dir',type=Path)
    args=parser.parse_args()
    if args.report:
        original=json.loads(args.report.read_bytes());subject.verify_report(original)
        built=json.loads(Path(original['build_report']['path']).read_bytes())
        args.core_compiler=Path(built['core']['path'])
        args.disjoint_compiler_dir=Path(built['compiler']['path']).parent
    if not args.core_compiler or not args.disjoint_compiler_dir: parser.error('pass --report or both compiler paths')
    campaign(args)


if __name__=='__main__':main()
