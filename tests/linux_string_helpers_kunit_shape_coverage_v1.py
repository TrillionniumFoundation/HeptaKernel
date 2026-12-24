#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze exact four-case original string_helpers host operation-shape denominator."""
from linux_string_native_v1 import ROOT,sha,run
from linux_string_helpers_kunit_size_case_v1 import REV,KUNIT_BLOB,KUNIT_SHA
import argparse,json,hashlib,re
from pathlib import Path
assert __debug__
OUT=ROOT/'compatibility/native-linux-string-helpers-kunit-shape-coverage-v1.json'
def generate(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/string_helpers_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB
    names=[n.decode() for n in re.findall(rb'KUNIT_CASE\((test_\w+)\)',raw)];assert names==['test_get_size','test_upper_lower','test_unescape','test_escape']
    a=ROOT/'validation/native-linux-string-helpers-kunit-size-case-v1-20261224/report.json';b=ROOT/'validation/native-linux-string-helpers-kunit-escape-v1-20261224/report.json';x=json.loads(a.read_text());y=json.loads(b.read_text())
    assert x['status']==y['status']=='PASS' and x['original_kunit_git_blob']==y['original_kunit_git_blob']==KUNIT_BLOB and x['original_KUnit_runtime']==y['original_KUnit_runtime']=='NOT_RUN'
    assert x['shape_rows']==dict(get_size=72,upper_lower=4) and y['counts']==dict(escape_output=1024,escape_overflow=1024,unescape_disjoint=16,unescape_inplace_one_original_shape=1,unescape_inplace_additional_flags=15)
    refs=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes())) for p in (a,b)]
    return dict(schema='heptakernel.ordinary-string-helpers-kunit-shape-coverage.v1',linux_revision=REV,original_kunit_path='lib/tests/string_helpers_kunit.c',original_kunit_git_blob=KUNIT_BLOB,original_kunit_sha256=KUNIT_SHA,upstream_registered_cases=4,host_shape_cases=4,original_host_shape_operations=2141,original_C_comparisons_for_shape=6351,additional_deterministic_inplace_flags=15,additional_C_comparisons=45,total_actual_operations=2156,total_actual_C_comparisons=6396,case_rows=[
        dict(case=names[0],operations=72,original_C_comparisons=144,receipt=refs[0],scope='9 original values, two units, four flags, exact expected string'),
        dict(case=names[1],operations=4,original_C_comparisons=12,receipt=refs[0],scope='four exact original expected upper/lower strings'),
        dict(case=names[2],operations=17,original_C_comparisons=51,receipt=refs[1],scope='all 16 original disjoint flags, one deterministic inplace slot at ANY flags; extra 15 deterministic inplace flags separately counted, original random choice not executed'),
        dict(case=names[3],operations=2048,original_C_comparisons=6144,receipt=refs[1],scope='all 512 original flags × two dictionaries × output and NULL-zero count-only, exact literal and operation-loop-derived expected')
    ],stock_KUnit_runtime='NOT_RUN',stock_KUnit_cases_run=0,production_symbols_replaced=0,full_linux_acceptance='HOLD')
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.linux),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
