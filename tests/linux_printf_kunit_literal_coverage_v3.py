#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pinned printf registered-body roster, ordinary value shapes vs HOLD."""
from linux_string_native_v1 import ROOT,sha,run
from linux_printf_kunit_field_shape_v1 import REV,KUNIT_SHA,KUNIT_BLOB
import argparse,json,re,hashlib
from pathlib import Path
assert __debug__
OUT=ROOT/'compatibility/native-linux-printf-kunit-literal-coverage-v3.json'
PREVIOUS=ROOT/'compatibility/native-linux-printf-kunit-literal-coverage-v2.json'
def generate(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/printf_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB;s=raw.decode()
    roster=re.findall(r'KUNIT_CASE\((\w+)\)',s);assert len(roster)==len(set(roster))==28
    empty=[name for name in roster if re.search(r'\b'+name+r'\(struct kunit \*kunittest\)\s*\{\s*\}',s)]
    assert set(empty)=={'symbol_ptr','addr','escaped_str','struct_va_format','struct_clk','netdev_features'}
    def receipt(tag):
        p=ROOT/f'validation/native-linux-{tag}-20261224/report.json';r=json.loads(p.read_text());assert r['status'].startswith('PASS') and r['full_linux']=='HOLD' and r['production_symbols_replaced']==0;return r,dict(path=str(p.relative_to(ROOT)),sha256=sha(p.read_bytes()))
    char,cb=receipt('printf-char-value-v1');fields,fb=receipt('printf-literal-fields-link-v1');hexv,hb=receipt('hex-literal-ascii-values-v1');cal,ca=receipt('calendar-literal-ascii-values-v1');epoch,ec=receipt('calendar-epoch-literal-link-v1');four,fc=receipt('fourcc-literal-ascii-values-v1')
    assert char['original_basic_literal_cases']==4 and fields['counts']['original_literal_cases']==16 and hexv['original_hex_literal_value_projections']==2 and hexv['original_uuid_literal_value_projections']==4 and cal['original_RTC_literal_value_projections']==6 and cal['original_time_and_date_total_literal_rows']==17 and epoch['original_epoch_and_nanos_literal_value_projections']==10 and four['original_literal_value_projections']==8
    ordinary={'test_basic':(4,cb),'test_number':(7,fb),'test_string':(9,fb)};partial={'hex_string':(2,hb),'uuid':(4,hb),'time_and_date':(16,dict(rtc=ca,epoch=ec)),'fourcc_pointer':(8,fc)}
    rows=[]
    for n in roster:
        if n in empty:row=dict(name=n,classification='original_registered_empty_body',original_literal_values=0,stock_KUnit='NOT_RUN')
        elif n in ordinary:count,path=ordinary[n];row=dict(name=n,classification='ordinary_literal_test_only_host_value_projection',original_literal_values=count,receipt=path,not_actual_varargs=True,stock_KUnit='NOT_RUN')
        elif n in partial:count,path=partial[n];row=dict(name=n,classification='ordinary_value_helper_only_pointer_dispatch_HOLD',original_literal_values=count,receipt=path,original_pointer_dispatch_executed=False,stock_KUnit='NOT_RUN')
        else:row=dict(name=n,classification='original_full_body_HOLD_NOT_EXECUTED',stock_KUnit='NOT_RUN')
        rows.append(row)
    counts={}
    for row in rows:counts[row['classification']]=counts.get(row['classification'],0)+1
    assert counts==dict(ordinary_literal_test_only_host_value_projection=3,original_registered_empty_body=6,ordinary_value_helper_only_pointer_dispatch_HOLD=4,original_full_body_HOLD_NOT_EXECUTED=15)
    return dict(schema='heptakernel.printf-kunit-literal-coverage.v3',linux_revision=REV,original_source_path='lib/tests/printf_kunit.c',original_source_sha256=KUNIT_SHA,original_git_blob=KUNIT_BLOB,registered_body_count=len(roster),counts=counts,ordinary_literal_value_projections=20,helper_only_literal_value_projections=30,registered_body_records=rows,original_KUnit_runtime='NOT_RUN',generic_variadic_printf_and_pointer_dispatch='HOLD',production_symbols_replaced=0,full_linux='HOLD',previous_inventory_sha256=sha(PREVIOUS.read_bytes()),calendar_partial_original_literal_rows=17,calendar_partial_unexecuted_literal_rows=1,scope='exact registered body names; 3 ordinary host projected original literal test shapes and 4 helper-only projected bodies, six empty original bodies counted but not passed. Remaining body or runtime behavior not claimed.')
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--write',action='store_true');a=p.parse_args();data=json.dumps(generate(a.linux),indent=2,sort_keys=True)+'\n'
    if a.write:OUT.write_text(data)
    assert OUT.read_text()==data;print(sha(data.encode()))
if __name__=='__main__':main()
