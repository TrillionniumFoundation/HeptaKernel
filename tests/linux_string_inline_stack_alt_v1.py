#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay unchanged original inline value corpus with one non-nested literal strip option."""
from linux_string_native_v1 import ROOT,sha,Guard,INVALID
from linux_string_write_native_v1 import WriteGuard
import linux_string_inline_values_native_v1 as prior
import argparse,sys,json,tempfile,hashlib,struct
from pathlib import Path
BASE=ROOT/'validation/native-linux-string-inline-values-v1-20261224/report.json';BASE_SHA='ffe758915600cd8de83383ea5903f294a301fba0b508abc912751ce755b979ba'
SRC=ROOT/'src/linux_string_inline_stack_alt_v1.hepta';S='356ac4ce26457369f4c7f449059c003f44cb5242af1408b5098fe22c234fecfd';O='d829f1dc716a3c0bc5ac102ea2ca4d3ce2997d36dac98d487d3b1c2e920c41fc'
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','qemu-i386','report'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();assert sha(BASE.read_bytes())==BASE_SHA and sha(SRC.read_bytes())==S
    old=json.loads(BASE.read_text());prior.SRC,prior.S,prior.O=SRC,S,O
    original_graph=prior.build_graph;extra=[]
    def graph(comp,rows,d,expected_exports,expected_imports,mutated=None):
        assert expected_exports==38 and expected_imports==12
        f,g=original_graph(comp,rows,d,38,11,mutated)
        if mutated is None:
            strip=f['native_linux_strstrip_values_v1'];original=f['native_linux_strim_v1'];digest=hashlib.sha256();count=0
            for raw in [bytes([i,0,0xa5]) for i in range(256)]+[b' '*65535+b'\0',b'X'*65536,b'X'*65536+b'\0',b'\0'+b'X'*65536]:
                want,out=prior.helper.model('strim',raw,b'',0,0)
                for entry in (strip,original):
                    z=WriteGuard(raw,True)
                    try:assert entry(z.pointer,len(raw))==want;z.check(out)
                    finally:z.close()
                digest.update(struct.pack('<QQ',len(raw),want)+out);count+=1
            for entry in (strip,original):
                q=Guard(b'\0',True)
                try:assert entry(q.pointer,1)==0
                finally:q.close()
            extra.append(dict(order=d.name,byte_class_and_boundary_rows=count,actual_calls=2*count,read_only_empty_no_write_calls=2,stream_sha256=digest.hexdigest()))
        return f,g
    prior.build_graph=graph
    with tempfile.TemporaryDirectory() as tmp:
        pth=Path(tmp)/'alt.json';sys.argv=[sys.argv[0],'--compiler',str(a.compiler),'--qemu-i386',str(a.qemu_i386),'--report',str(pth)];prior.main();q=json.loads(pth.read_text())
    assert q['profiles']==old['profiles'] and q['native_actual_calls']==old['native_actual_calls'] and len(extra)==2 and extra[0]['stream_sha256']==extra[1]['stream_sha256']
    for x,y in zip(old['orders'],q['orders']):
        assert x['stream_sha256']==y['stream_sha256'] and x['invalid_no_write']==y['invalid_no_write']
        assert x['actual_guard_groups'][0]['observed']['exit']==-11 and x['actual_guard_groups'][3]['observed']['exit']==-11
        assert all(r['observed']['status']=='PASS' for r in y['actual_guard_groups'])
        assert y['static_stack']['status']=='HOLD_STRICT_DECODER_REFUSAL'
    q.update(overall_acceptance='HOLD_STRICT_DECODER_REFUSAL_ONLY_ACTUAL_GUARDS_PASS',guard_initial_history='Prior typed all/strstrip isolated actual -11 preserved. One non-nested ordinary literal alias candidate now actual complete and separate 16KiB+4KiB groups PASS all; original strict graph decoder refusal retained.',prior_typed_receipt_sha256=BASE_SHA,prior_typed_source_sha256=old['source_sha256'],prior_typed_object_sha256=old['object_sha256'],prior_test_sha256=sha((ROOT/'tests/linux_string_inline_values_native_v1.py').read_bytes()),extra_byte_class_and_boundary_profiles=extra,same_ABI_mutually_exclusive=True,new_unique_export_count=0,scope='Same-ABI ordinary copied literal stripping structural candidate scans real caller bytes once and writes only original trim terminator, including no-write immediate NUL. Other two wrappers still exact typed prior zero/fill providers. Original C/previous HIA output identical; 16K+4K actual pass, original strict whole graph HOLD because unrelated old provider opcodes unsupported. No actual system/permissions/memory region/real kernel.')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(q,sort_keys=True,indent=2)+'\n');print('Actual grouped protected-stack PASS; strict preexisting decoder HOLD')
if __name__=='__main__':main()
