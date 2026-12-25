#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test-only linked ordinary opaque byte value formatting and parsing."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,C,P,U,INVALID,MASK,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
import linux_uuid_literal_ascii_values_native_v1 as fmt
import linux_uuid_parse_native_v1 as parse
import argparse,json,hashlib,struct,tempfile,shutil,os,random
from pathlib import Path
assert __debug__
NAMES=('linux_uuid_literal_ascii_values_v1','linux_hex_nibble_pack_v1','linux_uuid_early_stop_values_v1','linux_uuid_parse_ctype_link_v2','linux_ctype_v1','linux_hex_digit_v1')
def graph(comp,d,wrong=False):
    inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v15.json').read_text());lock=json.loads((ROOT/'compatibility/native-linux-uuid-literal-ascii-values-v1-linux-source-lock.json').read_text())
    pins=[lock['native_modules'][0]]+[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES[1:]];rows=[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    src=rows[0]['source'];needle=b'thirteen:u64 = const() {"value":13}';assert src.count(needle)==1
    return build_graph(comp,rows,d,30,8,{NAMES[0]:src.replace(needle,b'thirteen:u64 = const() {"value":12}')} if wrong else None)
def other(v):return v[:4][::-1]+v[4:6][::-1]+v[6:8][::-1]+v[8:]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    rng=random.Random(24122643);count=invalid=0;digest=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'format';p=d/'parse';h=d/'h';m=d/'m'
        for x in (c,p,h,m):x.mkdir()
        cf,cfr,cfsha=fmt.cbuild(c,*fmt.original());cp,cpr,cpsha=parse.cbuild(p);f,g=graph(comp,h)
        formatter=f['native_linux_uuid_literal_ascii_values_v1'];valid=f['native_linux_uuid_is_valid_early_stop_v1'];ops=[f['native_linux_uuid_parse_early_stop_v1'],f['native_linux_guid_parse_early_stop_v1']]
        for i in range(1024):
            v=(bytes(16),bytes(range(16)),bytes(reversed(range(16))),b'\xff'*16)[i] if i<4 else rng.randbytes(16)
            for mode in range(4):
                a0=Guard(v,bool(i&1));text=WriteGuard(b'\xa5'*37,not bool(i&1));expected=fmt.model(v,mode)
                try:
                    assert formatter(text.pointer,37,a0.pointer,16,mode)==36;text.check(expected)
                    assert valid(text.pointer,37)==1
                    for rf,rp in zip(cf,cp):
                        z=WriteGuard(b'\xa5'*37,True)
                        try:assert rf(z.pointer,a0.pointer,mode)==36;z.check(expected);assert rp[0](text.pointer)
                        finally:z.close()
                    for order in (0,1):
                        want=v if order==(mode>>1) else other(v);b=WriteGuard(b'\xa5'*24,True)
                        try:
                            assert ops[order](text.pointer,37,b.pointer,24)==0;b.check(want+b'\xa5'*8)
                            for r in cp:
                                z=WriteGuard(b'\xa5'*24,True)
                                try:assert r[order+1](text.pointer,z.pointer)==0;z.check(want+b'\xa5'*8)
                                finally:z.close()
                        finally:b.close()
                        digest.update(expected+want)
                    count+=1
                finally:a0.close();text.close()
        # Ordinary malformed synthetic literals, no actual identifier parsing.
        for pos in (0,8,13,18,23,35):
            raw=bytearray(fmt.model(bytes(range(16)),0));raw[pos]=ord('z');s=Guard(bytes(raw),True)
            try:
                assert valid(s.pointer,37)==0
                for op in ops:
                    z=WriteGuard(b'\xa5'*16,True)
                    try:assert op(s.pointer,37,z.pointer,16)==(-22)&MASK;z.check(z.data)
                    finally:z.close()
                    invalid+=1
            finally:s.close()
        mf,mg=graph(comp,m,True);a0=Guard(bytes(range(16)),True);out=WriteGuard(b'\xa5'*37,True);z=WriteGuard(b'\xa5'*16,True)
        try:
            assert mf['native_linux_uuid_literal_ascii_values_v1'](out.pointer,37,a0.pointer,16,2)==36;wrong_text=C.string_at(out.pointer,37);out.check(wrong_text);assert wrong_text!=fmt.model(a0.data,2)
            assert mf['native_linux_guid_parse_early_stop_v1'](out.pointer,37,z.pointer,16)==0;wrong=bytes.fromhex('000102030405050608090a0b0c0d0e0f');z.check(wrong);assert wrong!=a0.data
        finally:a0.close();out.close();z.close()
        assert mg['modules'][1:]==g['modules'][1:];allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    report=dict(status='PASS',scope='test-only actual six-object linkage of ordinary anonymous supplied literal ASCII formatter, validity and fixed order parser; actual formatter buffer fed directly to native and original C parsers in matching/opposite order, no real identifiers/pointer formats/varargs/registry/log or production',linux_revision=fmt.REV,compiler_sha256=COMPILER_SHA,graph=g,valid_format_rows=count,native_formatter_calls=count,native_validity_calls=count,native_parse_calls=2*count,original_C_comparisons=12*count,adapter_malformed_no_write_parse_calls=invalid,compiled_wrong_guid_index_roundtrip_negative=dict(link_sha256=mg['linked_sha256'],observed_bytes=wrong.hex()),result_stream_sha256=digest.hexdigest(),original_C_builds=dict(format=cfr,parse=cpr),original_TU_sha256=dict(format=cfsha,parse=cpsha),temporary_allocated_bytes=allocated,native_sources_added=0,native_sources_changed=0,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,report['original_C_comparisons'],allocated)
if __name__=='__main__':main()
