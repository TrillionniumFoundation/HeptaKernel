#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact pinned default UCS2 uppercase values and ordinary single-buffer update."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_nls_ucs2_upper_generate_v1 as gen
import argparse,json,hashlib,struct,tempfile,random,re
from pathlib import Path
assert __debug__
def cbuild(d,raw,head,data):
    part=raw[raw.index('signed char NlsUniUpperTable'):];header=data[data.index('struct UniCaseRange {'):data.index('#endif')];a=head.index('static inline wchar_t UniToupper');b=head.index('#endif',a);funcs=head[a:b];p=d/'ref.c';p.write_text('''#include <stdint.h>
#include <stddef.h>
#define wchar_t linux_wchar_t
typedef uint16_t wchar_t,__le16;
#define EXPORT_SYMBOL_GPL(x)
#define cpu_to_le16(x) ((uint16_t)(x))
#define le16_to_cpu(x) ((uint16_t)(x))
'''+header+'\n'+part+'\n'+funcs+'''\nuint16_t upper_scalar(uint16_t x){return UniToupper(x);}\nint upper_string(__le16 *p){return UniStrupr(p)==p;}\n''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'ref{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));s=lib.upper_scalar;s.argtypes=[C.c_uint16];s.restype=C.c_uint16;u=lib.upper_string;u.argtypes=[P];u.restype=C.c_int;refs.append((s,u));reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,source):
    pin=json.loads((ROOT/'compatibility/native-linux-unaligned-fixed-v1-linux-source-lock.json').read_text())['native_modules'][0];rows=[dict(module=gen.SRC.stem,source=source,source_sha256=sha(source),object_sha256=sha(native(comp,source))),dict(pin,source=(ROOT/'src/linux_unaligned_fixed_v1.hepta').read_bytes())];f,g=build_graph(comp,rows,d,22,1);return f['native_linux_ucs2_unitoupper_values_v1'],f['native_linux_ucs2_unistrupr_values_v1'],g

def pack(values):return struct.pack('<'+'H'*len(values),*values)
def main():
    p=argparse.ArgumentParser();p.add_argument('compiler',type=Path);p.add_argument('output',type=Path);args=p.parse_args();comp=args.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;raw=gen.original();delta,ranges=gen.values(raw['nls_ucs2_utils.c']);source=gen.generate(delta);assert gen.SRC.read_bytes()==source;rng=random.Random(24122516);scalar_rows=string_rows=units=invalid=unchanged=0;stream=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';c.mkdir();h=d/'h';h.mkdir();refs,creport,csha=cbuild(c,raw['nls_ucs2_utils.c'],raw['nls_ucs2_utils.h'],raw['nls_ucs2_data.h']);f,u,g=hbuild(comp,h,source)
        for x in range(65536):
            want=(x+delta[x])&65535;got=f(x);assert got==want and all(r[0](x)==want for r in refs);scalar_rows+=1;unchanged+=got==x;stream.update(struct.pack('<H',got))
            if x%127==0:assert f((rng.getrandbits(48)<<16)|x)==want
        def row(vals,tail,end):
            nonlocal string_rows,units
            old=pack(vals+[0])+tail;want=pack([(x+delta[x])&65535 for x in vals]+[0])+tail;b=WriteGuard(old,end,0)
            try:
                # Original C pointer requires two-byte aligned start; odd trailing
                # bytes are only tested in aligned-front view, never misaligned C.
                assert b.pointer%2==0;assert u(b.pointer,len(old))==0;b.check(want)
                for _,r in refs:
                    z=WriteGuard(old,end,0)
                    try:assert z.pointer%2==0 and r(z.pointer)==1;z.check(want)
                    finally:z.close()
                string_rows+=1;units+=len(vals);stream.update(want)
            finally:b.close()
        for a in range(1,65536,16000):row(list(range(a,min(a+16000,65536))),b'',True)
        for i in range(2000):
            vals=[rng.randrange(1,65536) for _ in range(i%40)];row(vals,rng.randbytes(2*(i%3)),bool(i&1))
        for vals in ([],[0x61,0x7a],[0xff41,0x0451,0x1f80],[0xd800,0xdc00,0xffff]):row(vals,b'\x91',False)
        for old in (b'',b'\x01',b'\x01\x00',b'\x01\x00\x11',b'\x91'*65536,b'\x91'*65537):
            b=WriteGuard(old,True)
            try:assert u(b.pointer,len(old))==INVALID;b.check(old);invalid+=1
            finally:b.close()
        # Exact mutable view unaligned model-only case; original alignment not assumed.
        b=WriteGuard(pack([0x61,0x7a,0]),False,1)
        try:assert u(b.pointer,6)==0;b.check(pack([0x41,0x5a,0]))
        finally:b.close()
        m=d/'wrong';m.mkdir();mut=delta.copy();mut[0x61]=0;mf,mu,mr=hbuild(comp,m,gen.generate(mut));b=WriteGuard(pack([0x61,0x7a,0]),True)
        try:assert mf(0x61)==0x61;assert mu(b.pointer,6)==0;b.check(pack([0x61,0x5a,0]))
        finally:b.close()
        assert g['modules'][1]==mr['modules'][1]
    report=dict(status='PASS',scope='fixed pinned default UCS2 uppercase table scalar and caller-owned single mutable LE16 string only; no real global mutation, filesystem or state',linux_revision='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',compiler_sha256=COMPILER_SHA,source_sha256=sha(source),original_locks={p:dict(sha256=s,git_blob=b) for p,(s,b) in gen.LOCK.items()},original_builds=creport,original_tu_sha256=csha,original_delta_table_sha256=sha(bytes(x&255 for x in delta)),original_ranges=ranges,scalar_valid_rows=scalar_rows,scalar_identity_rows=unchanged,scalar_changed_rows=scalar_rows-unchanged,string_valid_rows=string_rows,string_units=units,original_C_comparisons=3*(scalar_rows+string_rows),adapter_no_write_refusals=invalid,unaligned_model_only_rows=1,result_stream_sha256=stream.hexdigest(),graph=g,compiled_wrong_upper_table_negative=mr['linked_sha256'],production_symbols_replaced=0,full_linux='HOLD');args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(scalar_rows,scalar_rows-unchanged,string_rows,units,3*(scalar_rows+string_rows),invalid)
if __name__=='__main__':main()
