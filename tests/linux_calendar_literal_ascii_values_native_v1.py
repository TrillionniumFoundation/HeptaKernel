#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied calendar numeric fields to anonymous ASCII date/time, no time source."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_string_move_native_v1 import native
from linux_sized_strscpy_native_v1 import locked
from linux_ordinary_graph_builder_v3 import build_graph
import linux_num_to_str_native_v1 as dec
import linux_printf_number_values_native_v1 as num
import linux_printf_kunit_field_shape_v1 as shapes
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random,re
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_calendar_literal_ascii_values_v1.hepta'
REF=ROOT/'tests/linux_reference/calendar_literal_ascii_locked'
NAMES=('linux_unaligned_fixed_v1','linux_printf_number_values_v1','linux_div_u64_scalar_v1','linux_hex_nibble_pack_v1')
def original(linux):
    raw=locked(dec.VSPRINTF,dec.VSPRINTF_SHA,dec.VSPRINTF_BLOB);a=raw.index('static const struct printf_spec default_dec02_spec');b=raw.index('static noinline_for_stack\nchar *hex_range',a);spec=raw[a:b]
    a=raw.index('static noinline_for_stack\nchar *date_str');b=raw.index('static noinline_for_stack\nchar *rtc_str',a);bodies=raw[a:b]
    a=raw.index('if (have_d)\n',b);b=raw.index('\n}',a);combine=raw[a:b];assert combine.rstrip().endswith('return buf;')
    k=run('git','-C',str(linux),'show',REV+':lib/tests/printf_kunit.c');assert sha(k)==shapes.KUNIT_SHA and hashlib.sha1(b'blob '+str(len(k)).encode()+b'\0'+k).hexdigest()==shapes.KUNIT_BLOB
    t=k.decode();a=t.index('static void\ntime_and_date(');b=t.index('\n}',a)+2;body=t[a:b]+'\n';return spec,bodies,combine,body
def cbuild(d,spec,bodies,combine):
    num.cbuild(d);p=d/'original.c';p.write_text(p.read_text()+'\n'+spec+'''
/* Ordinary copied scalar host struct; never an actual RTC or time source. */
struct rtc_time {int tm_year,tm_mon,tm_mday,tm_hour,tm_min,tm_sec;};
'''+bodies+'''
static char *original_combine(char *buf,char *end,const struct rtc_time *tm,unsigned mode){
 bool have_d=(mode&1)!=0,have_t=(mode&2)!=0,raw=(mode&4)!=0,iso8601_separator=(mode&8)==0;
 '''+combine+'''
}
uint64_t original(char *buf,uint64_t cap,uint32_t year,uint32_t mon,uint32_t day,uint32_t hour,uint32_t minute,uint32_t sec,unsigned mode){
 struct rtc_time tm={.tm_year=(int32_t)year,.tm_mon=(int32_t)mon,.tm_mday=(int32_t)day,.tm_hour=(int32_t)hour,.tm_min=(int32_t)minute,.tm_sec=(int32_t)sec};
 return original_combine(buf,buf+cap,&tm,mode)-buf;
}
''');refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'calendar{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ubsan else [];run('cc','-shared','-fPIC','-fno-strict-aliasing',opt,*flags,str(p),'-o',str(so));lib=C.CDLL(str(so));f=lib.original;f.argtypes=[P,U]+[C.c_uint32]*7;f.restype=U;refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports,sha(p.read_bytes())
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v16.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES];rows=[dict(module=SRC.stem,source=src,source_sha256=sha(src),object_sha256=sha(native(comp,src)))]+[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]
    needle=b'ybase:u64 = const() {"value":1900}';assert src.count(needle)==1
    f,g=build_graph(comp,rows,d,28,10,{SRC.stem:src.replace(needle,b'ybase:u64 = const() {"value":1901}')} if wrong else None);return f['native_linux_calendar_literal_ascii_values_v1'],g
def model(data,mode,cap):
    if len(data)!=24 or mode>15 or mode&3==0 or cap>65536:return None
    y,m,d,h,mi,s=struct.unpack('<6I',data);have_d=bool(mode&1);have_t=bool(mode&2);raw=bool(mode&4)
    if have_d and not(0<=y<=8099 and 0<=m<=11 and 1<=d<=31):return None
    if have_t and not(0<=h<=23 and 0<=mi<=59 and 0<=s<=60):return None
    date=(f'{y+(0 if raw else 1900):04d}-{m+(0 if raw else 1):02d}-{d:02d}' if have_d else '')
    time=(f'{h:02d}:{mi:02d}:{s:02d}' if have_t else '')
    return (date+(' ' if mode&8 else 'T')+time if have_d and have_t else date+time).encode()
def pack(v):return struct.pack('<6I',*(x&0xffffffff for x in v))
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--author-reference',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(2<<20) and os.statvfs(ROOT).f_favail>=70000
    spec,body,combine,kunit=original(a.linux)
    for name,part in [('default_dec_specs.c',spec),('date_time_bodies.c',body),('combine_tail.c',combine),('time_and_date_kunit.c',kunit)]:
        if a.author_reference:REF.mkdir(parents=True,exist_ok=True);(REF/name).write_text(part)
        assert (REF/name).read_text()==part
    count=invalid=clipped=ignored_invalid=0;digest=hashlib.sha256();rng=random.Random(24122655)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);c=d/'c';h=d/'h';m=d/'wrong'
        for x in (c,h,m):x.mkdir()
        refs,creport,csha=cbuild(c,spec,body,combine);f,g=hbuild(comp,h)
        def row(data,mode,cap,end=True):
            nonlocal count,invalid,clipped,ignored_invalid
            want=model(data,mode,cap);a0=Guard(data,end);out=WriteGuard(b'\xa5'*cap,not end)
            try:
                got=f(out.pointer if cap else out.base,cap,a0.pointer if data else a0.base,len(data),mode)
                if want is None:assert got==INVALID,(data.hex(),mode,cap,got);out.check(out.data);invalid+=1;return None
                assert got==len(want);expected=want[:cap]+b'\xa5'*max(0,cap-len(want));out.check(expected)
                backing=max(cap,len(want));fields=struct.unpack('<6I',data)
                for ref in refs:
                    z=WriteGuard(b'\xa5'*backing,end)
                    try:assert ref(z.pointer,cap,*fields,mode)==got;z.check(expected+b'\xa5'*(backing-cap))
                    finally:z.close()
                count+=1;clipped+=cap<len(want)
                ignored_invalid+=model(data,3,cap) is None
                digest.update(struct.pack('<Q',got)+expected);return want
            finally:a0.close();out.close()
        modes=[i for i in range(16) if i&3]
        for v in ((0,0,1,0,0,0),(8099,11,31,23,59,60),(118,10,26,5,35,43),(119,0,4,15,32,23),(0,1,31,1,2,3),(1,11,30,23,0,0)):
            for mode in modes:
                for cap in (0,1,2,4,7,8,9,10,11,18,19,20,64,65536):row(pack(v),mode,cap,bool(mode&1))
        for i in range(1024):
            v=(rng.randrange(8100),rng.randrange(12),rng.randrange(1,32),rng.randrange(24),rng.randrange(60),rng.randrange(61))
            for mode in modes:row(pack(v),mode,rng.randrange(24),bool(i&1))
        bad=[(0,-1,12),(1,-1,12),(2,0,32),(3,-1,24),(4,-1,60),(5,-1,61),(0,-1,8100)]
        for index,x,y in bad:
            for v0 in (x,y):
                v=[118,10,26,5,35,43];v[index]=v0
                for mode in modes:row(pack(v),mode,24)
        for data,mode,cap in ((b'',3,24),(b'X'*23,1,24),(b'X'*25,2,24),(pack((118,10,26,5,35,43)),0,24),(pack((118,10,26,5,35,43)),4,24),(pack((118,10,26,5,35,43)),16,24),(pack((118,10,26,5,35,43)),3,65537)):
            row(data,mode,cap)
        # Exact projected values from original RTC literal subset; no %pt parsing.
        expected=re.findall(r'test\("([^"]+)"',kunit);assert len(expected)==17;v=pack((118,10,26,5,35,43));projected=[]
        projected.append(row(v,3,64));projected.append(row(v,7,64))
        projected.append(row(v,2,64)+b'|'+row(v,1,64));projected.append(row(v,6,64)+b'|'+row(v,5,64))
        projected.append(row(v,2,64)+b'|'+row(v,1,64));projected.append(row(v,2,64)+b' tr|'+row(v,1,64)+b' tr')
        assert projected==[x.encode() for x in expected[1:7]]
        mf,mg=hbuild(comp,m,True);a0=Guard(v,True);out=WriteGuard(b'X'*10,True)
        try:assert mf(out.pointer,10,a0.pointer,24,1)==10;out.check(b'2019-11-26');assert model(v,1,10)==b'2018-11-26'
        finally:a0.close();out.close()
        assert mg['modules'][1:]==g['modules'][1:];allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    report=dict(status='PASS',scope='ordinary supplied copied nonnegative calendar numeric fields in declared range, date/time/how to display only, no calendar-valid-date claims, no actual RTC/time source/epoch conversion/log/pointer dispatch; original date_str/time_str unchanged bodies and explicit pure composition tail; six upstream RTC literal value projections only',linux_revision=REV,original_source_sha256=dec.VSPRINTF_SHA,original_git_blob=dec.VSPRINTF_BLOB,original_decimal_specs_sha256=sha(spec.encode()),original_date_time_sha256=sha(body.encode()),original_combine_tail_sha256=sha(combine.encode()),original_KUnit_source_sha256=shapes.KUNIT_SHA,original_KUnit_git_blob=shapes.KUNIT_BLOB,original_KUnit_excerpt_sha256=sha(kunit.encode()),compiler_sha256=COMPILER_SHA,original_TU_sha256=csha,original_C_builds=creport,graph=g,valid_rows=count,original_C_comparisons=3*count,adapter_no_write_refusals=invalid,clipped_rows=clipped,valid_unused_out_of_domain_field_rows=ignored_invalid,original_RTC_literal_value_projections=6,original_time_and_date_total_literal_rows=len(expected),compiled_wrong_year_offset_negative=mg['linked_sha256'],result_stream_sha256=digest.hexdigest(),temporary_allocated_bytes=allocated,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,clipped,ignored_invalid,allocated)
if __name__=='__main__':main()
