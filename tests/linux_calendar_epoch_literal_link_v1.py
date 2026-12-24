#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Test-only composition of exact existing supplied epoch scalar and date value providers."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,INVALID,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v4 import build_graph
import linux_calendar_literal_ascii_values_native_v1 as calendar
import linux_printf_number_values_native_v1 as num
import linux_printf_format_decode_values_native_v1 as fmt
from linux_strnlen_early_nul_native_v1 import REV
import argparse,json,hashlib,struct,tempfile,shutil,os,random,re,datetime
from pathlib import Path
assert __debug__
EXTERNAL_COMMIT='8a4b1d624da44475c6c1139461a8f76d9f40c4cb'
PINS={
 'linux_math64_div_scalar_v1':('provider','cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61'),
 'linux_calendar_day_values_v1':('calendar-day','6b305c61dd037c3a650e03fbd7afe1b4b2588e88'),
 'linux_calendar_subday_values_v1':('calendar-subday','0534eac8db080aede84b7a1d35ff5a43d369ddd4'),
 'linux_calendar_day_values_v2':('date-v2','c2947f7600f74abdb4b0c6cc06b683a03c9f55c2'),
 'linux_calendar_copied_route_v1':('caller','f381a8d5d257f394860c083158536a52cb014625')}
RECEIPT='docs/evidence/native-linux-calendar-copied-route-v1-20261224.json';RECEIPT_BLOB='3d282b069a7564de66173b78af4728df74597fb7';RECEIPT_SHA='5c7a6282d6973e5497b9947f01cb58caf7f4416235bd213f20185ed137fbfc74'
LOCK='compatibility/native-linux-calendar-copied-route-v1-source-lock.json';LOCK_BLOB='353a0fd2e10225cfc972618c2667d65501c05be8';LOCK_SHA='cbc598948fe1651f8bcef1b29674fb228f4b963ac17419b738712a4cbd01e6e4'
ORACLE='tests/fixtures/linux_calendar_copied_route_v1/oracle.c';ORACLE_BLOB='7244a69dc2e8ab67a1236e77745bc2e3e6cdc8da';ORACLE_SHA='dfa4c3488acc3cd443eeb3785bf1f92bcce15b744e5fd0bb65b8bba47316f35d'
EXCERPT='tests/fixtures/linux_calendar_copied_route_v1/original.inc';EXCERPT_BLOB='da72421a11e60b5dc7e1b2d70b9794772ea1f08a';EXCERPT_SHA='dfc9f07b55dd86e3552eb47db4a9896b43e9071bf614407807472bd234abfada'
WHOLE_BLOB='59b922c826e77126c7e1d36c5d1beee2c5ec3b92';WHOLE_SHA='3ed30bca4d49eaac3aaf9d515af6fc3fe96d88299927c4f7b151d1437bbf3ea0'
NAMES=('linux_calendar_literal_ascii_values_v1','linux_unaligned_fixed_v1','linux_printf_number_values_v1','linux_div_u64_scalar_v1','linux_hex_nibble_pack_v1')
def exact(root,path,digest,blob):
    b=(root/path).read_bytes();assert sha(b)==digest and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==blob;return b
def external(root,linux):
    receipt=json.loads(exact(root,RECEIPT,RECEIPT_SHA,RECEIPT_BLOB));lock=json.loads(exact(root,LOCK,LOCK_SHA,LOCK_BLOB));exact(root,ORACLE,ORACLE_SHA,ORACLE_BLOB);ex=exact(root,EXCERPT,EXCERPT_SHA,EXCERPT_BLOB)
    raw=run('git','-C',str(linux),'show',REV+':kernel/time/timeconv.c');assert sha(raw)==WHOLE_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==WHOLE_BLOB and ex in raw
    assert receipt['typed_graph']['objects']==5 and receipt['typed_graph']['relocations']==14 and receipt['full_linux_acceptance']=='HOLD'
    rows=[];pins=[]
    for name,(key,blob) in PINS.items():
        pin=receipt['source_objects'][key];path='src/'+name+'.hepta';source=exact(root,path,pin['source']['sha256'],blob)
        rows.append(dict(module=name,source=source,source_sha256=pin['source']['sha256'],object_sha256=pin['object']['sha256']))
        pins.append(dict(module=name,path=path,git_blob=blob,source_sha256=pin['source']['sha256'],object_sha256=pin['object']['sha256']))
    return rows,pins,receipt,lock
def graph(comp,d,ext):
    inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v18.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES]
    rows=[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins]+ext
    return build_graph(comp,rows,d,38,24)
def original_c(root,d):
    refs=[];reports=[]
    for opt,ubsan in (('-O0',False),('-O2',False),('-O2',True)):
        so=d/f'epoch{len(refs)}.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=all'] if ubsan else [];run('cc','-shared','-fPIC',opt,*flags,str(root/ORACLE),'-o',str(so));lib=C.CDLL(str(so));f=lib.original_calendar;f.argtypes=[U,U,U];f.restype=U;refs.append(f);reports.append(dict(opt=opt,ubsan=ubsan,sha256=sha(so.read_bytes())))
    return refs,reports
EPOCH=datetime.datetime(1970,1,1)
def civil(total):
    if total==253402300800:return (8100,0,1,0,0,0,0,6) # 10000-01-01 Saturday, outside renderer date domain.
    d=EPOCH+datetime.timedelta(seconds=total)
    return (d.year-1900,d.month-1,d.day,d.timetuple().tm_yday-1,d.hour,d.minute,d.second,(d.weekday()+1)%7)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--external-root',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(2<<20) and os.statvfs(ROOT).f_favail>=70000
    ext,pins,earlier,lock=external(a.external_root,a.linux);spec,body,combine,kunit=calendar.original(a.linux);rng=random.Random(24122661);count=queries=invalid=clipped=0;digest=hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);ec=d/'epoch-c';dc=d/'date-c';h=d/'linked'
        for x in (ec,dc,h):x.mkdir()
        er,erep=original_c(a.external_root,ec);dr,drep,dcsha=calendar.cbuild(dc,spec,body,combine);f,g=graph(comp,h,ext)
        route=f['native_linux_calendar_copied_route_v1'];render=f['native_linux_calendar_literal_ascii_values_v1'];number=f['native_linux_printf_number_values_v1']
        # Signed scalar ABI bindings are real, not relabeled u64: actual exact shared provider.
        assert f['native_linux_div64_s64_scalar_v1'](-7,3)==-2 and f['native_linux_div64_s64_remainder_scalar_v1'](-7,3)==-1
        assert f['native_linux_div_s64_scalar_v1'](-7,3)==-2 and f['native_linux_div_s64_remainder_scalar_v1'](-7,3)==-1
        def row(sec,offset,mode,cap=64):
            nonlocal count,queries,invalid,clipped
            assert -(1<<31)<=offset<(1<<31)
            want=civil(sec+offset);args=(sec&MASK,offset&0xffffffff)
            assert route(*args,0)==1
            actual=[]
            for selector,w in enumerate(want,1):
                got=route(*args,selector);assert got==w&MASK,(sec,offset,selector,w,got)
                for ref in er:assert ref(*args,selector)==got
                actual.append(got);queries+=1
            fields=(actual[0],actual[1],actual[2],actual[4],actual[5],actual[6]);data=calendar.pack(fields);expected=calendar.model(data,mode,cap)
            inp=Guard(data,True);out=WriteGuard(b'\xa5'*cap,True)
            try:
                got=render(out.pointer if cap else out.base,cap,inp.pointer,24,mode)
                if expected is None:assert got==INVALID;out.check(out.data);invalid+=1;return None
                assert got==len(expected);dest=expected[:cap]+b'\xa5'*max(0,cap-len(expected));out.check(dest);backing=max(cap,len(expected))
                for ref in dr:
                    z=WriteGuard(b'\xa5'*backing,True)
                    try:assert ref(z.pointer,cap,*struct.unpack('<6I',data),mode)==got;z.check(dest+b'\xa5'*(backing-cap))
                    finally:z.close()
                count+=1;clipped+=cap<len(expected);digest.update(struct.pack('<QQ',sec&MASK,offset&MASK)+data+dest);return expected
            finally:inp.close();out.close()
        def numeric(v,flags,width):
            sp=fmt.pack(flags,10,-1,width);want=num.model(v,flags,10,-1,width);out=WriteGuard(b'\xa5'*64,True)
            try:
                assert number(out.pointer,64,v,sp)==len(want);out.check(want+b'\xa5'*(64-len(want)))
                for i in range(3):
                    lib=C.CDLL(str(dc/f'num{i}.so'));fn=lib.number_value_wrap;fn.argtypes=[P,U,U,U];fn.restype=U;z=WriteGuard(b'\xa5'*64,True)
                    try:assert fn(z.pointer,64,v,sp)==len(want);z.check(want+b'\xa5'*(64-len(want)))
                    finally:z.close()
                return want
            finally:out.close()
        modes=[i for i in range(16) if i&3]
        seconds=[-2208988800,-2208988799,-1,0,1,86399,86400,951782400,1546615943,2147483647,253402300799]
        for dt in (datetime.datetime(1900,2,28),datetime.datetime(1900,3,1),datetime.datetime(1999,12,31,23,59,59),datetime.datetime(2000,2,29),datetime.datetime(2100,3,1)):
            seconds.append(int((dt-EPOCH).total_seconds()))
        for sec in seconds:
            for offset in (-86400,-61,-1,0,1,61,86400):
                if not -2208988801<=sec+offset<=253402300800:continue
                for mode in modes:row(sec,offset,mode,(sec^offset)&31)
        for i in range(1024):
            total=rng.randrange(-2208988800,253402300800);offset=rng.randrange(-(1<<31),(1<<31));sec=total-offset;mode=modes[i%len(modes)];row(sec,offset,mode,i%25)
        assert row(-2208988801,0,1) is None and row(253402300800,0,3) is None
        assert row(-2208988801,0,2)==b'23:59:59' and row(253402300800,0,2)==b'00:00:00'
        # Exact remaining original time_and_date value rows, excluding the invalid pointer-format selector.
        src_expected=re.findall(r'test\("([^"]+)"',kunit);assert len(src_expected)==17;t=1546615943
        projected=[row(t,0,3),row(t,0,7),row(t,0,2)+b'|'+row(t,0,1),row(t,0,6)+b'|'+row(t,0,5),row(t,0,11),row(t,0,15),row(t,0,10)+b'|'+row(t,0,9),row(t,0,14)+b'|'+row(t,0,13)]
        nano=numeric(11235813,16,9);projected.extend((row(t,0,3)+b'.'+nano,numeric(t,0,0)+b'.'+nano))
        assert projected==[s.encode() for s in src_expected[7:]]
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    report=dict(status='PASS',scope='test-only same-ELF supplied scalar epoch→anonymous six copied calendar fields→existing literal renderer, exact external #434 sources and original LP64 C; includes explicit public literal numeric nanosecond value, no new inverse/clock/RTC/timezone state/actual pointer dispatch, original cross-object conservative stack HOLD retained',linux_revision=REV,compiler_sha256=COMPILER_SHA,external_commit=EXTERNAL_COMMIT,external_modules=pins,external_receipt=dict(path=RECEIPT,git_blob=RECEIPT_BLOB,sha256=RECEIPT_SHA),external_source_lock=dict(path=LOCK,git_blob=LOCK_BLOB,sha256=LOCK_SHA),external_original_reference=dict(path='kernel/time/timeconv.c',git_blob=WHOLE_BLOB,sha256=WHOLE_SHA,excerpt_git_blob=EXCERPT_BLOB,excerpt_sha256=EXCERPT_SHA,oracle_git_blob=ORACLE_BLOB,oracle_sha256=ORACLE_SHA),graph=g,ordinary_field_queries=queries,original_timeconv_C_comparisons=3*queries,valid_date_render_rows=count,original_calendar_C_comparisons=3*count,adapter_no_write_date_out_of_domain=invalid,clipped_date_fields=clipped,explicit_signed_native_ABI_positive_checks=4,original_epoch_and_nanos_literal_value_projections=len(projected),original_numeric_C_literal_comparisons=6,original_timeconv_C_builds=erep,original_calendar_C_builds=drep,original_calendar_TU_sha256=dcsha,result_stream_sha256=digest.hexdigest(),original_provider_stack_conservative_HOLD=True,actual_new_combination_stack_not_qualified=True,temporary_allocated_bytes=allocated,native_sources_added=0,native_sources_changed=0,stock_KUnit='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(count,invalid,queries,clipped,allocated)
if __name__=='__main__':main()
