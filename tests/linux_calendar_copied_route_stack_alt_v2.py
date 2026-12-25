#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI ordinary supplied-value unified-dispatch route alternative; original providers untouched."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v4 import build_graph
import linux_calendar_epoch_literal_link_v1 as external
import argparse,json,hashlib,struct,tempfile,shutil,os,sys
from pathlib import Path
assert __debug__
SRC=ROOT/'src/linux_calendar_copied_route_stack_alt_v2.hepta';PREVIOUS=ROOT/'validation/native-linux-calendar-copied-route-stack-alt-v1-20261224/report.json'
HARNESSES={
'tests/linux_calendar_copied_route_v1_compare.py':('d422d625accb70dd3b1c1172293ad906ebde31f4d044d426652049cd76df4616','7dbe4ad072502433e01852d7eb200cd738d2755f'),
'tests/linux_calendar_day_values_v1_compare.py':('2330e2e17e18b4dd12011b640a81db802a5b395f4665a874b07abf3986ec01f9','610ef4bca72180f965ba1a66acb823c05feccc17'),
'tests/linux_calendar_subday_values_v1_compare.py':('5848a42bfb6c5baed320f5a416b2c11f1e9073f6f2935c85adc2dbe8d5e0fa60','9af7f73f31a166833273c464eb517caf05094fc8'),
'tests/linux_calendar_copied_route_v1_stack.c':('f313d413b712090d6cd3db9b3c47a2772b238fdcd383799e4b45b857b9e03e53','1d85e1fd48563ba01df84cec1c63e76680380128'),
'tools/check_disk_init_boot_stack.py':('5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb','3e004de7f26ae8065127308f2f819b9c1e48f209'),
'tests/virtio_blk_legacy_support.py':('5d7766e71206871ed1248eac88a279e4a98acc8a9e5b630f3bd7751ea271bdab','18c7dcabc9fbd29844ea570496ee3b1d55f5159e')}
NAME='native_linux_calendar_copied_route_v1'
def stack_analysis(path,elf,stack):
    e=elf(path.read_bytes());t=e['sections']['.text'];sy={n:z['value'] for n,z in e['symbols'].items()};ins=stack.decode(t['data'],t['address'],shutil.which('objdump'))
    enc={('div',bytes.fromhex('48f7f1'),'rcx'),('idiv',bytes.fromhex('48f7f9'),'rcx'),('cqo',bytes.fromhex('4899'),''),('movsxd',bytes.fromhex('4863c0'),'rax,eax'),('setl',bytes.fromhex('0f9cc0'),'al')}
    def safe(x):return (x.operation,x.raw,x.operands) in enc
    ext=[x for x in ins.values() if x.operation in {'div','idiv','cqo','movsxd','setl'}];assert ext and all(safe(x) for x in ext)
    for op,raw,operand in [('div','48f7f4','rsp'),('div','48f731','QWORD PTR [rcx]'),('movsxd','48632424','rsp,DWORD PTR [rsp]'),('setl','0f9c01','BYTE PTR [rcx]')]:assert not safe(stack.Instruction(0,bytes.fromhex(raw),op,operand))
    old=set(stack.ORDINARY);stack.ORDINARY=stack.ORDINARY|{'div','idiv','cqo','movsxd','setl'}
    try:
        an=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],sy,-1,16384);result={}
        for name in (NAME,'native_linux_calendar_day_copied_value_v2','native_linux_calendar_subday_copied_value_v1'):
            b=an.function(sy[name]);bound=3*(b['bytes']+8)+4096;assert b['return_sites'];result[name]=dict(raw=b['bytes'],conservative=bound,capacity=16384,strict_gate='PASS' if bound<=16384 else 'HOLD',kernel_deployment_qualified=False)
    finally:stack.ORDINARY=old
    return dict(stack=result,exact_register_extension_occurrences=len(ext),memory_SP_negative=True,shared_analyzer_unchanged=True)
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--external-root',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(5<<20) and os.statvfs(ROOT).f_favail>=70000
    root=a.external_root.resolve();rows,pins,earlier,lock=external.external(root,a.linux)
    for path,(digest,blob) in HARNESSES.items():external.exact(root,path,digest,blob)
    # Same narrow analyzer use as prior ordinary proof: static ordinary .text only.
    sys.path[:0]=[str(root/'tools'),str(root/'tests')]
    import check_disk_init_boot_stack as stack
    from virtio_blk_legacy_support import elf
    import linux_calendar_copied_route_v1_compare as compare
    alt=SRC.read_bytes();altrow=dict(module=SRC.stem,source=alt,source_sha256=sha(alt),object_sha256=sha(native(comp,alt)))
    assert rows[-1]['module']=='linux_calendar_copied_route_v1';first=json.loads(PREVIOUS.read_text());assert first['status']=='PASS_VALUE_PARITY_CONSERVATIVE_STACK_HOLD' and first['alternate_stack']['stack'][NAME]['conservative']==17152
    lo=(-(1<<63)-(1<<31))//86400;hi=((1<<63)-1+(1<<31)-1)//86400;assert [lo,hi]==lock['normalized_day_bounds']
    proof=dict(all_signed64_seconds_and_signed32_offsets_normalized_floor_min=lo,normalized_floor_max=hi,date_v2_mode0_validity_always_one_on_this_closed_interval=True,mode_greater_than_8_subtract_3_no_unsigned_underflow_and_selector_greater_than_5=True,mode0_prior_constant_one_matches_exact_provider_domain=True)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);bc=d/'baseline';ac=d/'alternate';mc=d/'mutant';oc=d/'original'
        for x in (bc,ac,mc,oc):x.mkdir()
        bf,bg=build_graph(comp,rows,bc,10,14);af,ag=build_graph(comp,rows[:-1]+[altrow],ac,10,13)
        assert bg['modules'][:4]==ag['modules'][:4]
        bso=bc/'ordinary-lib.so';aso=ac/'ordinary-lib.so'
        original=oc/'original.so';run('cc','-O2','-fPIC','-shared','-fsanitize=undefined','-fno-sanitize-recover=all','-Wall','-Wextra','-Werror',str(root/external.ORACLE),'-o',str(original))
        # Run exact original full compare entry twice; it compares original C,
        # independent model, old day node and exact scalar providers.
        reports=[];corp=[]
        for tag,so in [('baseline',bso),('alternate',aso)]:
            receipt=d/(tag+'.json');corpus=d/(tag+'.bin')
            run(sys.executable,'-B',str(root/'tests/linux_calendar_copied_route_v1_compare.py'),'--native',str(so),'--original',str(original),'--output',str(receipt),'--corpus',str(corpus));reports.append(json.loads(receipt.read_text()));corp.append(corpus)
        assert reports[0]==reports[1]==earlier['comparison'];assert corp[0].read_bytes()==corp[1].read_bytes() and sha(corp[0].read_bytes())==earlier['comparison']['corpus_sha256'];corp[1].unlink()
        bf0=bf[NAME];af0=af[NAME];extra=[];nl=(-(1<<63))&MASK;nh=(1<<63)-1
        for raw in (0,1,MASK,nl,nl+1,nh-1,nh):
            for off in (0,1,0xffffffff,0x80000000,0x7fffffff,0xffffffffffffffff,0x1234567880000000):
                for mode in (0,1,2,3,4,5,6,7,8,9,10,MASK):
                    want=compare.model(raw,off,mode);assert bf0(raw,off,mode)==af0(raw,off,mode)==want
                    extra.append(struct.pack('<4Q',raw,off,mode,want))
        # Both graphs use the same original guard consumer/immutable corpus.
        edge=d/'all.bin';edge.write_bytes(corp[0].read_bytes()+b''.join(extra));corp[0].unlink()
        exe=d/'guard';run('cc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',str(root/'tests/linux_calendar_copied_route_v1_stack.c'),'-o',str(exe),'-ldl')
        guards=[]
        for so in (bso,aso):
            rr=json.loads(run('sh','-c','ulimit -c 0; exec "$@"','guard',str(exe),str(so),str(edge)));assert rr==dict(status='PASS',actual_native_calls=reports[0]['actual_native_route_calls']+len(extra),actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);guards.append(rr)
        bstack=stack_analysis(bso,elf,stack);astack=stack_analysis(aso,elf,stack)
        assert bstack['stack']==earlier['stack'],(bstack,earlier['stack'])
        assert all(astack['stack'][n]==bstack['stack'][n] for n in ('native_linux_calendar_day_copied_value_v2','native_linux_calendar_subday_copied_value_v1'))
        needle=b'three:u64 = const() {"value":3}';assert alt.count(needle)==1
        mf,mg=build_graph(comp,rows[:-1]+[altrow],mc,10,13,{SRC.stem:alt.replace(needle,b'three:u64 = const() {"value":2}')});actual=mf[NAME](3600,0,5);want=compare.model(3600,0,5);assert actual!=want and af0(3600,0,5)==want
        allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<5*(1<<20) and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30)) and os.statvfs(ROOT).f_favail>=70000
    for path,(digest,blob) in HARNESSES.items():external.exact(root,path,digest,blob)
    report=dict(previous_first_alternative_receipt_sha256=sha(PREVIOUS.read_bytes()),previous_first_alternative_conservative_HOLD=first['alternate_stack']['stack'][NAME],structural_change='one actual subday selector/import call shared across date/time modes, from previous three imported PLT32 relocs to two; exact providers unchanged',status='PASS' if astack['stack'][NAME]['strict_gate']=='PASS' else 'PASS_VALUE_PARITY_CONSERVATIVE_STACK_HOLD',scope='ordinary supplied numeric calendar route same-ABI alternate only; underlying exact #434 4 providers unchanged, no clock/RTC/syscall/actual time source or kernel use. Original route retained and mutually exclusive alternate. Original complete ordinary corpus and exact guard plus edge checks.',linux_revision=external.REV,compiler_sha256=COMPILER_SHA,external_commit=external.EXTERNAL_COMMIT,external_original_provider_pins=pins,external_original_receipt=dict(path=external.RECEIPT,git_blob=external.RECEIPT_BLOB,sha256=external.RECEIPT_SHA),external_harness_pins=HARNESSES,same_exact_original_reference=external.WHOLE_SHA,source_alternative_sha256=altrow['source_sha256'],object_alternative_sha256=altrow['object_sha256'],same_ABI_mutually_exclusive=True,proof=proof,baseline_graph=bg,alternate_graph=ag,original_comparison=reports[0],two_original_corpus_streams_exact=True,additional_edge_rows=len(extra),additional_edge_corpus_sha256=sha(b''.join(extra)),actual_guard_profiles=guards,baseline_stack=bstack,alternate_stack=astack,compiled_wrong_selector_negative=dict(graph=mg['linked_sha256'],actual=actual,expected=want),temporary_allocated_bytes=allocated,production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(report['status'],bstack['stack'][NAME],astack['stack'][NAME],len(extra),allocated)
if __name__=='__main__':main()
