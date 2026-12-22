#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure TR, UTF-8 custody and fixed-QEMU RF modeling; no native execution."""
from __future__ import annotations
import argparse,hashlib,json,struct,sys,tempfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_pair_syscall32_guest_oracle as oracle
import test_task_pair_syscall32_guest as guest
SCHEMA='heptakernel.task-pair-syscall32-tr-cache-text.v1'
ORIGINAL='TR =0020 0000000000151000 00000067 00008900 DPL=0 TSS64-avl\r\n'
# Exact final QMP response from original run49418708122/artifact16822306552.
ORIGINAL_CPU="\r\nCPU#0\r\nRAX=000000000014c000 RBX=0000000000000000 RCX=0000000000000000 RDX=00000000001c3790\r\nRSI=000000000014b4e0 RDI=0000000000213df0 RBP=0000000000602000 RSP=00000000001c37e0\r\nR8 =0000000000a00000 R9 =0000000000211270 R10=0000000000000000 R11=0000000000000246\r\nR12=00000000001c37e0 R13=0000000000000002 R14=0000000000000000 R15=0000000061616161\r\nRIP=000000000010225a RFL=00000046 [---Z-P-] CPL=0 II=0 A20=1 SMM=0 HLT=1\r\nES =0000 0000000000000000 ffffffff 00cf1300\r\nCS =0008 0000000000000000 ffffffff 00a09b00 DPL=0 CS64 [-RA]\r\nSS =0010 0000000000000000 ffffffff 00c09300 DPL=0 DS   [-WA]\r\nDS =0000 0000000000000000 ffffffff 00cf1300\r\nFS =0000 0000000000000000 00000000 00000000\r\nGS =0000 0000000000000000 00000000 00000000\r\nLDT=0000 0000000000000000 0000ffff 00008200 DPL=0 LDT\r\nTR =0020 0000000000151000 00000067 00008900 DPL=0 TSS64-avl\r\nGDT=     0000000000145860 00000047\r\nIDT=     0000000000150000 00000fff\r\nCR0=80010013 CR2=0000000000000000 CR3=000000000014c000 CR4=00000620\r\nDR0=0000000000000000 DR1=0000000000000000 DR2=0000000000000000 DR3=0000000000000000 \r\nDR6=00000000ffff0ff0 DR7=0000000000000400\r\nEFER=0000000000000d01\r\nFCW=037f FSW=0000 [ST=0] FTW=00 MXCSR=00001f80\r\nFPR0=0000000000000000 0000 FPR1=0000000000000000 0000\r\nFPR2=0000000000000000 0000 FPR3=0000000000000000 0000\r\nFPR4=0000000000000000 0000 FPR5=0000000000000000 0000\r\nFPR6=0000000000000000 0000 FPR7=0000000000000000 0000\r\nXMM00=0000000000000000 0000000000000000 XMM01=0000000000000000 0000000000000000\r\nXMM02=0000000000000000 0000000000000000 XMM03=0000000000000000 0000000000000000\r\nXMM04=0000000000000000 0000000000000000 XMM05=0000000000000000 0000000000000000\r\nXMM06=0000000000000000 0000000000000000 XMM07=0000000000000000 0000000000000000\r\nXMM08=0000000000000000 0000000000000000 XMM09=0000000000000000 0000000000000000\r\nXMM10=0000000000000000 0000000000000000 XMM11=0000000000000000 0000000000000000\r\nXMM12=0000000000000000 0000000000000000 XMM13=0000000000000000 0000000000000000\r\nXMM14=0000000000000000 0000000000000000 XMM15=0000000000000000 0000000000000000\r\n"
EXPECTED=dict(selector=32,base=0x151000,limit=103,flags=0x8900,
    descriptor_type=9,dpl=0,label='TSS64-avl')
def changed(old,new):
    assert ORIGINAL.count(old)==1
    return ORIGINAL.replace(old,new)
def cases():
    good=[
        ('original-crlf',ORIGINAL,EXPECTED),
        ('same-numeric-lf',ORIGINAL.replace('\r\n','\n'),EXPECTED),
        ('surrounding-registers','CPU#0\nRAX=000000000014c000\n'+ORIGINAL+'CR3=000000000014c000\n',EXPECTED),
        ('image-dependent-base',changed('0000000000151000','0000000000251000'),dict(EXPECTED,base=0x251000)),
    ]
    bad=[
        ('missing','CPU#0\nCR3=000000000014c000\n'),
        ('duplicate',ORIGINAL+ORIGINAL),
        ('duplicate-mixed-case',ORIGINAL+ORIGINAL.replace('TR =','tr =')),
        ('embedded-only','not '+ORIGINAL),
        ('missing-equals',changed('TR =','TR ')),
        ('missing-flags',changed('00008900 ','')),
        ('short-selector',changed('0020','020')),
        ('long-selector',changed('0020','00020')),
        ('wrong-selector',changed('0020','0018')),
        ('selector-rpl',changed('0020','0023')),
        ('selector-ldt',changed('0020','0024')),
        ('short-extent',changed('00000067','00000066')),
        ('long-extent',changed('00000067','00000068')),
        ('short-base',changed('0000000000151000','000000000151000')),
        ('nonhex-base',changed('0000000000151000','000000000015100x')),
        ('short-flags',changed('00008900','0008900')),
        ('busy-cache-and-label',changed('00008900','00008b00').replace('TSS64-avl','TSS64-busy')),
        ('busy-numeric-available-label',changed('00008900','00008b00')),
        ('available-numeric-busy-label',changed('TSS64-avl','TSS64-busy')),
        ('not-present',changed('00008900','00000900')),
        ('ordinary-segment-bit',changed('00008900','00009900')),
        ('dpl-one',changed('00008900','0000a900').replace('DPL=0','DPL=1')),
        ('dpl-three',changed('00008900','0000e900').replace('DPL=0','DPL=3')),
        ('dpl-label-inconsistent',changed('DPL=0','DPL=1')),
        ('type-one',changed('00008900','00008100')),
        ('type-ldt',changed('00008900','00008200')),
        ('extra-big-bit',changed('00008900','00408900')),
        ('extra-granularity-bit',changed('00008900','00808900')),
        ('wrong-mode-label',changed('TSS64-avl','TSS32-avl')),
        ('extra-suffix',changed('TSS64-avl','TSS64-avl ignored')),
        ('negative-flags',changed('00008900','-0008900')),
        ('long-flags',changed('00008900','100008900')),
        ('split-line',changed(' DPL=0','\nDPL=0')),
    ]
    assert len(good)==4 and len(bad)==33
    assert len({name for name,_,_ in good}|{name for name,_ in bad})==37
    assert len({text for _,text,_ in good}|{text for _,text in bad})==37
    return good,bad
def check_text():
    good,bad=cases();rows=[]
    for name,text,expected in good:
        actual=oracle.task_register_cache(text)
        assert actual==expected,(name,actual,expected)
        rows.append(dict(name=name,text=text,accepted=True,actual=actual,expected=expected))
    for name,text in bad:
        try:oracle.task_register_cache(text)
        except AssertionError as error:
            rows.append(dict(name=name,text=text,accepted=False,rejection=str(error)))
        else:raise AssertionError(('invalid TR text admitted',name,text))
    return rows

def check_persistence():
    encoded=ORIGINAL_CPU.encode('utf-8')
    assert len(encoded)==2052 and encoded.count(b'\r\n')==34
    assert hashlib.sha256(encoded).hexdigest()=='e86499380dd3ce08511f18486f6a8ae62f335dc8591f201542c044d1196a699b'
    assert ORIGINAL_CPU.count('RAX=000000000014c000')==1
    good=[
        ('original-final-QMP-crlf',ORIGINAL_CPU,encoded),
        ('lf-text-fixture',ORIGINAL.replace('\r\n','\n'),ORIGINAL.replace('\r\n','\n').encode('utf-8')),
        ('no-final-newline-fixture',ORIGINAL[:-2],ORIGINAL[:-2].encode('utf-8')),
        ('explicit-utf8-fixture','CPU#0 \u03c0\r\n','CPU#0 \u03c0\r\n'.encode('utf-8')),
    ]
    bad=[
        ('universal-newline-substitution',ORIGINAL_CPU,encoded.replace(b'\r\n',b'\n')),
        ('opposite-newline-substitution',ORIGINAL.replace('\r\n','\n'),ORIGINAL.encode('utf-8')),
        ('same-length-byte-change',ORIGINAL_CPU,ORIGINAL_CPU.replace('RAX=000000000014c000','RAX=000000000014c001').encode('utf-8')),
        ('missing-final-line-ending',ORIGINAL_CPU,encoded[:-2]),
    ]
    assert len(good)==len(bad)==4 and len({row[0] for row in good+bad})==8
    rows=[]
    with tempfile.TemporaryDirectory(prefix='hepta-task-pair-register-text-') as directory:
        for accepted,items in ((True,good),(False,bad)):
            for name,text,raw in items:
                path=Path(directory)/(name+'.txt');path.write_bytes(raw)
                row=dict(name=name,expected_qmp=text,bytes_before_hex=raw.hex(),accepted=accepted)
                try:actual=guest.read_saved_registers(path,text)
                except AssertionError as error:
                    assert not accepted,(name,error)
                    row['rejection']=str(error)
                else:
                    assert accepted and actual==text,(name,actual)
                    row['actual']=actual
                after=path.read_bytes();assert after==raw,(name,'read changed original bytes')
                row['bytes_after_hex']=after.hex();rows.append(row)
    return rows


def check_rf_model():
    """Pure frame/data interpretation; never execute fixture machine bytes."""
    prior=bytes.fromhex('61616161000000000000000000000000515151510000000041414141000000004602000000000000000000000000000000000000000000000000000000000000ffffffffffffffff00016000000000000020600000000000000000000000000001000000000000003c0040000000000000000000000000003c004000000000003300000000000000460200000000000000206000000000003b00000000000000')
    observed=bytes.fromhex('61616161000000000000000000000000515151510000000041414141000000004602000000000000000000000000000000000000000000000000000000000000ffffffffffffffff00016000000000000020600000000000000000000000000001000000000000003c0040000000000000000000000000003c004000000000003300000000000000460201000000000000206000000000003b00000000000000')
    assert len(prior)==len(observed)==160
    assert hashlib.sha256(observed).hexdigest()=='8494550ee200d35b91a21b0f690a7f8eb7fb9daa3c8728d41488b3a6faaf8aef'
    rows=[]
    def frame(flags,rip=None):
        value=bytearray(prior);struct.pack_into('<Q',value,136,flags)
        if rip is not None:struct.pack_into('<Q',value,120,rip)
        return bytes(value)
    def save(name,before,actual,expected,*,steps=0,hint=None,remaining_flags=None):
        assert actual==expected,(name,actual.hex(),expected.hex())
        rows.append(dict(name=name,before_hex=before.hex(),actual_hex=actual.hex(),
            expected_hex=expected.hex(),hint_hex=None if hint is None else hint.hex(),
            interpreted_user_instructions=steps,
            remaining_flags=None if remaining_flags is None else f'0x{remaining_flags:016x}'))
    cpu=oracle.UserCPU(prior,{},bytearray(12288))
    save('original-immediate-IRQ-frame',prior,cpu.snapshot(hardware_irq=True),observed)
    for flags in (0x202,0x246,0x286,0xa03,0x10202,0x10246):
        before=frame(flags)
        for event in ('irq','syscall'):
            cpu=oracle.UserCPU(before,{},bytearray(12288));expected=bytearray(before)
            wanted=(flags|0x10000) if event=='irq' else (flags&~0x10000)
            struct.pack_into('<Q',expected,136,wanted)
            if event=='syscall':
                struct.pack_into('<Q',expected,32,wanted)
                struct.pack_into('<Q',expected,104,0x400040)
                struct.pack_into('<Q',expected,120,0x400040)
            actual=cpu.snapshot(hardware_irq=event=='irq',syscall=event=='syscall',next_rip=0x400040)
            save(f'{event}-flags-{flags:x}',before,actual,bytes(expected))
    for af in (0,1):
        for rf in (0,1):
            before=frame(0x246);hint=bytearray(before)
            # The existing AF exception stays exact. RF and defined CF in
            # this supplied hint cannot become authoritative model values.
            struct.pack_into('<Q',hint,136,(0x247&~0x10)|(af<<4)|(rf<<16))
            cpu=oracle.UserCPU(before,{},bytearray(12288));cpu.unknown_flags=0x10
            expected=frame((0x246&~0x10)|(af<<4)|0x10000)
            save(f'IRQ-hint-AF{af}-RF{rf}',before,cpu.snapshot(bytes(hint),hardware_irq=True),
                expected,hint=bytes(hint))
    Instruction=oracle.decode_engine.Instruction
    controls=(('je-taken','je',b'\x74\x02',0x10246,0x400004),
        ('je-not-taken','je',b'\x74\x02',0x10206,0x400002),
        ('jne-taken','jne',b'\x75\x02',0x10206,0x400004),
        ('jne-not-taken','jne',b'\x75\x02',0x10246,0x400002),
        ('jmp','jmp',b'\xeb\x02',0x10246,0x400004),
        ('pause','pause',b'\xf3\x90',0x10246,0x400002))
    for name,op,raw,flags,site in controls:
        before=frame(flags,0x400000)
        code={0x400000:Instruction(0x400000,raw,op,'' if op=='pause' else '0x400004'),
            0x400002:Instruction(0x400002,b'\x0f\x05','syscall',''),
            0x400004:Instruction(0x400004,b'\x0f\x05','syscall','')}
        cpu=oracle.UserCPU(before,code,bytearray(12288))
        actual,undefined=cpu.until('wait',dict(wait=site,fail=0x500000))
        assert undefined==0 and cpu.steps==2
        assert cpu.reg['rflags']==flags&~0x10000,(name,'ordinary completion did not consume RF')
        expected=bytearray(before)
        for at,value in ((32,flags&~0x10000),(104,site+2),(120,site+2),(136,flags&~0x10000)):
            struct.pack_into('<Q',expected,at,value)
        save('ordinary-'+name,before,actual,bytes(expected),steps=cpu.steps,
            remaining_flags=cpu.reg['rflags'])
    assert len(rows)==23 and len({row['name'] for row in rows})==23
    assert sum(row['interpreted_user_instructions'] for row in rows)==12
    return rows

def identity(path):
    p=Path(path).resolve();raw=p.read_bytes()
    return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def source_inputs():
    return {str(p.relative_to(ROOT)):identity(p) for p in
        (Path(__file__).resolve(),Path(oracle.__file__).resolve(),Path(guest.__file__).resolve())}
def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def build(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    before=source_inputs()
    for name in before:
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes((ROOT/name).read_bytes())
    rows=check_text()
    write_json(output/'cases.json',rows)
    write_json(output/'persistence-cases.json',check_persistence())
    write_json(output/'rf-model-cases.json',check_rf_model())
    assert source_inputs()==before
    report=dict(schema=SCHEMA,status='PASS',source_inputs=before,
        accepted_text_cases=4,rejected_text_cases=33,
        accepted_persistence_cases=4,rejected_persistence_cases=4,
        rf_model_complete_frame_cases=23,rf_model_interpreted_instructions=12,rf_from_observed_hint=False,
        fixed_qemu_commit='98f88efe8f07067667b8d9b1a5ce9551d34036c1',
        original_run_id=49410446648,original_artifact_id=16816879800,
        persistence_original_run_id=49418708122,persistence_original_artifact_id=16822306552,
        persistence_original_source_commit='451bfbcfad003fed2902f9d2de2052a6cadadf6e',
        persistence_original_cpu_bytes=2052,
        original_qmp_member='build/task-pair-normal-guests/guests/pc/p0-s0-e60/qmp.jsonl',
        original_register_text_sha256='e86499380dd3ce08511f18486f6a8ae62f335dc8591f201542c044d1196a699b',
        displayed_TR_flags=0x8900,hidden_cache_type=9,live_GDT_type_required_separately=11,
        source_scope='Three direct parser/custody/RF-model sources; the enclosing guest receipt binds its complete source closure.',
        memory_descriptor_checks_executed=False,
        new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0,
        new_fault_executions=0,new_protected_memory_probes=0,new_modified_machine_code_executions=0,
        runtime_qualified=False,bounded_task_pair_runtime_qualified=False,full_linux_acceptance='HOLD')
    report['output_files']={str(p.relative_to(output)):identity(p)
        for p in sorted(output.rglob('*')) if p.is_file()}
    write_json(output/'report.json',report)
    return report
def verify(output):
    output=Path(output).resolve();p=output/'report.json';original=p.read_bytes()
    report=json.loads(original)
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert (report['accepted_text_cases'],report['rejected_text_cases'])==(4,33)
    assert (report['accepted_persistence_cases'],report['rejected_persistence_cases'])==(4,4)
    assert (report['displayed_TR_flags'],report['hidden_cache_type'],report['live_GDT_type_required_separately'])==(0x8900,9,11)
    assert report['fixed_qemu_commit']=='98f88efe8f07067667b8d9b1a5ce9551d34036c1'
    assert (report['persistence_original_run_id'],report['persistence_original_artifact_id'])==(49418708122,16822306552)
    assert report['persistence_original_source_commit']=='451bfbcfad003fed2902f9d2de2052a6cadadf6e'
    assert report['persistence_original_cpu_bytes']==2052
    assert report['source_inputs']==source_inputs()
    for name in report['source_inputs']:
        assert (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    assert set(report['output_files'])=={str(p.relative_to(output))
        for p in output.rglob('*') if p.is_file() and p!=output/'report.json'}
    for name,row in report['output_files'].items():
        assert identity(output/name)==row
    assert json.loads((output/'cases.json').read_bytes())==check_text()
    assert json.loads((output/'persistence-cases.json').read_bytes())==check_persistence()
    assert report['rf_model_complete_frame_cases']==23 and report['rf_model_interpreted_instructions']==12
    assert report['rf_from_observed_hint'] is False
    assert json.loads((output/'rf-model-cases.json').read_bytes())==check_rf_model()
    for key in ('new_compiler_invocations','new_native_subject_entries','new_guest_executions',
                'new_fault_executions','new_protected_memory_probes','new_modified_machine_code_executions'):
        assert report[key]==0
    assert report['memory_descriptor_checks_executed'] is report['runtime_qualified'] is report['bounded_task_pair_runtime_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD' and p.read_bytes()==original
    return dict(status='PASS',accepted_text_cases=4,rejected_text_cases=33,
        accepted_persistence_cases=4,rejected_persistence_cases=4,
        rf_model_complete_frame_cases=23,rf_model_interpreted_instructions=12,rf_from_observed_hint=False,
        new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--output',type=Path);choice.add_argument('--verify',type=Path)
    args=parser.parse_args()
    result=verify(args.verify) if args.verify is not None else build(args.output)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
