#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bounded source-model and saved-native controls; no additional guest credit.

The reader executes the actual new HIA CFG and unchanged quiet/read helpers.
The unchanged f20 lease validator is an explicit input oracle. Its implementation
is covered by the complete v2 source/native preservation binding, not simulated
here. Hardware writes, CAS races and timer-stop response are injected models.
"""
from __future__ import annotations
import argparse, copy, json, re, sys, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_x86_owner_terminal_teardown_v3 as builder
import test_x86_owner_terminal_quiet_v1 as quiet
require=builder.require
BASE=0x180000
REG,EPOCH,GEN,SLOT,IDT=(BASE+n for n in (66104,66200,65896,66008,0x4000))
IRQ,UD,CALLBACK,FAILURE=0x100100,0x100200,0x100300,0x100400
DIVISOR=quiet.APIC+0x3e0
NATIVE_REPORT=None

def gate(address):
    return (address&0xffff)|((address>>16&0xffff)<<48)|(0x18<<16)|(0x8e<<40)

def parameters(text):
    if not text:return []
    result=[re.fullmatch(r'(v[0-9]+):(u8|u16|u32|u64|bool)',p) for p in text.split(',')]
    require(all(result),'Unsupported parameter')
    return [x.groups() for x in result]

class Program:
    """Closed instruction parser, bounded independently of branch direction."""
    def __init__(self,raw):
        bodies=builder.prior.functions(raw);self.functions={};self.calls=[];self.steps=0
        for name in ('f7','f28','f29','f31','f32','f33','f34','f35'):
            lines=bodies[name].decode().splitlines();head=re.fullmatch(
                r'fn f[0-9]+\(([^)]*)\) -> \((u32|u64)\) effects\([a-z,]+\) entry\(([a-z0-9]+)\)',lines[0])
            require(head is not None,'Unexpected function header')
            fn=dict(args=parameters(head[1]),kind=head[2],entry=head[3],blocks={});self.functions[name]=fn
            for line in lines[1:]:
                line=line.strip()
                if not line or line=='end':continue
                block=re.fullmatch(r'block ([a-z0-9]+)\(([^)]*)\)',line)
                if block:
                    require(block[1] not in fn['blocks'],'Repeated block')
                    current=[parameters(block[2]),[]];fn['blocks'][block[1]]=current;continue
                assign=re.fullmatch(r'(v[0-9]+):(u8|u16|u32|u64|bool) = ([a-z0-9.]+)\(([^)]*)\)(?: (\{.*\}))?',line)
                effect=re.fullmatch(r'_ = ([a-z0-9.]+)\(([^)]*)\)',line)
                if assign:
                    dest,kind,op,args,attrs=assign.groups();statement=('op',dest,kind,op,quiet.names(args),json.loads(attrs) if attrs else {})
                elif effect:statement=('op',None,None,effect[1],quiet.names(effect[2]),{})
                else:
                    ret=re.fullmatch(r'ret\((v[0-9]+)\)',line)
                    jump=re.fullmatch(r'jump ([a-z0-9]+)\(([^)]*)\)',line)
                    branch=re.fullmatch(r'branch (v[0-9]+) ([a-z0-9]+)\(([^)]*)\) ([a-z0-9]+)\(([^)]*)\)',line)
                    if ret:statement=('ret',ret[1])
                    elif jump:statement=('jump',jump[1],quiet.names(jump[2]))
                    elif branch:statement=('branch',branch[1],branch[2],quiet.names(branch[3]),branch[4],quiet.names(branch[5]))
                    else:raise ValueError('Unsupported source statement: '+line)
                current[1].append(statement)

    def call(self,name,args,hardware,depth=0):
        require(depth<6,'Call bound exceeded')
        if name!='f7':self.calls.append((name,tuple(args)))
        if name=='f20':
            require(args==[REG],'Lease oracle used outside fixed registration')
            return int(hardware.lease_valid)
        fn=self.functions[name];require(len(args)==len(fn['args']),'Function arity differs')
        values=[quiet.typed(v,k) for v,(_,k) in zip(args,fn['args'],strict=True)];label=fn['entry']
        while True:
            params,statements=fn['blocks'][label]
            env={n:quiet.typed(v,k) for (n,k),v in zip(params,values,strict=True)}
            for index,row in enumerate(statements):
                self.steps+=1;require(self.steps<=200000,'Instruction bound exceeded')
                if row[0]=='op':
                    _,dest,kind,op,operands,attrs=row
                    result=self.operation(op,[env[x] for x in operands],attrs,kind,hardware,depth)
                    if dest:
                        require(dest not in env,'Repeated value');env[dest]=quiet.typed(result,kind)
                    continue
                require(index==len(statements)-1,'Instruction after terminator')
                if row[0]=='ret':return quiet.typed(env[row[1]],fn['kind'])
                if row[0]=='jump':label,operands=row[1:]
                else:
                    condition=quiet.typed(env[row[1]],'bool')
                    label,operands=row[2:4] if condition else row[4:6]
                values=[env[x] for x in operands];break
            else:raise ValueError('Unterminated block')

    def operation(self,op,args,attrs,kind,hardware,depth):
        if op=='const':
            require(not args and set(attrs)=={'value'},'Constant differs');return attrs['value']
        if op=='call':
            require(set(attrs)=={'function'} and attrs['function'] in {*self.functions,'f20'},'Unknown callee')
            return self.call(attrs['function'],args,hardware,depth+1)
        if op=='int.cast':
            require(attrs=={'mode':'wrap'} and len(args)==1,'Cast differs')
            return args[0]&((1<<int(kind[1:]))-1)
        require(not attrs,'Unexpected attributes')
        if op.startswith('x86.'):return hardware.operation(op,args)
        require(len(args)==2,'Scalar arity differs');a,b=args
        if op.startswith('compare.'):
            return {'eq':a==b,'ne':a!=b,'lt':a<b,'le':a<=b,'gt':a>b,'ge':a>=b}[op[8:]]
        if op=='bool.and':return quiet.typed(a,'bool') and quiet.typed(b,'bool')
        if op=='bit.and':return a&b
        if op=='bit.or':return a|b
        if op=='int.add.wrap':return (a+b)&((1<<int(kind[1:]))-1)
        if op in ('int.shr.checked','int.shl.checked'):
            require(0<=b<int(kind[1:]),'Invalid shift')
            return a>>b if op=='int.shr.checked' else (a<<b)&((1<<int(kind[1:]))-1)
        raise ValueError('Unsupported operation: '+op)

class Hardware(quiet.Hardware):
    def __init__(self,active=False,**kw):
        kw.setdefault('flags',(2,)*8);super().__init__(**kw)
        self.registers[DIVISOR]=3
        if active:self.registers.update({quiet.LVT:0x20051,quiet.INITIAL:4096,quiet.CURRENT:2048,quiet.ISR[2]:1<<17})
        self.cr3=BASE;self.gs=SLOT;self.lease_valid=True
        self.memory={IDT+i*8:0 for i in range(512)}
        self.memory.update({REG+16:EPOCH,REG+24:GEN,EPOCH:3,GEN:8,SLOT:CALLBACK,
                            IDT+6*16:gate(UD),IDT+81*16:gate(IRQ)})
        self.writes=[];self.atomic_reads=[];self.ignore_initial=False;self.race_address=None;self.after_last_gate=None

    def operation(self,op,args):
        if op=='x86.rflags.read':require(not args,'RFLAGS arity');return self.flags()
        if op=='x86.cr3.read':require(not args,'CR3 arity');return self.cr3
        if op=='x86.msr.read':
            require(len(args)==1,'MSR arity')
            if args[0]==0xc0000101:return self.gs
            return self.msr(args[0])
        if op=='x86.mmio.read32':require(len(args)==1,'MMIO arity');return self.mmio(args[0])
        if op=='x86.io.in8':require(len(args)==1,'Port arity');return self.port(args[0])
        if op=='x86.fence.mfence':require(not args,'Fence arity');return None
        if op=='x86.io.out8':
            require(len(args)==2 and args[0] in (0x21,0xa1),'Unexpected output port')
            port,value=args;quiet.typed(value,'u8');self.masks[port]=value;self.writes.append(('port',port,value));return None
        if op=='x86.mmio.write32':
            require(len(args)==2 and args[0] in (quiet.LVT,quiet.INITIAL),'Unexpected MMIO write, including EOI')
            address,value=args;quiet.typed(value,'u32');self.writes.append(('mmio',address,value))
            if not(self.ignore_initial and address==quiet.INITIAL):
                self.registers[address]=value
                if address==quiet.INITIAL and value==0:self.registers[quiet.CURRENT]=0
            return None
        require(op=='x86.atomic.cmpxchg64' and len(args)==3,'Unknown hardware operation')
        address,expected,replacement=args;require(address in self.memory,'Memory address outside fixed fixture')
        before=self.memory[address]
        if replacement!=expected and address==self.race_address:
            self.memory[address]=before^1;return before^1
        self.atomic_reads.append((address,before))
        if before==expected and before!=replacement:
            self.memory[address]=replacement;self.writes.append(('cas',address,before,replacement))
            if address==IDT+255*16 and self.after_last_gate:self.after_last_gate(self)
        return before

    def snapshot(self):return copy.deepcopy((self.registers,self.masks,self.memory))

class SourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.raw,cls.proof=builder.source();cls.program=Program(cls.raw)

    def observe(self,h,name='f31',args=None):
        p=self.program;p.calls=[];p.steps=0
        result=p.call(name,args if args is not None else [4096],h)
        return result,p.calls

    def refused(self,h,name='f31',args=None):
        before=h.snapshot();result,calls=self.observe(h,name,args)
        self.assertEqual(result,1);self.assertEqual(h.snapshot(),before);self.assertEqual(h.writes,[])
        return calls

    def test_complete_v2_source_and_export_preservation(self):
        self.assertEqual(self.proof['unchanged_original_functions'],31)
        self.assertEqual(self.proof['functions'],36);self.assertEqual(len(self.proof['exports']),16)
        self.assertEqual(set(self.proof['appended_functions']),{'f31','f32','f33','f34','f35'})
        self.assertFalse(self.proof['physical_reclamation_qualified'])
        self.assertIn('loaded IDTR base CR3+0x4000 and limit4095',self.proof['caller_premises'])

    def test_quiesce_masks_stops_and_preserves_pending_eoi(self):
        h=Hardware(active=True);before=dict(h.memory);result,calls=self.observe(h)
        self.assertEqual(result,0)
        self.assertEqual(h.writes,[('port',0x21,255),('port',0xa1,255),('mmio',quiet.LVT,0x10051),('mmio',quiet.INITIAL,0)])
        self.assertEqual(h.registers[quiet.CURRENT],0);self.assertEqual(h.registers[DIVISOR],3)
        self.assertEqual([h.registers[x] for x in quiet.ISR],[0,0,1<<17,0,0,0,0,0])
        self.assertEqual(h.memory,before)
        self.assertEqual([args for name,args in calls if name=='f33'],[(0,4096),(1,0)])

    def test_quiesce_bad_expected_count_refuses_without_changes(self):
        for value in (0,1023,4095,4097,0x80000000,(1<<64)-1):
            with self.subTest(expected=value):self.refused(Hardware(active=True),args=[value])

    def test_quiesce_expected_count_admission_endpoints(self):
        for count in (1024,0x7fffffff):
            h=Hardware(active=True);h.registers[quiet.INITIAL]=count;h.registers[quiet.CURRENT]=count
            self.assertEqual(self.observe(h,args=[count])[0],0)

    def test_quiesce_every_extra_isr_bit_refuses(self):
        for address in quiet.ISR:
            for bit in range(32):
                if address==quiet.ISR[2] and bit==17:continue
                h=Hardware(active=True);h.registers[address]|=1<<bit
                with self.subTest(address=address,bit=bit):self.refused(h)

    def test_quiesce_or_equivalent_wrong_isr_bank_refuses(self):
        for address in quiet.ISR:
            if address==quiet.ISR[2]:continue
            h=Hardware(active=True);h.registers[quiet.ISR[2]]=0;h.registers[address]=1<<17
            self.refused(h)
        h=Hardware(active=True);h.registers[quiet.ISR[2]]=0;self.refused(h)

    def test_quiesce_every_irr_bit_refuses(self):
        for address in quiet.IRR:
            for bit in range(32):
                h=Hardware(active=True);h.registers[address]=1<<bit
                with self.subTest(address=address,bit=bit):self.refused(h)

    def test_quiesce_all_hardware_guard_classes(self):
        for address,value in ((quiet.ID,1<<24),(quiet.SVR,0xff),(quiet.TPR,1),
                              (quiet.LVT,0x51),(quiet.LVT,0x30051),(DIVISOR,0),
                              (quiet.INITIAL,4097),(quiet.CURRENT,0),(quiet.CURRENT,4097)):
            h=Hardware(active=True);h.registers[address]=value;self.refused(h)
        for number in (0x21,0xa1):
            h=Hardware(active=True);h.masks[number]=254;self.refused(h)
        h=Hardware(active=True);h.msr_value^=1<<32;self.refused(h)
        for flags in ((514,), (2,514)):
            self.refused(Hardware(active=True,flags=flags))

    def test_quiesce_failed_stop_enters_quarantine(self):
        h=Hardware(active=True);h.ignore_initial=True
        self.assertEqual(self.observe(h)[0],2);self.assertEqual(len(h.writes),4)
        self.assertEqual(h.registers[quiet.ISR[2]],1<<17);self.assertEqual(h.memory[EPOCH],3)

    def detach(self,h,args=None):return self.observe(h,'f32',args or [REG,IRQ,UD,CALLBACK,FAILURE])

    def test_detach_all_gates_and_slot_after_complete_preflight(self):
        h=Hardware();result,calls=self.detach(h);self.assertEqual(result,0)
        self.assertEqual([h.memory[IDT+i*16] for i in range(256)],[gate(FAILURE)]*256)
        self.assertEqual([h.memory[IDT+i*16+8] for i in range(256)],[0]*256)
        self.assertEqual((h.memory[SLOT],h.memory[EPOCH],h.memory[GEN]),(FAILURE,3,8))
        self.assertEqual(len(h.writes),257);self.assertEqual(h.writes[0],('cas',SLOT,CALLBACK,FAILURE))
        self.assertEqual([x[1] for x in h.writes[1:]],[IDT+i*16 for i in range(256)])
        self.assertEqual(sum(name=='f29' for name,_ in calls),3)
        self.assertEqual([args[-1] for name,args in calls if name=='f35'],[0,1,2])
        self.assertFalse(any(name in ('f21','f30') for name,_ in calls))

    def test_detach_wrong_callback_retains_entire_table(self):
        h=Hardware();calls=self.refused(h,'f32',[REG,IRQ,UD,CALLBACK+1,FAILURE])
        self.assertEqual(sum(name=='f29' for name,_ in calls),1)
        self.assertFalse(any(name=='f35' for name,_ in calls))

    def test_detach_every_low_and_high_gate_preflight(self):
        for index in range(256):
            for offset in (0,8):
                h=Hardware();h.memory[IDT+index*16+offset]^=1
                with self.subTest(index=index,offset=offset):
                    self.refused(h,'f32',[REG,IRQ,UD,CALLBACK,FAILURE])

    def test_detach_registration_geometry_and_lease_guards(self):
        for field,value in (('cr3',BASE+1),('cr3',0xff000),('cr3',0x8000000),
                            ('gs',SLOT+8),('lease_valid',False)):
            h=Hardware();setattr(h,field,value);self.refused(h,'f32',[REG,IRQ,UD,CALLBACK,FAILURE])
        for address,value in ((REG+16,EPOCH+8),(REG+24,GEN+8),(EPOCH,4),(GEN,7),(SLOT,CALLBACK+1)):
            h=Hardware();h.memory[address]=value;self.refused(h,'f32',[REG,IRQ,UD,CALLBACK,FAILURE])
        self.refused(Hardware(),'f32',[REG+8,IRQ,UD,CALLBACK,FAILURE])

    def test_detach_code_domain_and_failure_alias_guards(self):
        normal=[REG,IRQ,UD,CALLBACK,FAILURE]
        for index in range(1,5):
            for value in (0,0xfffff,BASE,(1<<64)-1):
                args=list(normal);args[index]=value;self.refused(Hardware(),'f32',args)
        for value in (IRQ,UD,CALLBACK):self.refused(Hardware(),'f32',[REG,IRQ,UD,CALLBACK,value])

    def test_detach_dirty_hardware_refuses_before_memory_write(self):
        for address,value in ((quiet.LVT,0x51),(quiet.INITIAL,1),(quiet.CURRENT,1),
                              (quiet.ISR[2],1<<17),(quiet.IRR[7],1<<31)):
            h=Hardware();h.registers[address]=value;self.refused(h,'f32',[REG,IRQ,UD,CALLBACK,FAILURE])

    def test_detach_second_quiet_guard_rejects_before_publication(self):
        h=Hardware(flags=(2,2,514));calls=self.refused(h,'f32',[REG,IRQ,UD,CALLBACK,FAILURE])
        self.assertEqual(sum(name=='f29' for name,_ in calls),2)
        self.assertEqual([args[-1] for name,args in calls if name=='f35'],[0])

    def test_detach_dispatch_cas_race_quarantines_without_gates(self):
        h=Hardware();h.race_address=SLOT;result,calls=self.detach(h)
        self.assertEqual(result,2);self.assertEqual(h.writes,[])
        self.assertEqual([args[-1] for name,args in calls if name=='f35'],[0])

    def test_detach_mid_table_cas_race_quarantines_without_release(self):
        for index in (0,6,81,127,255):
            h=Hardware();h.race_address=IDT+index*16;result,calls=self.detach(h)
            self.assertEqual(result,2);self.assertEqual(len(h.writes),index+1)
            self.assertEqual(h.memory[EPOCH],3);self.assertEqual(h.memory[GEN],8)
            self.assertEqual(sum(name=='f29' for name,_ in calls),2)
            self.assertFalse(any(name in ('f21','f30') for name,_ in calls))

    def test_detach_postpublication_checks_quarantine_corruption(self):
        for address,value in ((IDT,0),(IDT+255*16+8,1),(EPOCH,4),(GEN,9),(SLOT,CALLBACK)):
            h=Hardware();h.after_last_gate=lambda h,a=address,v=value:h.memory.__setitem__(a,v)
            self.assertEqual(self.detach(h)[0],2)
        h=Hardware(flags=(2,2,2,2,514));self.assertEqual(self.detach(h)[0],2)

    def test_gate_encoding_matches_independent_architectural_fields(self):
        for address in (0x100000,IRQ,UD,FAILURE,BASE-1,0x7ffffff):
            self.assertEqual(self.observe(Hardware(),'f34',[address])[0],gate(address))

    def test_idt_loop_rejects_unknown_mode_before_access(self):
        h=Hardware();self.assertEqual(self.observe(h,'f35',[IDT,gate(IRQ),gate(UD),gate(FAILURE),3])[0],0)
        self.assertEqual(h.atomic_reads,[]);self.assertEqual(h.writes,[])

    def test_reader_rejects_unknown_operations_and_memory(self):
        h=Hardware()
        with self.assertRaises(ValueError):self.program.operation('x86.io.out8',[0x20,0x20],{},None,h,0)
        with self.assertRaises(ValueError):self.program.operation('call',[],{'function':'f21'},'u64',h,0)
        with self.assertRaises(ValueError):h.operation('x86.atomic.cmpxchg64',[0xdead000,0,0])

@unittest.skipUnless(NATIVE_REPORT,'Pass --native-report for saved-native controls')
class NativeControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=builder.verify(NATIVE_REPORT)
        cls.raw=builder.read(cls.report['compilations'][0]['object']);cls.aliased=builder.read(cls.report['object'])
        parent=json.loads(builder.read(cls.report['release_report']));cls.old=builder.read(parent['compilations'][0]['object'])

    def mutate_both(self,offset):
        changed=[]
        for raw in (self.raw,self.aliased):
            at=builder.prior.owner.elf_object(raw)['sections']['.text']['offset']+offset
            value=bytearray(raw);value[at]^=1;changed.append(bytes(value))
        with self.assertRaises(ValueError):builder.binding(*changed,self.old,self.report['symbol_renames'])

    def test_old_core_is_bound_independently(self):
        for offset in (0,64954+25,94059+25,96051+25):self.mutate_both(offset)

    def test_each_new_native_body_is_bound_independently(self):
        for start,_,_ in builder.BODIES.values():self.mutate_both(start+25)

    def test_all_internal_call_targets_are_bound(self):
        for calls in builder.CALLS.values():
            for offset,_ in calls:self.mutate_both(offset+1)

    def test_all_old_wrappers_retain_exact_abi(self):
        for row in self.report['object_binding']['old_wrappers'].values():self.mutate_both(row['new_offset']+12)

    def test_both_new_wrapper_argument_transports_are_bound(self):
        parsed=builder.prior.owner.elf_object(self.raw)
        for name in ('f31','f32'):self.mutate_both(parsed['symbols'][name]['value']+12)

    def test_native_counts_and_scope_are_explicit(self):
        r=self.report;b=r['object_binding']
        self.assertEqual(b['original_v2_core']['bytes'],96418)
        self.assertEqual(b['actual_exported_alias_count'],16)
        self.assertEqual(b['internal_body_offsets'],builder.OFFSETS)
        self.assertEqual(r['actual_compiler_executions'],2)
        for key in ('guest_executions','native_target_executions','privileged_host_calls'):self.assertEqual(r[key],0)
        for key in ('runtime_qualified','stack_pivot_in_hia','loaded_idtr_observed_in_hia',
                    'physical_reclamation_qualified','initial_six_frame_release_qualified'):self.assertFalse(r[key])
        self.assertEqual(r['full_linux_acceptance'],'HOLD')

def main():
    global NATIVE_REPORT
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--native-report',type=Path)
    args,other=parser.parse_known_args();NATIVE_REPORT=args.native_report
    NativeControls.__unittest_skip__=not bool(NATIVE_REPORT)
    unittest.main(argv=[sys.argv[0],*other])

if __name__=='__main__':main()
