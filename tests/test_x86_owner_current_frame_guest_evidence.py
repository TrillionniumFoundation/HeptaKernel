#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative reader controls; generated fixtures are not guest executions."""
from __future__ import annotations
import copy
from pathlib import Path
import sys
import struct
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_owner_current_frame_guest_evidence import (
    POINT_NAMES, canaries, cpu_state, execution, filter_spec, frame_bytes, loaded_section_bytes)


def fixture(count=8):
    symbols = dict(__kernel_start=0x100000, __kernel_end=0x200000,
        pml4=0x180000, owner_registration=0x190000, owner_epoch=0x190100,
        task0_frame=0x190108, task1_frame=0x190110, irq_dispatch_slot=0x190118,
        task0_stack_top=0x1a0000, task1_stack_top=0x1b0000,
        task0_loop=0x101000, task0_end=0x101100, task1_loop=0x101200, task1_end=0x101300)
    points = {name:0x110000+index*0x100 for index,name in enumerate(sorted(POINT_NAMES))}
    def state(task=0, **changes):
        cpu = dict(canaries(task), rip=symbols['task%d_loop'%task],
            rsp=symbols['task%d_stack_top'%task], rfl=2, cr0=0x80010011, cr2=0,
            cr3=symbols['pml4'], cr4=0x20, efer=0x500, cs=24, ss=16,
            cpl=0, smm=0, hlt=0, gs_base=symbols['irq_dispatch_slot'])
        cpu.update(changes)
        return cpu
    rows=[]
    def trace(name,task=0,**changes):
        rows.append(dict(kind='trace',name=name,cpu=state(task,rip=points[name],**changes)))
    trace('initialize-enter',rdi=symbols['owner_registration'],rsi=symbols['owner_epoch'],
          rdx=symbols['task0_frame'],rcx=symbols['task0_stack_top'],r8=symbols['task1_stack_top'])
    trace('initialize-return',rax=2)
    trace('restore-enter',rdi=symbols['task0_stack_top']-160)
    for index in range(count):
        task,selected=index&1,1-(index&1)
        top=symbols['task%d_stack_top'%task]
        current,chosen=top-160,symbols['task%d_stack_top'%selected]-160
        rows.append(dict(kind='hardware',index=index,cpu=state(task,rfl=0x202)))
        trace('irq-enter',task,rsp=top-40)
        trace('irq-capture-flags',task,rsp=current,rax=current,rdx=0x10202)
        if index==0:
            trace('acquire-enter',task,rsp=current-40,rdi=symbols['owner_registration'],rsi=2,rdx=0)
            trace('acquire-return',task,rsp=current-32,rax=3)
        trace('current-enter',task,rsp=current-40,rdi=current,rsi=top,
              rdx=symbols['task%d_loop'%task],rcx=symbols['task%d_end'%task],r8=task)
        trace('current-return',task,rsp=current-32,rax=1)
        trace('select-enter',task,rsp=current-40,rdi=symbols['owner_registration'],
              rsi=index,rdx=3,rcx=current)
        trace('select-return',task,rsp=current-32,rax=chosen)
        trace('eoi-enter',task,rsp=current-40,rdi=0xfee00000,rsi=0xfee00900)
        trace('eoi-return',task,rsp=current-32,rax=0)
        trace('irq-return',task,rsp=current,rax=chosen)
        trace('irq-selected-flags',task,rsp=current,rax=chosen,rdx=0x202 if index==0 else 0x10202)
        trace('irq-switch',task,rsp=current,rax=chosen)
    return rows,points,symbols,state(count&1,rfl=0x202)


def cpu_text(cpu):
    names=list(canaries(0))+['rsp','rip','rfl','cr0','cr2','cr3','cr4','efer']
    text='\n'.join('%s=%016x'%(name.upper(),cpu[name]) for name in names)
    return text+('\nCS =%04x 0000000000000000 0000ffff\nSS =%04x 0000000000000000 0000ffff\n'
        'GS =0000 %016x 0000ffff\nCPL=%d SMM=%d HLT=%d\n'%
        (cpu['cs'],cpu['ss'],cpu['gs_base'],cpu['cpl'],cpu['smm'],cpu['hlt']))+cpu.get(
        'qemu_lazy_flags','CCS=0000000000000000 CCD=0000000000000000 CCO=EFLAGS')+'\n'


def render(rows):
    out=[]
    for row in rows:
        cpu=row['cpu']
        if row['kind']=='trace':
            header='Trace 0: 0x12340000 [00000000/%016x/0000c090/ff020200] \n'%cpu['rip']
        else:
            header='%d: v=51 e=0000 i=0 cpl=0 IP=0018:%016x pc=%016x SP=0010:%016x\n'%(
                row['index'],cpu['rip'],cpu['rip'],cpu['rsp'])
        rendered=header+cpu_text(cpu)
        if row.get('stopped_before'):
            rendered+='Stopped execution of TB chain before 0x12340000 [%016x]\n'%cpu['rip']
        out.append(rendered)
    return ''.join(out)


class OwnerGuestEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.rows,self.points,self.symbols,self.final=fixture()

    def observe(self,rows=None):
        return execution(render(self.rows if rows is None else rows),
                         self.points,self.symbols,self.final,8)

    def change(self,name,register,value):
        rows=copy.deepcopy(self.rows)
        next(row for row in rows if row.get('name')==name)['cpu'][register]=value
        return rows

    def reject(self,rows,pattern):
        with self.assertRaisesRegex(ValueError,pattern):
            self.observe(rows)

    def test_complete_reader_and_last_return_scope(self):
        result=self.observe()
        self.assertEqual(result['actual_hardware_irqs'],8)
        self.assertEqual(result['native_selected_frame_returns'],8)
        self.assertEqual(result['handoffs_confirmed_by_subsequent_actual_irq'],7)
        self.assertFalse(result['cycles'][-1]['following_actual_irq_confirms_handoff'])
        self.assertFalse(result['final_return_counted_as_later_irq_confirmation'])
        self.assertTrue(all(r['following_actual_irq_confirms_handoff'] for r in result['cycles'][:-1]))

    def test_full_width_generation_not_parity_only(self):
        self.reject(self.change('select-enter','rsi',1<<32),'full generation')

    def test_actual_current_frame_not_equal_target_buffer(self):
        self.reject(self.change('current-enter','rdi',self.symbols['task1_stack_top']-160),
                    'current-frame arguments')

    def test_current_predicate_result_must_be_exact_one(self):
        for value in (0,2,(1<<32)+1):
            self.reject(self.change('current-return','rax',value),'predicate did not accept')

    def test_returned_slot_address_is_not_a_frame(self):
        self.reject(self.change('select-return','rax',self.symbols['task1_frame']),'selected physical frame')

    def test_wrong_native_terminal_input(self):
        self.reject(self.change('irq-switch','rax',self.symbols['task0_stack_top']-160),'terminal input')

    def test_raw_capture_has_original_gprs(self):
        self.reject(self.change('irq-enter','r15',canaries(1)['r15']),'GPR canary')

    def test_native_callback_cannot_run_with_live_if(self):
        self.reject(self.change('select-enter','rfl',0x202),'live IF/DF')

    def test_native_call_and_return_stack_geometry(self):
        self.reject(self.change('current-enter','rsp',self.symbols['task0_stack_top']-192),'call stack geometry')
        self.reject(self.change('select-return','rsp',self.symbols['task0_stack_top']-200),'return stack geometry')

    def test_eoi_failure_cannot_be_promoted(self):
        self.reject(self.change('eoi-return','rax',11),'timer EOI')

    def test_missing_or_repeated_boundary_is_refused(self):
        index=next(i for i,row in enumerate(self.rows) if row.get('name')=='current-return')
        rows=copy.deepcopy(self.rows);del rows[index]
        self.reject(rows,'boundary chain')
        rows=copy.deepcopy(self.rows);rows.insert(index,copy.deepcopy(rows[index]))
        self.reject(rows,'boundary chain')

    def test_missing_actual_interrupt_is_refused(self):
        rows=copy.deepcopy(self.rows)
        del rows[next(i for i,row in enumerate(rows) if row['kind']=='hardware')]
        self.reject(rows,'instruction pointer|GPR canary|IRQ count')

    def test_event_must_precede_its_own_native_gate(self):
        rows=copy.deepcopy(self.rows)
        index=next(i for i,row in enumerate(rows) if row['kind']=='hardware')
        rows[index],rows[index+1]=rows[index+1],rows[index]
        self.reject(rows,'not bound to its native IRQ cycle')

    def test_control_register_change_is_refused(self):
        self.reject(self.change('select-enter','cr0',0x80010031),'Control registers changed')

    def test_repeated_cpu_field_and_malformed_trace_fail_closed(self):
        with self.assertRaisesRegex(ValueError,'missing or repeated'):
            cpu_state(cpu_text(self.final)+'RAX=0000000000000000\n')
        raw=render(self.rows).replace('Trace 0:','Trace X:',1)
        with self.assertRaisesRegex(ValueError,'Malformed filtered'):
            execution(raw,self.points,self.symbols,self.final,8)

    def test_trace_point_inventory_and_uniqueness(self):
        points=dict(self.points);del points['quarantine']
        with self.assertRaisesRegex(ValueError,'inventory'):filter_spec(points)
        points=dict(self.points,abort=self.points['quarantine'])
        with self.assertRaisesRegex(ValueError,'overlap'):filter_spec(points)

    def test_complete_frame_keeps_hardware_flags_and_rip(self):
        cpu=next(row['cpu'] for row in self.rows if row['kind']=='hardware')
        raw=frame_bytes(cpu,0x10202)
        self.assertEqual(len(raw),160)
        self.assertNotEqual(frame_bytes(dict(cpu,rfl=0x246,rip=cpu['rip']+4),0x10246),raw)

    def test_authentic_capture_must_keep_rf_and_all_original_flags(self):
        for value in (0x202,0x10200,0x10203,0x10602,0x30202):
            self.reject(self.change('irq-capture-flags','rdx',value),'Authentic saved RFLAGS')

    def test_capture_flags_are_loaded_from_the_current_physical_frame(self):
        self.reject(self.change('irq-capture-flags','rax',self.symbols['task1_stack_top']-160),
                    'pre-check frame pointer')

    def test_first_synthetic_parked_frame_must_not_gain_rf(self):
        self.reject(self.change('irq-selected-flags','rdx',0x10202),'Selected saved RFLAGS')

    def test_later_selected_frame_must_keep_its_actual_saved_rf(self):
        rows=copy.deepcopy(self.rows)
        flags=[row for row in rows if row.get('name')=='irq-selected-flags']
        flags[1]['cpu']['rdx']=0x202
        self.reject(rows,'Selected saved RFLAGS')

    def test_loaded_gdt_changes_only_the_data_accessed_bit(self):
        source=struct.pack('<4Q',0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff)
        section=dict(name='.rodata',address=0x100000,bytes=32,hex=source.hex())
        symbols=dict(gdt=0x100000,gdt_end=0x100020)
        loaded=loaded_section_bytes(section,symbols)
        self.assertEqual([(i,a,b) for i,(a,b) in enumerate(zip(source,loaded)) if a!=b],[(21,0x92,0x93)])
        for index in (5,13,21,29):
            changed=bytearray(source);changed[index]^=4
            with self.assertRaisesRegex(ValueError,'Frozen GDT'):
                loaded_section_bytes(dict(section,hex=changed.hex()),symbols)

    def test_explicit_stopped_before_tb_has_zero_execution_credit(self):
        rows=copy.deepcopy(self.rows)
        index=next(i for i,row in enumerate(rows) if row.get('name')=='irq-enter')
        rows.insert(index,copy.deepcopy(rows[index]));rows[index]['stopped_before']=True
        result=self.observe(rows)
        self.assertEqual(result['actual_hardware_irqs'],8)
        self.assertEqual(result['native_selected_frame_returns'],8)
        self.assertEqual(len(result['unexecuted_tb_notifications']),1)
        self.assertEqual(result['unexecuted_tb_notifications'][0]['execution_credit'],0)
        rows[index]['cpu']['qemu_lazy_flags']='CCS=0000000000000000 CCD=0000000000000001 CCO=LOGICQ'
        self.assertEqual(len(self.observe(rows)['unexecuted_tb_notifications']),1)
        rows[index+1]['cpu']['rfl']^=1
        self.reject(rows,'not retried with identical')

    def test_stopped_tb_marker_must_match_exact_trace_identity(self):
        rows=copy.deepcopy(self.rows)
        index=next(i for i,row in enumerate(rows) if row.get('name')=='irq-enter')
        rows.insert(index,copy.deepcopy(rows[index]));rows[index]['stopped_before']=True
        raw=render(rows).replace('before 0x12340000','before 0x98760000')
        with self.assertRaisesRegex(ValueError,'Unbound stopped'):
            execution(raw,self.points,self.symbols,self.final,8)


if __name__=='__main__':
    unittest.main()
