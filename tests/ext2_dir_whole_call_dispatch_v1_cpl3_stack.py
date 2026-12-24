#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual linked single-dispatch CFG proof with unchanged capacity policy."""
from __future__ import annotations
import argparse,json,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('CPL3 stack proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_whole_call_dispatch_v1_cpl3_build as build
import ext2_dir_whole_call_cpl3_stack as original
native_stack,capture_stack=original.native_stack,original.capture_stack
selected_instructions,stack_operations=original.selected_instructions,original.stack_operations
transport_cfg,initial_iret_proof=original.transport_cfg,original.initial_iret_proof
identity,write=build.identity,build.write_json
ROOTS=tuple(n for n in build.ENTRY_EXPORTS if n!='native_dir_cpl3_iret')

def source_paths():
    return sorted(set(build.source_paths())|set(original.source_paths())|{Path(__file__).resolve()})

def prove(graph_path,link_path,output,decoder=None):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    graph_path,link_path=Path(graph_path).resolve(),Path(link_path).resolve()
    graph=json.loads(graph_path.read_bytes());built=json.loads(link_path.read_bytes())
    build.verify_graph(graph)
    for k in ('linked','image','observer'):assert identity(built[k]['path'])==built[k]
    linked=Path(built['linked']['path']);raw=linked.read_bytes();parsed=build.elf(raw)
    command=[build.fd_runner.executable('objdump'),'-d','-w','-z','-M','intel','--insn-width=16',linked]
    if decoder is None:
        stdout=build.run_logged(output,'objdump',command,timeout=120)
    else:
        decoder=Path(decoder).resolve();stdout=decoder.read_bytes()
        (output/'objdump.stdout').write_bytes(stdout)
    saved=output/'objdump.stdout'
    native=native_stack.prove(linked,saved,roots=ROOTS,capacity=262144,caller_debt=248,
        guard_bytes=64,reserve=4096,capacity_multiple=3)
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    aliases={'native_syscall_capture':'native_dir_cpl3_capture','syscall_top':'stack_top','syscall_callback':'capture_callback'}
    adapted={**symbols,**{name:symbols[target] for name,target in aliases.items()}}
    lo,hi=symbols['__native_text_start'],symbols['__native_text_end']
    instructions=native_stack.saved_decode(stdout.decode(),build.block.section_bytes_at(parsed,lo,hi-lo),lo)
    capture=capture_stack.capture_entry(instructions,adapted)
    assert capture['callback_entry_debt']==168 and capture['captured_frame_bytes']==160
    actual=graph['objects']['capture']
    original=build.common.elf(Path(actual['object']['path']).read_bytes())
    lock=json.loads(capture_stack.CAPTURE_LOCK.read_bytes())
    code=original['sections']['.text']['data']
    loaded=built['binding']['native']['capture']
    assert build.sha(code)==loaded['text_sha256']==lock['terminal_text_sha256']=='f6fc65e0b8d34c8e0919349adc879f4eb007f634aed8333b911f5307894685dd'
    assert not loaded['relocations'] and identity(actual['compiler']['path'])['sha256']==lock['compiler_sha256']
    callback=selected_instructions(parsed,stdout.decode(),'capture_callback','stopped')
    cbops=stack_operations(callback)
    expected=[('push',r) for r in ('rbx','rbp','r12','r13','r14','r15')]+[('sub','rsp,0x8'),('pushf',''),('pop','rax'),
        ('add','rsp,0x8')]+[('pop',r) for r in ('r15','r14','r13','r12','rbp','rbx')]+[('ret','')]
    assert [(op,args) for op,args,*_ in cbops]==expected,cbops
    inv=selected_instructions(parsed,stdout.decode(),'invoke','emit_setup')
    ivops=stack_operations(inv)
    assert [(op,args) for op,args,*_ in ivops]==[
        ('sub','rsp,0x8'),('pushf',''),('pop','rax'),('add','rsp,0x8'),('ret','')],ivops
    def direct_calls(rows,allowed):
        result=[]
        for i in rows.values():
            if i.operation!='call':continue
            assert len(i.raw)==5 and i.raw[0]==0xe8
            target=i.following+struct.unpack('<i',i.raw[1:])[0]
            assert target in allowed,(hex(i.address),hex(target),allowed)
            result.append(dict(address=i.address,target=target,bytes=i.raw.hex()))
        return result
    calls=direct_calls(callback,{symbols[n] for n in ('invoke','emit_record','emit_capture')})
    invoke_calls=direct_calls(inv,{symbols[n] for n in build.ENTRY_EXPORTS if n!='native_dir_cpl3_iret'})
    assert len(invoke_calls)==6
    # Complete observer helpers make only leaf emission calls and never reserve
    # a stack frame. Their maximum two call return addresses are below 248B.
    observer_rows=[]
    for begin,end in [('emit_setup','emit_capture'),('emit_capture','emit_record'),('emit_record','emit_final'),
                      ('emit_final','emit_trace'),('emit_trace','emit_debug'),('emit_debug','fault64')]:
        rows=selected_instructions(parsed,stdout.decode(),begin,end);ops=stack_operations(rows)
        assert [(op,args) for op,args,*_ in ops]==[('ret','')],(begin,ops)
        leaf_calls=direct_calls(rows,{symbols['emit_trace']})
        observer_rows.append(dict(begin=begin,end=end,stack_operations=ops,calls=leaf_calls))
    # Recompute the new action-loop transport as an actual CFG, including all
    # taken/not-taken branches. There is no transport stage loop. Every join
    # must reproduce the same RSP debt. Original native function
    # graphs remain proved by native_stack.prove above.
    observer_cfg={}
    trace_rows=selected_instructions(parsed,stdout.decode(),'emit_trace','emit_debug')
    trace_cfg=transport_cfg(trace_rows,symbols['emit_trace'],240,{})
    assert len(trace_cfg['returns'])==1 and not trace_cfg['calls']
    assert trace_cfg['maximum_stack_debt']==240 and trace_cfg['back_edges']
    observer_cfg['emit_trace']=trace_cfg
    for begin,end in [('emit_setup','emit_capture'),('emit_capture','emit_record'),
                      ('emit_record','emit_final'),('emit_final','emit_trace')]:
        rows=selected_instructions(parsed,stdout.decode(),begin,end)
        proof=transport_cfg(rows,symbols[begin],232,
            {symbols['emit_trace']:(240,trace_cfg['maximum_stack_debt'])})
        assert len(proof['returns'])==1 and proof['maximum_stack_debt']==240
        observer_cfg[begin]=proof
    debug_rows=selected_instructions(parsed,stdout.decode(),'emit_debug','fault64')
    observer_cfg['emit_debug']=transport_cfg(debug_rows,symbols['emit_debug'],232,{})
    assert len(observer_cfg['emit_debug']['returns'])==1
    assert observer_cfg['emit_debug']['maximum_stack_debt']==232
    invoke_cfg=transport_cfg(inv,symbols['invoke'],232,
        {symbols[n]:(248,native['actual_stack_peak']) for n in ROOTS},
        terminals={symbols['fail64']})
    assert len(invoke_cfg['returns'])==1 and len(invoke_cfg['calls'])==6
    assert all(row['entry_debt']==248 for row in invoke_cfg['calls'])
    callback_cfg=transport_cfg(callback,symbols['capture_callback'],168,
        {symbols['invoke']:(232,invoke_cfg['maximum_stack_debt']),
         symbols['emit_record']:(232,observer_cfg['emit_record']['maximum_stack_debt']),
         symbols['emit_capture']:(232,observer_cfg['emit_capture']['maximum_stack_debt'])},
        terminals={symbols['fail64'],symbols['stopped'],symbols['finish']})
    assert len(callback_cfg['returns'])==1
    assert not callback_cfg['back_edges'], 'unexpected transport continuation loop'
    dispatch_invokes=[row for row in callback_cfg['calls'] if row['target']==symbols['invoke']]
    assert len(dispatch_invokes)==1 and dispatch_invokes[0]['entry_debt']==232
    assert all(row['stack_debt']==224 for row in callback_cfg['terminal_edges']
               if row['address'] in (symbols['stopped'],symbols['finish']))
    finish_rows=selected_instructions(parsed,stdout.decode(),'stopped','invoke')
    finish_calls={symbols[name]:(232,observer_cfg[name]['maximum_stack_debt'])
                  for name in ('emit_final','emit_debug')}
    finish_cfg={name:transport_cfg(finish_rows,symbols[name],224,finish_calls)
                for name in ('stopped','finish')}
    assert all(not row['returns'] and row['halts'] and row['maximum_stack_debt']==240
               for row in finish_cfg.values())
    fail_rows=selected_instructions(parsed,stdout.decode(),'fail64','__native_text_start')
    fail_cfg=transport_cfg(fail_rows,symbols['fail64'],0,{})
    assert not fail_cfg['returns'] and not fail_cfg['calls'] and fail_cfg['halts']
    assert fail_cfg['maximum_stack_debt']==0 and fail_cfg['back_edges']
    transport=dict(callback=callback_cfg,invoke=invoke_cfg,observers=observer_cfg,
        finish=finish_cfg,failure=fail_cfg,transport_stage_loop_absent=True,
        one_dispatch_invoke_proved=True,
        original_native_analyzer_and_capacity_policy_unchanged=True)
    assert symbols['stack_top']-symbols['stack']==262144 and symbols['stack']==0x220000
    assert symbols['capture_descriptor']%16==symbols['stack_top']%16==0
    assert not symbols['stack']<=symbols['capture_descriptor']<symbols['stack_top']
    initial=initial_iret_proof(parsed,instructions,graph,built)
    assert initial['actual_initial_path_peak']<=native['actual_stack_peak']
    assert native['required_with_margin']<=262144
    required=168+56+16+8
    assert required==248==built['binding']['native_root_entry_debt']
    result=dict(schema='heptakernel.directory-whole-call-dispatch-v1-cpl3-stack.v1',status='PASS',
        source=identity(__file__),graph_report=identity(graph_path),link_report=identity(link_path),
        sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()},
        objdump=identity(saved),decoder_source=identity(decoder) if decoder else None,new_decoder_invocations=0 if decoder else 1,
        decoder_invocation_count_scope='direct final-ELF decoder only; retained entry validators may run objdump',
        nested_validator_decoder_invocations_instrumented=False,
        native=native,capture=capture,capture_symbol_aliases=aliases,
        initial_iret=initial,initial_nonreturning_entry_explicitly_proved=True,
        complete_capture_lock=identity(capture_stack.CAPTURE_LOCK),capture_object=actual['object'],
        capture_text_sha256=build.sha(code),callback_stack_operations=cbops,invoke_stack_operations=ivops,
        callback_calls=calls,invoke_calls=invoke_calls,observer_helpers=observer_rows,
        transport_cfg=transport,single_dispatch_stack_proved=True,
        capture_entry_debt=168,callback_saved_words_and_alignment_bytes=56,invoke_call_and_local_bytes=16,
        native_call_return_bytes=8,native_root_entry_debt=248,stack_bytes=262144,
        unknown_stack_changes=False,indirect_capture_admitted_only_by_exact_terminal_lock=True,
        general_indirect_call_admission=False,arbitrary_interrupt_or_fault_stack_claimed=False,
        compiler_invocations=0,native_entries=0,guest_executions=0)
    write(output/'report.json',result);return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('graph-report','link-report','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--decoder',type=Path)
    a=p.parse_args();r=prove(a.graph_report,a.link_report,a.output,a.decoder)
    print(json.dumps(dict(status=r['status'],native_chain=r['native']['native_chain_bytes'],
        actual_stack_peak=r['native']['actual_stack_peak'],required_with_margin=r['native']['required_with_margin'])))
