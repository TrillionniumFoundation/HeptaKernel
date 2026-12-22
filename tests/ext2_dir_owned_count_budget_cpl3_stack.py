#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""File-only native CFG plus concrete Capture/callback transport stack proof."""
from __future__ import annotations
import argparse,json,re,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('CPL3 stack proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_owned_count_budget_cpl3_build as build
import ext2_dir_fd_owner_guest_stack as native_stack
import check_disk_init_syscall_exit_stack as capture_stack
identity,write=build.identity,build.write_json
ROOTS=('native_ext2_snapshot','native_ext2_dir_fd_init','native_ext2_dir_fd_open','native_ext2_dir_fd_dispatch',
       'native_ext2_dir_owned_count_budget_begin','native_ext2_dir_owned_count_budget_copy',
       'native_ext2_dir_owned_probe','native_ext2_dir_owned_replay','native_disk_init_syscall_start')


def source_paths():
    return sorted(set(build.source_paths())|{Path(__file__).resolve(),Path(native_stack.__file__).resolve(),
        Path(capture_stack.__file__).resolve(),capture_stack.POLICY,capture_stack.CAPTURE_LOCK,capture_stack.CAPTURE_OVERLAY})


def selected_instructions(parsed,stdout,begin,end):
    symbols=parsed['symbols'];lo=symbols[begin]['value'];hi=symbols[end]['value']
    return native_stack.saved_decode(stdout,build.block.section_bytes_at(parsed,lo,hi-lo),lo)


def stack_operations(instructions):
    rows=[]
    for instruction in instructions.values():
        op,args=instruction.operation,capture_stack.compact(instruction.operands)
        if op in ('push','pushf','pop','leave','ret') or (args.split(',')[0] in ('rsp','esp','sp') and op not in ('cmp','test')):
            rows.append((op,args,instruction.address,instruction.raw.hex()))
    return rows



def initial_iret_proof(parsed,instructions,graph,built):
    """Closed straight-line wrapper/body proof; failure branches end in UD2.

    The internal body never returns: its accepted path pushes the five words
    consumed by IRETQ. The compiler wrapper's ordinary epilogue is retained and
    byte-bound but is unreachable from that body.
    """
    row=graph['objects']['iret']
    original=build.common.elf(Path(row['object']['path']).read_bytes())
    code=original['sections']['.text']['data'];export='native_dir_cpl3_iret'
    loaded=built['binding']['native']['iret']
    lo,hi=loaded['text_start'],loaded['text_start']+loaded['text_bytes']
    assert len(code)==355 and build.sha(code)==loaded['text_sha256']
    assert build.block.section_bytes_at(parsed,lo,len(code))==code and not loaded['relocations']
    assert Path(row['source']['path']).read_bytes()==(ROOT/'src/x86_iret_user.hepta').read_bytes()
    assert identity(ROOT/'src/x86_iret_user.hepta')['sha256']=='4d315a5bba878ce810df55755387ac80b7a0a29a2ba71ce50394f81b33ac992c'
    rows=[i for at,i in sorted(instructions.items()) if lo<=at<hi]
    assert len(rows)==87 and b''.join(i.raw for i in rows)==code
    at={i.address:i for i in rows};wrapper=parsed['symbols'][export]['value']
    calls=[i for i in rows if i.operation=='call']
    assert len(calls)==1 and calls[0].raw[0]==0xe8 and len(calls[0].raw)==5
    call=calls[0];target=call.following+struct.unpack('<i',call.raw[1:])[0]
    assert target==lo and lo<wrapper<call.address<hi
    body=[i for i in rows if i.address<wrapper];wrap=[i for i in rows if i.address>=wrapper]
    compact=capture_stack.compact
    assert [(i.operation,compact(i.operands)) for i in body[:3]]==[
        ('push','rbp'),('mov','rbp,rsp'),('sub','rsp,0x2a0')]
    assert [(i.operation,compact(i.operands)) for i in wrap[:3]]==[
        ('push','rbp'),('mov','rbp,rsp'),('sub','rsp,0x90')]
    assert [(i.operation,compact(i.operands)) for i in wrap[-4:]]==[
        ('call',compact(call.operands)),('xor','eax,eax'),('leave',''),('ret','')]
    assert call==wrap[-4]
    guards=[]
    for i in body:
        if i.operation.startswith('j'):
            assert i.operation in ('je','jne') and len(i.raw)==2
            fall=at[i.following]
            destination=i.following+int.from_bytes(i.raw[1:],'little',signed=True)
            assert fall.operation=='ud2' and fall.raw==b'\x0f\x0b' and destination==fall.following
            guards.append(dict(branch=i.address,condition=i.operation,refusal=fall.address,accepted=destination))
    assert len(guards)==10
    allowed={'push','mov','sub','test','jne','shr','je','cmp','and','iretq','ud2'}
    assert all(i.operation in allowed for i in body)
    assert [(i.operation,compact(i.operands)) for i in body[-2:]]==[('iretq',''),('ud2','')]
    assert body[-2].raw==b'\x48\xcf' and body[-1].raw==b'\x0f\x0b'
    assert sum(i.operation=='iretq' for i in body)==1 and not any(i.operation in ('call','ret','leave') for i in body)
    assert [(i.operation,compact(i.operands)) for i in body if i.operation=='push']==[('push','rbp')]+[('push','rax')]*5
    events=[];peak=0
    def walk(sequence,debt,expected_end,allow_call):
        nonlocal peak
        bp=None;calls_seen=0
        for i in sequence:
            op,args=i.operation,compact(i.operands);before=debt
            if op=='push':debt+=8
            elif op=='mov' and args=='rbp,rsp':bp=debt
            elif op=='sub' and args.startswith('rsp,'):
                debt+=int(args.split(',')[1],16)
            elif op=='call':
                assert allow_call and i.address==call.address
                calls_seen+=1;debt+=8
            elif op in ('leave','ret'):
                raise AssertionError('unreachable wrapper epilogue entered proof')
            elif args.split(',')[0] in ('rsp','esp','sp','rbp','ebp','bp') and op not in ('cmp','test'):
                raise AssertionError(('unknown IRET stack assignment',i.address,op,args))
            if debt!=before:events.append(dict(address=i.address,operation=op,operands=args,before=before,after=debt))
            peak=max(peak,debt)
            # Direct RBP/RSP memory references must remain in this reserved frame.
            for expression in re.findall(r'\[([^\]]+)\]',args):
                if not re.search(r'\b(?:rsp|rbp)\b',expression):continue
                m=re.fullmatch(r'(rsp|rbp)(?:([+-])(0x[0-9a-f]+))?',expression)
                assert m is not None
                base=debt if m[1]=='rsp' else bp;assert base is not None
                displacement=int(m[3],16)*(1 if m[2]=='+' else -1) if m[2] else 0
                deepest=base-displacement
                assert 0<=deepest<=debt,('IRET frame reference outside reservation',i.address,deepest,debt)
        assert debt==expected_end
        return calls_seen
    assert walk(wrap[:-3],8,168,True)==1
    assert walk(body,168,888,False)==0
    assert peak==888
    site=built['binding']['call_sites']['initial_iret']
    assert site['entry']==wrapper and site['return_site']==site['call_site']+5
    fixture_call=build.block.section_bytes_at(parsed,site['call_site'],5)
    assert fixture_call[0]==0xe8 and site['return_site']+struct.unpack('<i',fixture_call[1:])[0]==wrapper
    arguments=bytes.fromhex('bf00000040 be43000000 ba02020000 b9f02f0040 41b83b000000')
    assert build.block.section_bytes_at(parsed,site['call_site']-len(arguments),len(arguments))==arguments
    assert build.block.section_bytes_at(parsed,site['return_site'],2)==b'\x0f\x0b'
    return dict(status='PASS',object=row['object'],linked_object=row['linked_object'],source=identity(ROOT/'src/x86_iret_user.hepta'),
        compiler=row['compiler'],text_start=lo,text_bytes=len(code),text_sha256=build.sha(code),decoded_instructions=len(rows),
        fixture_call=site,fixture_argument_bytes=arguments.hex(),initial_fixture_call_bytes=8,
        wrapper_saved_rbp_bytes=8,wrapper_local_bytes=144,internal_call_bytes=8,
        body_saved_rbp_bytes=8,body_local_bytes=672,iret_frame_bytes=40,
        actual_initial_path_peak=888,guards=guards,stack_events=events,
        body_has_no_normal_return=True,wrapper_epilogue_unreachable_after_body=True,
        accepted_termination='iretq',refused_termination='ud2',complete_text_bound=True,
        guest_executions=0,native_entries=0,compiler_invocations=0)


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
    assert len(invoke_calls)==10
    # Complete observer helpers make only leaf emission calls and never reserve
    # a stack frame. Their maximum two call return addresses are below 248B.
    observer_rows=[]
    for begin,end in [('emit_setup','emit_capture'),('emit_capture','emit_record'),('emit_record','emit_final'),
                      ('emit_final','emit_trace'),('emit_trace','emit_debug'),('emit_debug','fault64')]:
        rows=selected_instructions(parsed,stdout.decode(),begin,end);ops=stack_operations(rows)
        assert [(op,args) for op,args,*_ in ops]==[('ret','')],(begin,ops)
        leaf_calls=direct_calls(rows,{symbols['emit_trace']})
        observer_rows.append(dict(begin=begin,end=end,stack_operations=ops,calls=leaf_calls))
    assert symbols['stack_top']-symbols['stack']==262144 and symbols['stack']==0x220000
    assert symbols['capture_descriptor']%16==symbols['stack_top']%16==0
    assert not symbols['stack']<=symbols['capture_descriptor']<symbols['stack_top']
    initial=initial_iret_proof(parsed,instructions,graph,built)
    assert initial['actual_initial_path_peak']<=native['actual_stack_peak']
    assert native['required_with_margin']<=262144
    required=168+56+16+8
    assert required==248==built['binding']['native_root_entry_debt']
    result=dict(schema='heptakernel.directory-count-budget-cpl3-stack.v1',status='PASS',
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
