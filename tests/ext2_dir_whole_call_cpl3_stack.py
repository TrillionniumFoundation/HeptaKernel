#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""File-only native CFG plus concrete Capture/callback transport stack proof."""
from __future__ import annotations
import argparse,json,re,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('CPL3 stack proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_whole_call_cpl3_build as build
import ext2_dir_fd_owner_guest_stack as native_stack
import check_disk_init_syscall_exit_stack as capture_stack
identity,write=build.identity,build.write_json
ROOTS=('native_ext2_snapshot','native_ext2_dir_fd_init','native_ext2_dir_fd_open','native_ext2_dir_fd_dispatch',
       'native_ext2_dir_whole_call_begin','native_ext2_dir_whole_call_copy',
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




# This proves only the new fixture transport. The original native analyzer,
# Capture decoder and four policy constants below are used without alteration.
JCC = {'jo':0, 'jno':1, 'jb':2, 'jae':3, 'je':4, 'jne':5,
       'jbe':6, 'ja':7, 'js':8, 'jns':9, 'jp':10, 'jnp':11,
       'jl':12, 'jge':13, 'jle':14, 'jg':15}


def transport_target(instruction):
    """Bind each supported direct branch/call to both its bytes and decoder."""
    op,raw=instruction.operation,instruction.raw
    if op=='call':
        assert len(raw)==5 and raw[0]==0xe8
        displacement=int.from_bytes(raw[1:],'little',signed=True)
    elif op=='jmp':
        assert (len(raw),raw[0]) in ((2,0xeb),(5,0xe9))
        displacement=int.from_bytes(raw[1:],'little',signed=True)
    elif op=='loop':
        assert len(raw)==2 and raw[0]==0xe2
        displacement=int.from_bytes(raw[1:],'little',signed=True)
    else:
        assert op in JCC
        if len(raw)==2:
            assert raw[0]==0x70+JCC[op]
            displacement=int.from_bytes(raw[1:],'little',signed=True)
        else:
            assert len(raw)==6 and raw[:2]==bytes((0x0f,0x80+JCC[op]))
            displacement=int.from_bytes(raw[2:],'little',signed=True)
    target=instruction.following+displacement
    match=re.fullmatch(r'((?:0x)?[0-9a-f]+)(?:\s+<[^>]*>)?',instruction.operands)
    assert match and int(match[1],16)==target,'transport branch decoder/byte disagreement'
    return target


def transport_cfg(instructions,start,entry_debt,allowed_calls,terminals=()):
    """Check all reachable edges, balanced joins and every native call debt.

    Every repeated loop visit must have identical debt. Calls have explicitly
    supplied, separately proved summaries: (entry debt, transitive peak). The
    helper admits no recursive/indirect call and no dynamic stack assignment.
    A terminal is a separately checked nonreturning fail/finish path.
    """
    assert start in instructions and type(entry_debt) is int
    terminal_set=set(terminals);states={};todo=[(start,entry_debt)]
    edges=[];calls=[];returns=[];escapes=[];halts=[];peak=entry_debt
    stack_neutral={'mov','movabs','lea','cmp','test','inc','dec','rdmsr',
                   'shl','shr','or','xor','and','add','sub','cld','cli','out','lods'}
    while todo:
        address,debt=todo.pop()
        if address in terminal_set:
            escapes.append(dict(address=address,stack_debt=debt));continue
        assert address in instructions,('transport edge leaves bound text',hex(address))
        if address in states:
            assert states[address]==debt,('transport loop/join grows stack',hex(address),states[address],debt)
            continue
        states[address]=debt
        i=instructions[address];op,args=i.operation,capture_stack.compact(i.operands)
        following=[i.following]
        if op=='call':
            target=transport_target(i)
            assert target in allowed_calls,('unproved transport call',hex(i.address),hex(target))
            expected,child_peak=allowed_calls[target]
            assert debt+8==expected,('transport call debt',hex(i.address),debt+8,expected)
            peak=max(peak,child_peak)
            calls.append(dict(address=i.address,target=target,entry_debt=debt+8,transitive_peak=child_peak))
        elif op in JCC or op in ('jmp','loop'):
            target=transport_target(i)
            following=[target] if op=='jmp' else [target,i.following]
        elif op=='push':
            native_stack.push_pop_register(i,True);debt+=8
        elif op=='pushf':
            assert i.raw==b'\x9c';debt+=8
        elif op=='pop':
            native_stack.push_pop_register(i,False);debt-=8
        elif op in ('add','sub') and args.startswith('rsp,'):
            amount=native_stack.immediate(args)
            wanted=bytes.fromhex('4883ec' if op=='sub' else '4883c4')+bytes((amount,))
            assert amount==8 and i.raw==wanted,'unexpected transport stack adjustment'
            debt+=amount if op=='sub' else -amount
        elif op=='ret':
            assert i.raw==b'\xc3' and debt==entry_debt,'unbalanced transport return'
            returns.append(i.address);following=[]
        elif op=='hlt':
            assert i.raw==b'\xf4';halts.append(i.address)
        elif op in ('rep','repz'):
            # Exact string instructions have no implicit or explicit RSP effect.
            assert (op,i.raw) in {('rep',b'\xf3\x48\xa5'),('rep',b'\xf3\x48\xab'),
                                 ('repz',b'\xf3\x48\xaf')},('unmodeled transport string operation',op,args)
        else:
            assert op in stack_neutral,('unmodeled transport instruction',op,args)
            assert args.split(',')[0] not in native_stack.SP_NAMES or op in ('cmp','test'),(
                'unmodeled transport stack assignment',hex(i.address),op,args)
        # The observer uses absolute/RIP-relative storage; no explicit frame
        # operand may hide a memory write into the captured/native stack.
        assert not any(re.search(r'\b(?:rsp|esp|sp)\b',expression)
                       for expression in re.findall(r'\[([^\]]+)\]',args)),(
                           'unmodeled explicit transport stack access',hex(i.address),args)
        assert entry_debt<=debt<=262144,('transport stack extent',hex(i.address),debt)
        peak=max(peak,debt)
        for destination in following:
            edges.append(dict(source=i.address,target=destination,stack_debt=debt))
            todo.append((destination,debt))
    backward=[edge for edge in edges if edge['target']<=edge['source'] and edge['target'] in states]
    return dict(start=start,entry_debt=entry_debt,maximum_stack_debt=peak,
        reachable_instructions=len(states),states=[dict(address=a,stack_debt=states[a]) for a in sorted(states)],
        calls=calls,returns=returns,terminal_edges=escapes,halts=halts,back_edges=backward,
        all_cfg_joins_have_equal_stack_debt=True,unknown_stack_changes=False)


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
    # Recompute the new action-loop transport as an actual CFG, including all
    # taken/not-taken branches. A back edge cannot reserve another frame because
    # every join must reproduce the same RSP debt. Original native function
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
    assert len(invoke_cfg['returns'])==1 and len(invoke_cfg['calls'])==10
    assert all(row['entry_debt']==248 for row in invoke_cfg['calls'])
    callback_cfg=transport_cfg(callback,symbols['capture_callback'],168,
        {symbols['invoke']:(232,invoke_cfg['maximum_stack_debt']),
         symbols['emit_record']:(232,observer_cfg['emit_record']['maximum_stack_debt']),
         symbols['emit_capture']:(232,observer_cfg['emit_capture']['maximum_stack_debt'])},
        terminals={symbols['fail64'],symbols['stopped'],symbols['finish']})
    assert len(callback_cfg['returns'])==1
    batch_edges=[row for row in callback_cfg['back_edges'] if row['target']==symbols['next_batch']]
    assert len(batch_edges)==1 and batch_edges[0]['stack_debt']==224
    assert next(row['stack_debt'] for row in callback_cfg['states']
                if row['address']==symbols['next_batch'])==224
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
        finish=finish_cfg,failure=fail_cfg,whole_call_back_edge=batch_edges[0],
        whole_call_iterations_do_not_accumulate_stack=True,
        original_native_analyzer_and_capacity_policy_unchanged=True)
    assert symbols['stack_top']-symbols['stack']==262144 and symbols['stack']==0x220000
    assert symbols['capture_descriptor']%16==symbols['stack_top']%16==0
    assert not symbols['stack']<=symbols['capture_descriptor']<symbols['stack_top']
    initial=initial_iret_proof(parsed,instructions,graph,built)
    assert initial['actual_initial_path_peak']<=native['actual_stack_peak']
    assert native['required_with_margin']<=262144
    required=168+56+16+8
    assert required==248==built['binding']['native_root_entry_debt']
    result=dict(schema='heptakernel.directory-whole-call-cpl3-stack.v1',status='PASS',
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
        transport_cfg=transport,whole_call_loop_stack_proved=True,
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
