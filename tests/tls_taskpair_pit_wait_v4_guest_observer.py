#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent actual wait4/retained-current TLS IRQ record and CPU replay."""
from __future__ import annotations
import argparse,json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
if not __debug__:raise SystemExit('Assertions required')
import tls_taskpair_pit_v3_guest_observer as base
import default_task_tls_authority_pit_v3_oracle as authority
import tls_taskpair_transfer_pit_v3_oracle as transfer
prior=base.prior
words,q,put,sha=base.words,base.q,base.put,base.sha
get_root,set_root=base.get_root,base.set_root
MASK,COUNT,ROW,HEADER,ALLOCATION=base.MASK,base.COUNT,base.ROW,base.HEADER,base.ALLOCATION
BEFORE,AFTER,RAW_BEFORE,RAW_AFTER=base.BEFORE,base.AFTER,base.RAW_BEFORE,base.RAW_AFTER
RESTORED,OBSERVED,AFTER_WITNESS,RETURN_FRAME=base.RESTORED,base.OBSERVED,base.AFTER_WITNESS,base.RETURN_FRAME
PROBE,PROBE_BYTES=base.PROBE,base.PROBE_BYTES
UC,US,UD,UF,UG=base.UC,base.US,base.UD,base.UF,base.UG
CONTROLS={'schedule-control':'PIT_STAY_SKIP_SCHEDULE','pending-transfer-control':'PIT_STAY_OBSERVE_CONTROL'}

def cases(slot):
    result=base.cases(slot)
    if slot==0:result[-1]=(61,MASK,UD+256,UF+512,UG+512,0)
    return result

def warmup_frame(symbols,case):
    frame=bytearray(prior.common.frame_for(symbols,case))
    if case[0]==61:
        put(frame,40,0)
        put(frame,88,0)
    return bytes(frame)

def decode(raw,image):
    raw=bytes(raw);rounds=image['defines'].get('PIT_ROUNDS',8);size=image['subject_bytes']
    assert type(rounds) is int and 2<=rounds<=32
    expected=HEADER+COUNT*ROW+24576+4096+40960+8192+2*size+64+(rounds+1)*ROW+8192+16384
    assert len(raw)==expected,('whole guest extent',len(raw),expected)
    assert raw[:HEADER]==b'HTLWARM4'+words(4,16,ROW,ALLOCATION,1408,3584,1280,size,24576,40960,4096,8192,UC,7,16,8)
    at=HEADER
    def take(length):
        nonlocal at
        value=raw[at:at+length];assert len(value)==length;at+=length;return value
    value=dict(warmup=[take(ROW) for _ in range(COUNT)],boot=take(24576),config=take(4096),
        tables=take(40960),users=[take(4096),take(4096)],subject_before=take(size),subject_after=take(size),
        pit_header=take(64),irq=[take(ROW) for _ in range(rounds+1)],stacks=take(8192),tls=take(16384))
    assert at==len(raw)
    value.update(snapshot_bytes=len(raw),snapshot_sha256=sha(raw),rounds=rounds)
    return value

def warmup_model(record, symbols):
    """Replay all sixteen actual SYSCALL records, including getpid's return."""
    s, cfg, boot = symbols, record['config'], record['boot']
    assert cfg == prior.configuration(s), 'entire protected configuration page'
    initial = prior.initial_allocation(s)
    current = prior.initialize_model(initial, s)
    assert boot[BEFORE:AFTER] == initial and boot[AFTER:RAW_BEFORE] == current
    assert q(boot, 0, 6) == [0] * 6 and 32 <= q(boot, 48)[0] <= 52
    prior.check_hardware(boot[128:256], s, (0, 0), 0, boot=True)
    prior.check_hardware(boot[256:384], s, (0, s['gs_descriptor']), 0, boot=True)
    assert q(boot, 384, 3) == [0x0030000800000000, 0x47700, prior.HIGH + s['native_syscall_capture']]
    assert boot[56:128] == bytes(72) and boot[408:512] == bytes(104)
    assert boot[RAW_BEFORE:] == bytes(24576 - RAW_BEFORE)
    sets = switches = 0
    rows = []
    for index, (slot, ordinal) in enumerate(prior.ORDER):
        case, row = cases(slot)[ordinal], record['warmup'][index]
        assert row[BEFORE:AFTER] == current, ('warmup complete roots before', index)
        expected = bytearray(current)
        a, owner = get_root(expected, s, 'authority'), get_root(expected, s, f'owner{slot}')
        assert q(a, 24)[0] == slot and q(a, 16)[0] == index + 1
        hardware = row[128:256]
        prior.check_hardware(hardware, s, tuple(q(owner, 336, 2)), slot)
        frame = warmup_frame(s, case)
        assert row[RAW_BEFORE:RAW_AFTER] == frame, ('warmup all raw frame bytes', index)
        target = slot ^ 1 if case[0] in (24, 61) else slot
        header = [index, slot, target, s['syscall_top'] - 160, s['syscall_top'] - 224,
                  *case[:3], 0, 0, 0, 0, 0, 0, 0, 0]
        witness = prior.default_witness(hardware, owner, cfg, s)
        set_root(expected, s, 'authority_witness', witness)
        status, after = authority.authority_prediction('capture', (frame, witness, a))
        assert status == 0
        set_root(expected, s, 'authority', after[2])
        if case[0] in (24, 61):
            set_root(expected, s, 'transfer_witness', prior.transfer_witness(hardware, after[2], s))
            prior.transfer_call('observe', expected, s, slot)
            assert row[OBSERVED:AFTER_WITNESS] == get_root(expected, s, 'transfer_state')
        else:
            assert row[OBSERVED:AFTER_WITNESS] == bytes(3584)
        status, after = authority.authority_prediction('dispatch', (get_root(expected, s, 'authority'), bytes(4096)))
        assert status == 0 and after[1] == bytes(4096)
        set_root(expected, s, 'authority', after[0])
        raw_after = frame
        if case[0] in (24, 61):
            switches += 1
            prior.restore_model(expected, s, slot, hardware)
            state = get_root(expected, s, 'transfer_state')
            assert row[RESTORED:OBSERVED] == state and q(state, 16)[0] == 6 and q(state, 56)[0] == 1
            incoming = get_root(expected, s, f'owner{target}')
            bases = tuple(q(incoming, 336, 2))
            prior.check_hardware(row[256:384], s, bases, slot)
            prior.check_hardware(row[384:512], s, bases, target)
            witness = prior.transfer_witness(row[384:512], get_root(expected, s, 'authority'), s)
            assert row[AFTER_WITNESS:RETURN_FRAME] == witness
            set_root(expected, s, 'transfer_witness', witness)
            prior.transfer_call('activate', expected, s, slot)
        elif case[0] == 158:
            sets += 1
            set_root(expected, s, 'binding_buffer', owner[:64])
            observed = [*q(hardware, 0, 2), s['gs_descriptor'], 0, 0]
            status, finished, following, applied = prior.common.frame_prediction(frame, owner[:64], owner, observed)
            assert status == 0 and applied and following[2:] == [s['gs_descriptor'], 0, 0]
            raw_after = finished[0]
            set_root(expected, s, 'binding_buffer', finished[1])
            set_root(expected, s, f'owner{slot}', finished[2])
            status, done = authority.authority_prediction('legacy_finish', (raw_after, get_root(expected, s, 'authority')), bridge=0)
            assert status == 0
            set_root(expected, s, 'authority', done[1])
            prior.check_hardware(row[256:384], s, tuple(following[:2]), slot)
            prior.check_hardware(row[384:512], s, tuple(following[:2]), slot)
        else:
            assert index == 15 and slot == 1 and case[0] == 39 and case[5] == 22
            assert q(get_root(expected, s, 'authority'), 320 + slot * 160 + 112)[0] == 22
            prior.check_hardware(row[256:384], s, tuple(q(owner, 336, 2)), slot)
            prior.check_hardware(row[384:512], s, tuple(q(owner, 336, 2)), slot)
        if case[0] not in (24, 61):
            assert row[RESTORED:OBSERVED] == bytes(3584)
            assert row[AFTER_WITNESS:RETURN_FRAME] == bytes(128)
        selected, unchanged = authority.authority_prediction('selected_frame', (
            get_root(expected, s, 'authority'), get_root(expected, s, 'transfer_state')))
        assert unchanged == (get_root(expected, s, 'authority'), get_root(expected, s, 'transfer_state'))
        assert selected == s['authority'] + 320 + target * 160
        header[15] = selected
        assert q(row, 0, 16) == header, ('warmup complete header and statuses', index)
        assert row[RAW_AFTER:RESTORED] == raw_after
        assert row[RETURN_FRAME:PROBE] == get_root(expected, s, 'authority')[320 + target * 160:480 + target * 160]
        assert row[AFTER:RAW_BEFORE] == expected, ('warmup complete roots after', index)
        assert row[PROBE:] == bytes(ROW - PROBE)
        for task in (0, 1):
            item = get_root(expected, s, f'owner{task}')
            assert q(item, 8, 4) == [11 if task == 0 else 22, 101 if task == 0 else 202, 0, 301 if task == 0 else 402]
            assert q(item, 40)[0] == q(item, 320)[0]
        rows.append(dict(index=index, slot=slot, number=case[0], selected=target,
                         complete_before_sha256=sha(current), complete_after_sha256=sha(expected)))
        current = bytes(expected)
    assert sets == 8 and switches == 7
    assert q(get_root(current, s, 'authority'), 232)[0] == 3
    assert q(get_root(current, s, 'authority'), 296)[0] == 1
    assert [q(get_root(current, s, f'owner{i}'), 40)[0] for i in (0, 1)] == [4, 4]
    assert q(get_root(current, s, 'authority'), 16, 2) == [17, 1]
    state = get_root(current, s, 'transfer_state')
    assert q(state, 16, 3) == [1, 8, 1] and q(state, 64)[0] == 16
    return current, dict(captured_syscalls=16, syscall_terminal_returns=16,
        applied_sets=8, cooperative_cr3_switches=7, cooperative_yields=6, actual_blocking_wait4=1, typed_restore_calls=7,
        applied_restore_receipts=14, generation_advances=8, final_getpid_value=22,
        root_before_after_bytes=2 * ALLOCATION * 17, all_16_rows_compared=True,
        complete_boot_record_bytes=24576, physical_address_bits=q(boot, 48)[0], rows=rows)


def initial_user_observations(symbols):
    users,stacks=base.initial_user_observations(symbols)
    # The actual parent wait remains pending; its first seven returns are exact.
    users[0][512:896]=b''.join(words(*case) for case in cases(0))
    assert q(users[0])[0]==7 and q(users[1])[0]==8
    return users,stacks


def _check(raw,trace,image,control=None):
    s,defines=image['symbols'],image['defines']
    assert all(type(v) is int for v in s.values())
    record=decode(raw,image);rounds=record['rounds'];flags=defines.get('PIT_FLAGS',0x202)
    assert type(flags) is int and flags&0x202==0x202 and not flags&~0xed7
    subject=base.subject_bytes(image)
    assert record['subject_before']==record['subject_after']==subject
    tables=prior.page_table_proof(record['tables'],s)
    for slot in (0,1):
        at=prior.TABLES.index(f'user_pt{slot}')*4096
        assert q(record['tables'],at)[0]&0x60==0x20
        for leaf in (2,4):assert q(record['tables'],at+leaf*8)[0]&0x60==0x60
        for leaf in (5,6):assert q(record['tables'],at+leaf*8)[0]&0x60==0x20
    assert record['tls']==base.tls_pages()
    current,warmup=warmup_model(record,s)
    users,stacks=initial_user_observations(s)
    live_frame=base.enter_probe(users,stacks,s,1,tuple(v+1 for v in base.CANARIES[:14]),US+4096-13,flags)
    count=1 if control else rounds+1
    events=base.cpu_events(trace,s)
    actual=re.findall(r'^Servicing hardware INT=0x20\s*$',trace,re.M)
    assert len(events)==len(actual)==count,('complete actual hardware IRQ history',len(events),len(actual),count)
    frozen_owners=tuple(get_root(current,s,f'owner{i}') for i in (0,1))
    frozen_transfer=get_root(current,s,'transfer_state')
    blocked_frame=get_root(current,s,'authority')[320:480]
    calls=dict(capture=0,observe=0,schedule=0,restore=0,activate=0,selected=0,collector=0,cr3_switch=0)
    error=0;rows=[]
    for index,(row,event) in enumerate(zip(record['irq'][:count],events,strict=True)):
        a=get_root(current,s,'authority');owner=get_root(current,s,'owner1');bases=tuple(q(owner,336,2))
        assert q(a,24)[0]==1 and q(a,16)[0]==17+index
        assert q(a,232)[0]==3 and q(a,296)[0]==1
        assert a[320:480]==blocked_frame,'blocked parent frame lifetime'
        base.check_cpu(event,live_frame,s,1,bases,index)
        expected=bytearray(ROW);expected[BEFORE:AFTER]=current
        expected[RAW_BEFORE:RAW_AFTER]=expected[RAW_AFTER:RESTORED]=live_frame
        hardware=base.check_collector(row[128:256],s,1,bases)
        expected[128:256]=row[128:256];calls['collector']+=1
        assert q(hardware,16)[0]==event['cr3'] and q(hardware,40)[0]==event['tr'][0]
        expected[PROBE:PROBE+PROBE_BYTES]=users[1][3000:3152]
        assert q(users[1],3144)[0]==1
        put(users[1],3144,0)
        out=bytearray(current)
        header=[index,1,1,s['irq_top']-160,s['irq_top']-168,0,0,0,0,0,0,0,1,0,0,0]
        terminal=index==rounds
        if not terminal:
            witness=hardware+owner+record['config'][256:384]
            assert len(witness)==1520 and authority.interrupt_hardware_valid(live_frame,witness,a)
            set_root(out,s,'authority_witness',witness)
            status,after=authority.authority_prediction('pit_capture',(live_frame,witness,a))
            assert status==0 and after[:2]==(live_frame,witness)
            set_root(out,s,'authority',after[2]);calls['capture']+=1
            if control=='pending-transfer-control':
                witness=base.irq_transfer_witness(hardware,after[2])
                set_root(out,s,'transfer_witness',witness)
                status=base.transfer_call('observe_irq',out,s,1)
                assert status==0;calls['observe']+=1
                expected[OBSERVED:AFTER_WITNESS]=get_root(out,s,'transfer_state')
            if control!='schedule-control':
                selected,after=authority.authority_prediction('pit_schedule',(get_root(out,s,'authority'),))
                assert selected==1
                set_root(out,s,'authority',after[0]);calls['schedule']+=1
                header[7]=selected
        selected,unchanged=authority.authority_prediction('selected_frame',(
            get_root(out,s,'authority'),get_root(out,s,'transfer_state')))
        assert unchanged==(get_root(out,s,'authority'),get_root(out,s,'transfer_state'))
        calls['selected']+=1;header[11]=selected
        if control:
            assert selected==(-11&MASK);error=selected
        else:
            assert selected==s['authority']+480
            frame=get_root(out,s,'authority')[480:640]
            assert frame==live_frame,'retained selected frame preserves every interrupted register'
            expected[RETURN_FRAME:PROBE]=frame
        expected[:128]=words(*header);expected[AFTER:RAW_BEFORE]=out
        assert row==expected,('every actual IRQ record byte',index,next((i for i,(a,b) in enumerate(zip(row,expected)) if a!=b),None))
        assert tuple(get_root(out,s,f'owner{i}') for i in (0,1))==frozen_owners
        if control!='pending-transfer-control':assert get_root(out,s,'transfer_state')==frozen_transfer
        assert get_root(out,s,'authority')[320:480]==blocked_frame
        rows.append(dict(index=index,slot=1,selected_frame=selected,serial=q(get_root(out,s,'authority'),16)[0],
            record_sha256=sha(row),before_sha256=sha(current),after_sha256=sha(out)))
        current=bytes(out)
        if error:break
        if not terminal:
            assert tuple(q(frame,0,14))==tuple(v+1 for v in base.CANARIES[:14])
            live_frame=base.enter_probe(users,stacks,s,1,tuple(q(frame,0,14)),q(frame,144)[0],q(frame,136)[0])
    assert all(row==bytes(ROW) for row in record['irq'][count:])
    assert record['pit_header']==b'HTLWIRQ4'+words(rounds,0 if control else 1,0 if control else rounds,error,1,s['pml41'],0)
    assert record['users']==[bytes(v) for v in users]
    assert record['stacks']==stacks
    assert q(users[0])[0]==7 and q(users[1])[0]==8
    assert not users[0][2992:3152].strip(b'\0'),'blocked parent never reached IRQ probe'
    assert calls['restore']==calls['activate']==calls['cr3_switch']==0
    if not control:assert calls['capture']==calls['schedule']==rounds and calls['selected']==calls['collector']==rounds+1
    return dict(status='PASS',rounds=rounds,control=control,expected_failure_code=error,
        actual_hardware_irqs=count,selected_task_transfers=0,retained_task_returns=0 if control else rounds,
        native_irq_calls=calls,actual_pic_acknowledgements=count,warmup=warmup,
        completed_user_syscalls=15,completed_user_syscalls_per_task=[7,8],parent_wait4_pending=True,
        blocked_parent_saved_frame_unchanged=True,blocked_parent_never_resumed=True,
        nonzero_child_tls_preserved=True,all_retained_owner_bytes_unchanged=True,
        transfer_bytes_unchanged=control!='pending-transfer-control',
        complete_irq_record_bytes=count*ROW,complete_root_before_after_bytes=(17+count)*2*ALLOCATION,
        complete_raw_frame_bytes=count*160,complete_selected_frame_bytes=(0 if control else count)*160,
        complete_user_probe_bytes=count*PROBE_BYTES,full_private_user_data_bytes=8192,
        full_private_user_stack_bytes=8192,full_private_tls_page_bytes=16384,
        subject_bytes=len(subject),subject_sha256=sha(subject),complete_subject_comparisons=2,
        complete_reserved_guard_and_spare_bytes_compared=True,ignored_captured_rflags_bits=0,
        exact_saved_irq_rf_rule=True,exact_pushfq_rf_vm_clear_rule=True,
        snapshot_bytes=record['snapshot_bytes'],snapshot_sha256=record['snapshot_sha256'],
        page_tables=tables,rows=rows,new_subject_calls_in_observer=0,
        default_runtime_connected=False,full_linux_acceptance='HOLD')


def check(raw,trace,image):
    assert not any(image['defines'].get(flag,0) for flag in CONTROLS.values())
    return _check(raw,trace,image)


def check_control(raw,trace,image):
    name=image['name'];assert name in CONTROLS
    assert all(image['defines'].get(flag,0)==int(key==name) for key,flag in CONTROLS.items())
    result=_check(raw,trace,image,name)
    try:_check(raw,trace,image)
    except AssertionError:pass
    else:raise AssertionError('Deliberate wrong guest passed the complete positive observer')
    result['positive_observer_refused']=True
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--image',type=Path,required=True);p.add_argument('--frames',type=Path,required=True)
    p.add_argument('--trace',type=Path,required=True);args=p.parse_args()
    image=json.loads(args.image.read_bytes())
    fn=check_control if image['name'].endswith('-control') else check
    print(json.dumps(fn(args.frames.read_bytes(),args.trace.read_text(),image),sort_keys=True))

if __name__=='__main__':main()
