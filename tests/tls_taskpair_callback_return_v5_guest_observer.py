#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-runtime replay for actual selected syscall completion."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
if not __debug__: raise SystemExit('Assertions required')
import tls_taskpair_pit_wait_v4_guest_observer as base
words, q, put, sha = base.words, base.q, base.put, base.sha
MASK = (1<<64)-1
ROW, ALLOCATION, BEFORE, OBSERVED, AFTER = 4096,1280,128,1408,2688
IRQ_ROW = 2688
RUNTIME = (32,608)
CAPTURE = (1184,1192)
CONTROLS = {'duplicate-return-control':('CB_DUPLICATE_CONTROL',1),
    'initial-return-control':('CB_INITIAL_CONTROL',2),
    'irq-return-control':('CB_IRQ_RETURN_CONTROL',3)}


def decode(raw,image):
    raw = bytes(raw); rounds = image['defines']['PIT_ROUNDS']; size = image['subject_bytes']
    prefix_bytes = 136+16*32768+24576+4096+40960+8192+2*size+64+(rounds+1)*32768+8192+16384
    expected = prefix_bytes+64+16*ROW+(rounds+1)*IRQ_ROW+ALLOCATION
    assert len(raw) == expected, ('complete snapshot extent',len(raw),expected)
    header = b'HTLCBR05'+words(5,16,ROW,ALLOCATION,rounds+1,IRQ_ROW,image['defines'].get('CB_WRAP_COUNTER',0))
    assert raw[prefix_bytes:prefix_bytes+64] == header
    at = prefix_bytes+64
    rows = [raw[at+index*ROW:at+(index+1)*ROW] for index in range(16)]
    at += 16*ROW
    irqs = [raw[at+index*IRQ_ROW:at+(index+1)*IRQ_ROW] for index in range(rounds+1)]
    at += (rounds+1)*IRQ_ROW
    final = raw[at:at+ALLOCATION]; assert at+ALLOCATION == len(raw)
    return raw[:prefix_bytes],rows,irqs,final


def initial(wrap=False):
    allocation = bytearray([0xa5]*ALLOCATION)
    for slot,start in enumerate(RUNTIME):
        allocation[start:start+512] = bytes([0x61 if slot == 0 else 0x92])*512
        put(allocation,start+16,0)
        put(allocation,start+32,MASK if wrap else 0)
        put(allocation,start+40,MASK if wrap else 0)
        put(allocation,CAPTURE[slot],0)
    return allocation


def _check(raw,trace,image,control=None):
    prefix,rows,irqs,final = decode(raw,image)
    # The unchanged independent wait4/IRQ observer still checks its entire
    # original prefix: all task roots, native text, CPU trace, user pages and
    # complete raw/selected frames. The appended runtime has its own model.
    original = base.check(prefix,trace,image)
    record = base.decode(prefix,image); s = image['symbols']; wrap = image['defines'].get('CB_WRAP_COUNTER',0)
    assert type(wrap) is int and wrap in (0,1)
    allocation = initial(wrap == 1); details = []; observed = [0,0]; completed = [0,0]
    positive_returns = 0; refusal_calls = 0
    for index,(row,warm) in enumerate(zip(rows,record['warmup'],strict=True)):
        slot,target,frame,rsp = q(warm,8,4)
        assert slot in (0,1) and target in (0,1)
        assert frame == s['syscall_top']-160 and rsp == s['syscall_top']-224
        assert row[BEFORE:OBSERVED] == allocation, ('all runtime bytes before callback',index)
        runtime = RUNTIME[slot]
        put(allocation,CAPTURE[slot],frame)
        put(allocation,runtime+192,frame)
        put(allocation,runtime+184,rsp)
        put(allocation,runtime+32,(q(allocation,runtime+32)[0]+1)&MASK)
        put(allocation,runtime+16,12)
        observed[slot] += 1
        assert row[OBSERVED:AFTER] == allocation, ('original observe full runtime output',index)
        selected = s['authority']+320+target*160
        runtime = RUNTIME[target]; phase = q(allocation,runtime+16)[0]
        path = 0 if index == 2 else 1
        if path == 0:
            assert target == 1 and phase == 0 and observed[target] == completed[target] == 0
        else:
            assert phase == 12 and q(allocation,runtime+32)[0] == (q(allocation,runtime+40)[0]+1)&MASK
            value = q(warm,base.RETURN_FRAME+112)[0]
            put(allocation,runtime+112,value)
            put(allocation,runtime+40,(q(allocation,runtime+40)[0]+1)&MASK)
            put(allocation,runtime+200,selected)
            put(allocation,runtime+16,11)
            completed[target] += 1; positive_returns += 1
        refused,kind = 0,0
        if control == 'duplicate-return-control' and index == 0:
            refused,kind = (-5)&MASK,1
            assert path == 1 and q(allocation,runtime+16)[0] == 11
        if control == 'initial-return-control' and index == 2:
            refused,kind = (-5)&MASK,2
            assert path == 0 and q(allocation,runtime+16)[0] == 0
        refusal_calls += int(kind != 0)
        expected = words(index,slot,target,frame,rsp,0,selected,selected,path,
            s['callback_runtime'+str(target)],refused,kind,0,0,0,0)
        assert row[:128] == expected, ('exact callback status and fixed runtime binding',index)
        assert row[AFTER:AFTER+ALLOCATION] == allocation, ('selected original finish complete output',index)
        assert row[AFTER+ALLOCATION:] == bytes(128), ('reserved callback record bytes',index)
        details.append(dict(index=index,entered=slot,selected=target,initial_launch=path==0,
            observed=observed.copy(),completed=completed.copy(),refusal_status=refused,
            complete_runtime_allocation_sha256=sha(allocation)))
    assert positive_returns == 15 and observed == [8,8] and completed == [7,8]
    assert q(allocation,RUNTIME[0]+16)[0] == 12 and q(allocation,RUNTIME[1]+16)[0] == 11
    assert q(record['warmup'][-2],40)[0] == 61
    for index,(row,pit) in enumerate(zip(irqs,record['irq'],strict=True)):
        assert row[128:1408] == allocation and row[1408:] == allocation, ('PIT never completes a syscall',index)
        refused,kind = ((-5)&MASK,3) if control == 'irq-return-control' and index == 0 else (0,0)
        refusal_calls += int(kind != 0)
        expected = words(index,1,0,s['irq_top']-160,s['irq_top']-168,refused,kind,0,0,0,0,0,0,0,0,0)
        assert row[:128] == expected, ('complete IRQ runtime observation',index)
        assert q(pit,8)[0] == 1 and q(pit,24)[0] == s['irq_top']-160
    assert final == allocation, 'complete final runtime roots, captured slots and guards'
    assert refusal_calls == int(control is not None)
    return dict(status='PASS',control=control,original_wait4_and_irq=original,
        real_observe_calls=16,real_selected_completion_calls=15+int(control is not None),
        accepted_selected_completions=15,refused_selected_completions=refusal_calls,
        original_initial_gate_returns=1,original_pit_gate_returns=len(irqs),
        observed_syscalls_per_task=observed,completed_syscalls_per_task=completed,
        parent_pending_phase=12,child_completed_phase=11,counter_wrap=bool(wrap),
        callback_record_bytes=16*ROW,complete_callback_allocation_comparisons=16*3,
        complete_irq_allocation_comparisons=len(irqs)*2,full_runtime_bytes_per_comparison=ALLOCATION,
        every_runtime_guard_capture_and_preserved_byte_checked=True,
        selected_runtime_bound_to_exact_fixture_root=True,pit_never_changes_runtime=True,
        positive_behavior_credit=control is None,actual_hardware_irqs=original['actual_hardware_irqs'],
        complete_snapshot_bytes=len(raw),complete_snapshot_sha256=sha(raw),rows=details,
        new_subject_calls_in_observer=0,default_runtime_connected=False,
        complete_bridge_executed=False,fd_cleanup_executed=False,full_linux_acceptance='HOLD')


def check(raw,trace,image):
    assert not any(image['defines'].get(flag,0) for flag,_ in CONTROLS.values())
    return _check(raw,trace,image)


def check_control(raw,trace,image):
    name = image['name']; assert name in CONTROLS
    assert all(image['defines'].get(flag,0) == int(key == name) for key,(flag,_) in CONTROLS.items())
    result = _check(raw,trace,image,name)
    try: _check(raw,trace,image)
    except AssertionError: pass
    else: raise AssertionError('Actual refused completion admitted as a positive return history')
    result['positive_observer_refused'] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image','frames','trace'): parser.add_argument('--'+name,type=Path,required=True)
    args = parser.parse_args(); image = json.loads(args.image.read_bytes())
    fn = check_control if image['name'].endswith('-control') else check
    print(json.dumps(fn(args.frames.read_bytes(),args.trace.read_text(),image),sort_keys=True))


if __name__ == '__main__': main()
