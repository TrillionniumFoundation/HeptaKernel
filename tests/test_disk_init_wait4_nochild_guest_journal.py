#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Journal admission controls; no QEMU, native HIA or guest execution.

The real original prediction snapshot producer runs against a synthetic monitor
and an explicit synthetic allocator model. These controls exercise transcript
binding, not the separately tested allocator or a real firmware observation.
"""
from __future__ import annotations
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_runtime_support as original
import test_disk_init_wait4_nochild_guest as subject


class SyntheticMonitor:
    def __init__(self):
        self.calls=[]

    def command(self,execute,reply,arguments=None):
        request=dict(execute=execute)
        if arguments is not None:request['arguments']=arguments
        self.calls.append((request,reply));return reply

    def human(self,text,reply=''):
        return self.command('human-monitor-command',reply,{'command-line':text})

    def dump(self,address,size,path):
        path=Path(path);path.write_bytes(bytes([len(self.calls)&255])*size)
        reply=self.human(f'pmemsave 0x{address:x} {size} "{path}"')
        return dict(address=address,bytes=size,file=subject.identity(path),monitor_response=reply)

    def write(self,directory):
        rows=[dict(kind='greeting',monotonic_ns=1,value={'QMP':{}})]
        for number,(request,reply) in enumerate(self.calls,1):
            rows.append(dict(kind='request',monotonic_ns=number*2,value=dict(request,id=number)))
            rows.append(dict(kind='response',monotonic_ns=number*2+1,value=dict(id=number,**{'return':reply})))
        (directory/'qmp.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))


class GuestJournal(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='wait4-journal-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)
        self.symbols=dict(__kernel_start=0x100000,__kernel_end=0x400000,
                          boot_request=0x100050,boot_work=0x110000)
        self.pages=[0xc01000+i*4096 for i in range(6)]
        binding=patch.object(subject,'support',original,create=True);binding.start();self.addCleanup(binding.stop)
        allocator=patch.object(original.pmm_observer,'predict_user_pages',return_value=self.pages)
        self.allocator=allocator.start();self.addCleanup(allocator.stop)

    def fixture(self,prediction=True):
        monitor=SyntheticMonitor();monitor.command('qmp_capabilities',{})
        if prediction:
            original.predict_live_user_pages(monitor,self.symbols,self.root)
        monitor.command('stop',{})
        machine=dict(stopped_reason='user-owned-pause-loop' if prediction else 'process-exited',
                     user_memory_dump_prediction=dict(physical_pages=self.pages))
        for command,key,filename in [('info registers','cpu_registers_snapshot','cpu.txt'),
                                      ('info pic','pic_registers_snapshot','pic.txt')]:
            raw=monitor.human(command,command+' synthetic observation\n').encode()
            path=self.root/filename;path.write_bytes(raw);machine[key]=subject.identity(path)
        monitor.command('query-status',{'running':False})
        machine['dumps']={'kernel-memory':monitor.dump(0x100000,64,self.root/'kernel.bin')}
        monitor.command('quit',{});monitor.write(self.root)
        return monitor,machine

    def bind(self,machine):
        return subject.journal_binding(self.root,machine,self.symbols)

    def test_original_four_prediction_snapshots_are_bound_before_final_dump(self):
        monitor,machine=self.fixture()
        # Reproduce the prior validator's exact omission without launching a guest.
        observed=[row['arguments']['command-line'] for row,_ in monitor.calls
                  if row['execute']=='human-monitor-command' and row['arguments']['command-line'].startswith('pmemsave ')]
        self.assertEqual(len(observed),5);self.assertEqual(len(machine['dumps']),1)
        result=self.bind(machine)
        self.assertEqual(result['memory_dump_requests'],5)
        self.assertEqual(result['prediction_memory_dump_requests'],4)
        self.assertEqual(result['final_memory_dump_requests'],1)
        self.assertTrue(result['prediction']['original_loader_model_reexecuted'])
        self.assertEqual(result['prediction']['physical_pages'],self.pages)
        self.assertEqual(self.allocator.call_count,2)
        self.assertEqual(self.allocator.call_args_list[0],self.allocator.call_args_list[1])

    def test_process_exit_without_live_prediction_keeps_exact_final_inventory(self):
        _,machine=self.fixture(prediction=False)
        result=self.bind(machine)
        self.assertEqual(result['memory_dump_requests'],1)
        self.assertEqual(result['prediction_memory_dump_requests'],0)
        self.assertIsNone(result['prediction'])

    def test_prediction_range_size_path_and_model_changes_are_refused(self):
        _,machine=self.fixture();path=self.root/'user-memory-prediction/prediction.json'
        saved=json.loads(path.read_bytes())
        changes=(('address',lambda d:d['inputs']['boot-request'].__setitem__('address',0x100058)),
                 ('bytes',lambda d:d['inputs']['boot-work'].__setitem__('bytes',16376)),
                 ('path',lambda d:d['inputs']['low-memory']['file'].__setitem__('path',str(self.root/'low-memory.bin'))),
                 ('pages',lambda d:d['physical_pages'].__setitem__(0,0xf00000)),
                 ('native-claim',lambda d:d.__setitem__('from_native_claim_receipt',True)),
                 ('missing',lambda d:d['inputs'].pop('boot-request')),
                 ('extra',lambda d:d['inputs'].__setitem__('other',d['inputs']['boot-request'])))
        for name,change in changes:
            changed=copy.deepcopy(saved);change(changed);path.write_text(json.dumps(changed))
            with self.subTest(change=name),self.assertRaises((ValueError,AssertionError)):
                self.bind(machine)
        path.write_text(json.dumps(saved));self.bind(machine)

    def test_mutated_snapshot_bytes_and_stopped_page_prediction_are_refused(self):
        _,machine=self.fixture();path=self.root/'user-memory-prediction/boot-request.bin';raw=path.read_bytes()
        path.write_bytes(bytes([raw[0]^1])+raw[1:])
        with self.assertRaisesRegex(ValueError,'Receipt bytes changed'):
            self.bind(machine)
        path.write_bytes(raw);machine['user_memory_dump_prediction']['physical_pages']=[0xf00000]*6
        with self.assertRaisesRegex(ValueError,'page predictions differ'):
            self.bind(machine)

    def test_missing_swapped_duplicate_extra_and_nonconsecutive_requests_are_refused(self):
        monitor,machine=self.fixture();saved=copy.deepcopy(monitor.calls)
        def swap(rows):rows[1],rows[2]=rows[2],rows[1]
        changes=(('missing',lambda rows:rows.pop(2)),('swapped',swap),
                 ('duplicate',lambda rows:rows.insert(3,copy.deepcopy(rows[2]))),
                 ('extra',lambda rows:rows.insert(-1,({'execute':'human-monitor-command',
                   'arguments':{'command-line':'pmemsave 0x100000 64 "/unexpected.bin"'}},''))),
                 ('interleaved',lambda rows:rows.insert(3,({'execute':'human-monitor-command',
                   'arguments':{'command-line':'xp /1gx 0x100000'}},'0'))))
        for name,change in changes:
            monitor.calls=copy.deepcopy(saved);change(monitor.calls);monitor.write(self.root)
            with self.subTest(change=name),self.assertRaises(ValueError):self.bind(machine)

    def test_missing_or_changed_prediction_reply_is_refused(self):
        monitor,machine=self.fixture();request,reply=monitor.calls[2]
        monitor.calls[2]=(request,'unexpected diagnostic');monitor.write(self.root)
        with self.assertRaisesRegex(ValueError,'dump reply differs'):self.bind(machine)
        monitor.calls[2]=(request,reply);monitor.write(self.root)
        path=self.root/'qmp.jsonl';rows=[json.loads(line) for line in path.read_text().splitlines()]
        path.write_text(''.join(json.dumps(row)+'\n' for row in rows
                               if not (row['kind']=='response' and row['value'].get('id')==3)))
        with self.assertRaisesRegex(ValueError,'Incomplete QMP'):self.bind(machine)


if __name__=='__main__':unittest.main(verbosity=2)
