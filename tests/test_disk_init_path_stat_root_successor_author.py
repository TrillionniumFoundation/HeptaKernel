#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the exact successor delta and local selector without native execution."""
from __future__ import annotations
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Successor tests require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_disk_init_path_stat_root_successor as author
import disk_init_path_stat_root_successor_build_support as build
from vfs_getcwd_support import GetcwdSourceWalk


class View:
    def __init__(self,name,image,offset=0,length=None):
        self.name,self.image,self.offset=name,image,offset
        self.length=len(image)-offset if length is None else length

    def descriptor(self):
        return self.name,self.offset,self.length


class SelectorWalk:
    """Interpret only the checked selector; callbacks are Python observations."""
    def __init__(self):
        self.blocks={}
        for name,body in author.blocks(author.selector()).items():
            header,*instructions=body.decode().splitlines()
            match=re.fullmatch(r'block \w+\(([^)]*)\)',header)
            if not match:raise AssertionError(header)
            parameters=tuple(value.split(':')[0] for value in match[1].split(',') if value)
            self.blocks[name]=(parameters,tuple(GetcwdSourceWalk.parse(line) for line in instructions))

    def run(self,number,*,lengths=(160,4096,81920),status=0):
        images=[bytearray([0x31+i*19])*length for i,length in enumerate(lengths)]
        if lengths[0]>=120:images[0][112:120]=number.to_bytes(8,'little')
        originals=list(map(bytes,images))
        incoming=tuple(View(name,image) for name,image in zip(('raw','user','context'),images,strict=True))
        label='start';events=[];loans=set();steps=0
        while True:
            names,instructions=self.blocks[label]
            if len(names)!=len(incoming):raise AssertionError('block arguments differ')
            values=dict(zip(names,incoming,strict=True))
            for instruction in instructions:
                steps+=1
                if steps>64:raise AssertionError('selector step budget exceeded')
                tag=instruction[0]
                if tag=='return':
                    if loans:raise AssertionError('live loan on return')
                    if list(map(bytes,images))!=originals:raise AssertionError('selector changed input bytes')
                    events.append(('return',values[instruction[1]]))
                    return values[instruction[1]],events
                if tag=='branch':
                    _,condition,yes,yes_args,no,no_args=instruction
                    label,arguments=(yes,yes_args) if values[condition] else (no,no_args)
                    incoming=tuple(values[name] for name in arguments)
                    break
                if tag!='operation':raise AssertionError('unexpected selector instruction')
                _,target,kind,operation,operands,attributes=instruction
                supplied=tuple(values[name] for name in operands)
                if operation=='const':value=attributes['value']
                elif operation=='buffer.len':value=supplied[0].length
                elif operation=='compare.eq':value=supplied[0]==supplied[1]
                elif operation=='bool.and':value=bool(supplied[0] and supplied[1])
                elif operation=='bool.or':value=bool(supplied[0] or supplied[1])
                elif operation=='bit.and':value=supplied[0]&supplied[1]
                elif operation=='borrow.mut_range':
                    parent,offset,length=supplied
                    if not 0<=offset<=offset+length<=parent.length:raise AssertionError('invalid bounded borrow')
                    value=View(parent.name,parent.image,parent.offset+offset,length)
                    loans.add(id(value));events.append(('borrow',value.descriptor()))
                elif operation=='loan.end':
                    loan=supplied[0]
                    if id(loan) not in loans:raise AssertionError('invalid loan end')
                    loans.remove(id(loan));events.append(('loan.end',loan.descriptor()));continue
                elif operation=='call':
                    name=attributes['function']
                    if name=='uc_frame_read_frame':
                        view,offset=supplied
                        if not 0<=offset<=offset+8<=view.length:raise AssertionError('raw read outside view')
                        value=int.from_bytes(view.image[view.offset+offset:view.offset+offset+8],'little')
                        events.append(('raw-read',view.descriptor(),offset))
                    else:
                        if name not in (author.ORDINARY_EXPORT,'native_disk_init_vm_frame'):
                            raise AssertionError('unexpected callback')
                        events.append(('callback',name,tuple(view.descriptor() for view in supplied)))
                        value=status
                else:raise AssertionError('unsupported operation '+operation)
                values[target]=value
            else:raise AssertionError('selector block has no terminator')


class SuccessorSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contracts=author.check()
        cls.walker=SelectorWalk()

    def test_exact_complete_predecessor_inverse(self):
        for kind,path in author.SOURCES.items():
            with self.subTest(kind=kind):
                previous=author.ordinary.SOURCE if kind=='ordinary' else author.owned.SOURCE
                self.assertEqual(author.undo(kind,path.read_bytes()),previous.read_bytes())
                self.assertTrue(self.contracts[kind]['all_unrelated_function_bodies_retained'])

    def test_root_import_and_privileged_whitelist(self):
        owned=self.contracts['owned'];ordinary=self.contracts['ordinary']
        self.assertEqual(owned['imports'][author.ORDINARY_EXPORT],[[7,7,7],3,14,1])
        self.assertEqual({name for name,spec in owned['imports'].items() if spec[2]&16},
                         set(author.userviews_contract.TERMINALS))
        self.assertEqual(set(ordinary['exports']),{author.ORDINARY_EXPORT,author.RESIDENT_EXPORT})
        self.assertEqual([len(ordinary['imports']),len(owned['imports'])],[4,20])
        self.assertEqual([sum(v[3] for v in row['imports'].values()) for row in (ordinary,owned)],[6,38])

    def test_selector_corruption_refused_by_exact_inverse(self):
        source=author.SOURCES['owned'].read_bytes();tail=author.selector()
        mutations=[
            (b'{"value":13712}',b'{"value":13711}'),
            (b'{"value":65600}',b'{"value":65599}'),
            (b'{"value":81920}',b'{"value":81921}'),
            (b'{"value":4294967295}',b'{"value":18446744073709551615}'),
            (b'  _ = loan.end(route_v26)\n',b''),
            (author.ORDINARY_EXPORT.encode(),b'native_vfs_frame_bridge'),
            (b'  route_v105:u32 = const() {"value":1}',b'  route_v105:u32 = const() {"value":0}')]
        for before,after in mutations:
            with self.subTest(delta=before):
                self.assertEqual(tail.count(before),1)
                bad=source[:-len(tail)]+tail.replace(before,after,1)
                with self.assertRaises((AssertionError,ValueError)):author.undo('owned',bad)

    def test_shape_refusals_precede_raw_read_and_callbacks(self):
        for index,wanted in enumerate((160,4096,81920)):
            for length in (0,1,wanted-1,wanted+1):
                shape=[160,4096,81920];shape[index]=length
                for number in (4,6,9):
                    with self.subTest(index=index,length=length,number=number):
                        status,events=self.walker.run(number,lengths=tuple(shape))
                        self.assertEqual((status,events),(1,[('return',1)]))

    def test_root_routes_preserve_exact_borrow_and_return(self):
        for high in (0,1,0x7fffffff,0xffffffff):
            for low in (4,6):
                for result in (0,1,3,17,0xffffffff):
                    with self.subTest(high=high,low=low,result=result):
                        status,events=self.walker.run((high<<32)|low,status=result)
                        self.assertEqual(status,result)
                        borrowed=('context',65600,13712)
                        self.assertEqual(events,[
                            ('raw-read',('raw',0,160),112),('borrow',borrowed),
                            ('callback',author.ORDINARY_EXPORT,(('raw',0,160),('user',0,4096),borrowed)),
                            ('loan.end',borrowed),('return',result)])

    def test_nonselected_calls_keep_original_vm_terminal(self):
        for high in (0,1,0xffffffff):
            for low in (0,1,3,5,7,9,10,11,16,39,57,60,79,102,262,0xffffffff):
                with self.subTest(high=high,low=low):
                    status,events=self.walker.run((high<<32)|low,status=0xa5)
                    self.assertEqual(status,0xa5)
                    self.assertEqual(events,[
                        ('raw-read',('raw',0,160),112),
                        ('callback','native_disk_init_vm_frame',
                         (('raw',0,160),('user',0,4096),('context',0,81920))),
                        ('return',0xa5)])

    def test_vm_shape_borrow_and_invalid_blocks_remain_exact(self):
        old=author.blocks(author.functions(author.vm.SOURCE.read_bytes())['native_disk_init_vm_frame'])
        new=author.blocks(author.selector())
        self.assertEqual(new['start'],old['start']);self.assertEqual(new['invalid'],old['invalid'])
        self.assertEqual(new['ordinary'].replace(author.ORDINARY_EXPORT.encode(),b'native_vfs_frame_bridge'),
                         old['ordinary'])

    def test_all_author_reads_are_in_declared_source_closure(self):
        declared={path.resolve() for path in build.source_paths()}
        original=Path.read_bytes;opened=set()
        def observe(path):
            opened.add(path.resolve())
            return original(path)
        with patch.object(Path,'read_bytes',observe):author.check()
        self.assertTrue(opened)
        self.assertFalse(opened-declared,sorted(map(str,opened-declared)))


if __name__=='__main__':
    unittest.main(verbosity=2)
