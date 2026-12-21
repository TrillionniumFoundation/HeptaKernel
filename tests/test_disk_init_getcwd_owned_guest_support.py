#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline oracle and byte-binding tests; no native HIA or guest is executed."""
from __future__ import annotations
import inspect,json,shutil,struct,subprocess,sys,tempfile,time,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_getcwd_owned_guest_support as guest


@unittest.skipUnless(all(shutil.which(n) for n in ('as','ld','objcopy','objdump')),'real binutils required')
class GuestPreparationTests(unittest.TestCase):
    """Regular user ELF generation and synthetic firmware/model checks only."""
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='getcwd-guest-tests-')
        cls.output=Path(cls.temp.name);cls.models={};cls.programs={}
        initial=guest.pmm_observer.reference.reference([(0,64*1024*1024,1,1)],[],kernel_start=0x100000,kernel_end=0x500000)
        claimed=guest.pmm_observer.claim_reference.reference(initial)
        for variant in ('a','b'):
            program=guest.user_program(cls.output/variant,time.monotonic_ns(),variant);files={}
            for name in ('alpha','beta'):
                path=cls.output/(variant+'-'+name);path.write_bytes(bytes(range(256))*4)
                files['/vfs/'+name+'.bin']={'payload_path':str(path)}
            cls.programs[variant]=program
            cls.models[variant]=guest.expected(dict(program=program,files=files),initial,claimed)
        cls.initial,cls.claimed=initial,claimed

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def rows(self,variant):return {r['label']:r for r in self.models[variant]['rows']}

    def test_original_cpl3_register_capture_function_is_unchanged(self):
        self.assertEqual(inspect.getsource(guest.user_program),inspect.getsource(guest.rw.user_program))

    def test_user_inputs_fit_one_executable_page_and_full_register_table(self):
        for variant,count in (('a',28),('b',23)):
            p=self.programs[variant]
            self.assertEqual((p['bytes'],p['actual_syscall_goal']),(4352,count))
            self.assertLessEqual(p['entry_offset']+p['code_bytes'],4096)
            self.assertEqual(p['syscall_plan']['bytes'],count*64)
            self.assertEqual(len(self.models[variant]['rows']),count)
            self.assertTrue(all(len(r['registers'])==160 for r in self.models[variant]['rows']))

    def test_capacity_precedes_bad_address_and_preserves_full_u64_size(self):
        a,b=self.rows('a'),self.rows('b')
        for label in ('zero-size-before-null','one-size-before-overflow'):
            self.assertEqual((a[label]['signed_result'],a[label]['planned']),(-34,None))
        self.assertEqual(b['size-full-width']['result'],2)
        self.assertEqual(a['full-width-address']['signed_result'],-14)
        self.assertEqual(a['overflow-address']['signed_result'],-14)

    def test_only_two_owned_bytes_written(self):
        a=self.models['a'];data=a['memory'].data()
        for offset in (8199,8256,12287):self.assertEqual(data[offset:offset+2],b'/\0')
        self.assertEqual(data[8198],0);self.assertEqual(data[8201],0)
        self.assertEqual(a['memory'].initial[guest.support.STACK][3071:3075],b'\0/\0\0')
        row=self.rows('b')['huge-capacity-still-two-bytes']
        self.assertEqual((row['planned'],row['copied']),(2,2))
        self.assertEqual(sum(segment[3] for segment in row['segments']),2)

    def test_incomplete_plan_never_writes_a_prefix(self):
        a=self.rows('a');b=self.rows('b')
        for row in (a['initial-prefix-is-not-written'],a['readonly-prefix-is-not-written'],
                    a['hole-prefix-is-not-written'],b['readonly-prefix-is-not-written']):
            self.assertEqual((row['planned'],row['copied'],row['signed_result']),(1,0,-14))
        self.assertEqual(self.models['a']['memory'].data()[-1],0)

    def test_noncontiguous_physical_crossing_and_released_ownership(self):
        row=self.rows('b')['noncontiguous-cross-page'];segments=row['segments']
        self.assertEqual((len(segments),row['copied']),(2,2))
        self.assertNotEqual(segments[1][1],segments[0][1]+4096)
        for model in self.models.values():
            self.assertFalse(any(model['vm'].frames))
            self.assertEqual(model['vm'].metadata(),self.claimed['metadata'])

    def test_descriptor_and_legacy_bypass(self):
        self.assertEqual(self.rows('a')['cursor-bypass']['result'],7)
        self.assertEqual(self.rows('b')['cursor-bypass']['result'],0)
        self.assertEqual(self.rows('a')['legacy-exact-end']['result'],2)
        self.assertEqual(self.rows('b')['legacy-incomplete-span']['signed_result'],-14)
        for model in self.models.values():
            self.assertTrue(all(r['state_before']==r['state_after'] for r in model['rows'] if r['number']==79))

    def test_unknown_plan_is_rejected(self):
        with self.assertRaises(ValueError):guest.plan('c')


@unittest.skipUnless(all(shutil.which(n) for n in ('as','ld','objcopy')),'real binutils required')
class ObserverByteBindingTests(unittest.TestCase):
    """RET-only synthetic providers test static linking; never execute this ELF."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='getcwd-observer-tests-');self.output=Path(self.temp.name)
        self.observer=self.output/'observer.o';self.linked=self.output/'synthetic.elf';self.image=self.output/'synthetic32.elf'
        def run(argv):subprocess.run(list(map(str,argv)),check=True,capture_output=True,timeout=30)
        run(['as','--64','-o',self.observer,guest.boot_author.SOURCE])
        parsed=guest.link.original_owner.object_elf(self.observer.read_bytes())
        names=[name for name,row in parsed['symbols'].items() if row['section']==0 and name not in ('__kernel_start','__kernel_end')]
        source=self.output/'synthetic.S';obj=self.output/'synthetic.o'
        source.write_text('.text\n'+''.join('.global '+name+'\n.type '+name+',@function\n'+name+': ret\n' for name in names)+'\n.section .note.GNU-stack,"",@progbits\n')
        run(['as','--64','-o',obj,source])
        run(['ld','-nostdlib','-z','noexecstack','-T',guest.boot_author.LINKER,'-o',self.linked,self.observer,obj])
        run(['objcopy','-O','elf32-i386',self.linked,self.image])
        self.report={key:guest.support.identity(path) for key,path in (('observer',self.observer),('linked',self.linked),('image',self.image))}

    def tearDown(self):self.temp.cleanup()

    def mutate(self,key,section,relative):
        path=Path(self.report[key]['path']);raw=bytearray(path.read_bytes());parsed=guest.support.elf(raw)
        raw[parsed['sections'][section]['offset']+relative]^=1;path.write_bytes(raw)
        self.report[key]=guest.support.identity(path)

    def test_all_observer_sections_and_relocations_are_bound(self):
        proof=guest.observer_bytes_binding(self.report)
        self.assertEqual(proof['guest_executions'],0)
        self.assertEqual({r['name'] for r in proof['images'][0]['sections']},{'.multiboot','.text.boot','.rodata','.data','.bss'})
        self.assertGreater(len(proof['images'][0]['relocations']),300)

    def test_data_mutation_rejected_with_updated_receipt(self):
        self.mutate('linked','.data',0)
        with self.assertRaises(AssertionError):guest.observer_bytes_binding(self.report)

    def test_non_call_text_mutation_rejected_with_updated_receipt(self):
        self.mutate('linked','.text',0)
        with self.assertRaises(AssertionError):guest.observer_bytes_binding(self.report)

    def test_elf32_readonly_mutation_rejected(self):
        self.mutate('image','.rodata',0)
        with self.assertRaises(AssertionError):guest.observer_bytes_binding(self.report)

    def test_descriptor_geometry_uses_actual_historical_48_byte_stat_slot(self):
        symbols={name:row['value'] for name,row in guest.support.elf(self.linked.read_bytes())['symbols'].items()}
        guest.descriptor_geometry(symbols)
        symbols['descriptor_state']-=48
        with self.assertRaises(AssertionError):guest.descriptor_geometry(symbols)

    def test_default_descriptor_reserved_slot_cannot_enter_historical_candidate(self):
        symbols={name:row['value'] for name,row in guest.support.elf(self.linked.read_bytes())['symbols'].items()}
        symbols['descriptor_state_reserved']=symbols['descriptor_state']
        with self.assertRaises(AssertionError):guest.descriptor_geometry(symbols)


    def test_elf32_high_alias_conversion_is_exact_and_limited(self):
        images=[guest.support.elf(p.read_bytes()) for p in (self.linked,self.image)]
        names=guest.image_symbols(images)
        self.assertEqual(names['HIGH_ALIAS'],0xffff800000000000)
        self.assertEqual(images[1]['symbols']['HIGH_ALIAS']['value'],0)

    def test_elf32_resident_address_change_is_rejected(self):
        images=[guest.support.elf(p.read_bytes()) for p in (self.linked,self.image)]
        images[1]['symbols']['_start']['value']+=1
        with self.assertRaises(ValueError):guest.image_symbols(images)

    def test_elf32_absolute_alias_low_bits_change_is_rejected(self):
        images=[guest.support.elf(p.read_bytes()) for p in (self.linked,self.image)]
        images[1]['symbols']['HIGH_ALIAS']['value']=1
        with self.assertRaises(ValueError):guest.image_symbols(images)



if __name__=='__main__':unittest.main()
