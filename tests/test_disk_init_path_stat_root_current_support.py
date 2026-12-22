#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real ELF/linker rejection fixtures; no HIA compiler, kernel or guest execution."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import disk_init_path_stat_root_current_support as support
from test_disk_init_getcwd_owned_provider_binding import encoded_object
from test_disk_init_getcwd_owned_current_support import OBSERVER
AVAILABLE=all(shutil.which(n) for n in ('as','ld','objcopy'))


@unittest.skipUnless(AVAILABLE,'Static binding tests require binutils')
class RootImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix='root-stat-static-fixtures-')
        cls.addClassCleanup(cls.tmp.cleanup);cls.root=Path(cls.tmp.name)
        abi=json.loads((support.ROOT/'compatibility/native-vfs-frame-path-stat-root-abi.json').read_bytes())
        imports={n:(r['parameters'],r['result'],r['effects'],r['calls'])
                 for n,r in abi['expected_records'].items() if r['kind']==1}
        ordinary_exports={'native_vfs_frame_path_stat_root_bridge':([7,7,7],3,14,0),
            'native_vfs_resident_path_stat_root_bridge':([6,7,7],1,14,0)}
        old_imports=support.link.candidate_owner.IMPORTS
        owned_imports={**old_imports,'native_vfs_frame_path_stat_root_bridge':([7,7,7],3,14,1)}
        provider_names=list(dict.fromkeys([*old_imports,*imports]));paths=[]
        for i in range(101):
            name=provider_names[i] if i<len(provider_names) else 'fixture_provider_'+str(i)
            exported={name:([],1,0,0)};imported={};contract=None
            if i==26:
                exported={'native_vfs_frame_bridge':([7,7,7],3,14,0),
                          'native_vfs_resident_bridge':([6,7,7],1,14,0)}
                imported=imports;contract=1
            elif i==75:
                exported={'native_disk_init_usercopy_frame':([7,7,7],3,30,0)};contract=4
            p=cls.root/('prior-'+str(i)+'.o');p.write_bytes(encoded_object(exported,imported,contract=contract))
            paths.append(str(p))
        cls.proposed={'objects':{}}
        from userviews_contract import inspect_object
        for name,exports,declared,kind in (
                ('ordinary',ordinary_exports,imports,1),
                ('owned',{support.EXPORT:([7,7,7],3,30,0)},owned_imports,4)):
            p=cls.root/(name+'.o');raw=encoded_object(exports,declared,contract=kind);p.write_bytes(raw);paths.append(str(p))
            records=(support.abi_records(p) if kind==1 else
                     inspect_object(raw,exports=exports,imports=declared)['records'])
            cls.proposed['objects'][name]=dict(object=support.identity(p),records=records)
        old=cls.root/'previous-owned.o'
        old.write_bytes(encoded_object(support.link.candidate_owner.EXPORTS,old_imports,contract=4))
        original=cls.root/'previous-candidate.json'
        original.write_text(json.dumps(dict(compile=dict(contract=inspect_object(
            old.read_bytes(),exports=support.link.candidate_owner.EXPORTS,imports=old_imports)))))
        cls.selected={'reports':{'candidate':support.identity(original)}}
        cls.inventory=dict(object_paths=paths,object_sha256=[support.sha(Path(p).read_bytes()) for p in paths])
        assembly=cls.root/'observer.S'
        assembly.write_text(OBSERVER.replace('native_disk_init_getcwd_owned_frame',support.EXPORT))
        cls.observer=cls.root/'observer.o'
        subprocess.run([shutil.which('as'),'--64','-o',str(cls.observer),str(assembly)],
                       check=True,capture_output=True)
        cls.linked,cls.image=cls.root/'guest.elf',cls.root/'guest32.elf'
        with support.sealed_objects([cls.observer,*paths],
                [support.sha(cls.observer.read_bytes()),*cls.inventory['object_sha256']]) as objects:
            native=list(objects['descriptors'][1:]);observer_fd=objects['descriptors'][0]
            metadata={n:native[101+i] for i,n in enumerate(support.ORDER)}
            script=cls.root/'resolved.ld';script.write_bytes(support.author.linker_bytes(metadata))
            with support.sealed_objects([script],[support.sha(script.read_bytes())]) as linker:
                cls.sealing=dict(native_descriptors=native,host_descriptors=[observer_fd,linker['descriptors'][0]],
                    metadata_descriptors=metadata,native_seals=objects['seals'],observer_seals=objects['seals'],
                    linker_seals=linker['seals'],object_sha256=cls.inventory['object_sha256'])
                subprocess.run([shutil.which('ld'),'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
                    '-T',linker['paths'][0],'-o',str(cls.linked),*objects['paths']],
                    check=True,capture_output=True,pass_fds=objects['descriptors']+linker['descriptors'])
        cls.script=script.read_bytes()
        subprocess.run([shutil.which('objcopy'),'-O','elf32-i386',str(cls.linked),str(cls.image)],
                       check=True,capture_output=True)
        cls.raw={64:cls.linked.read_bytes(),32:cls.image.read_bytes()}

    def final(self,bits=64):
        return support.current.image_elf(self.raw[bits])

    def mutate(self,section,at=0,bits=64):
        raw=bytearray(self.raw[bits]);row=self.final(bits)['sections'][section]
        raw[row['offset']+at]^=1
        return support.current.image_elf(raw)

    def rows(self):
        final=self.final();rows=[]
        for path in self.inventory['object_paths']:
            parsed=support.current.object_elf(Path(path).read_bytes());text=parsed['sections']['.text']
            name,row=next((n,r) for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index'])
            rows.append(dict(path=path,text_base=final['symbols'][name]['value']-row['value'],text_bytes=text['size']))
        return rows

    def test_author_complete_inverses_and_source_scope(self):
        result=support.author.check()
        self.assertEqual((result['original_objects'],result['appended_objects'],result['linked_objects']),(101,2,103))
        self.assertTrue(result['complete_stack_source_inverse'])
        self.assertEqual(result['guest_executions'],0)

    def test_every_added_text_byte_and_44_relocations_in_both_images(self):
        a=support.added_text_binding(self.inventory,self.proposed,self.final())
        b=support.added_text_binding(self.inventory,self.proposed,self.final(32))
        self.assertEqual(a,b);self.assertEqual([len(r['relocations']) for r in a],[6,38])

    def test_existing_import_signatures_and_only_one_added_edge(self):
        row=support.provider_binding({},self.selected,self.proposed,self.inventory)
        self.assertTrue(row['retained_imports_unchanged'])
        self.assertTrue(row['privileged_terminal_names_unchanged'])
        self.assertEqual(row['added_ordinary_edge']['effects'],14)

    def test_metadata_all_original_and_new_sections_and_owners(self):
        for bits in (64,32):
            rows=support.metadata_binding(self.inventory,self.final(bits))
            self.assertEqual(rows['.hia.uabi']['inputs'][0]['index'],75)
            for index,name in enumerate(support.ORDER,start=101):
                self.assertEqual(rows[support.author.METADATA[name]['output']]['inputs'][0]['index'],index)

    def test_each_metadata_section_mutation_is_rejected(self):
        for bits in (64,32):
            for section in ('.hia.abi','.hia.uabi',*[v['output'] for v in support.author.METADATA.values()]):
                with self.subTest(bits=bits,section=section),self.assertRaisesRegex(ValueError,'Complete final metadata differs'):
                    support.metadata_binding(self.inventory,self.mutate(section,bits=bits))

    def test_new_metadata_cannot_be_allocated_or_given_a_load_address(self):
        for field in ('flags','address'):
            final=self.final();final['sections'][support.author.METADATA['owned']['output']][field]=2
            with self.assertRaisesRegex(ValueError,'Complete final metadata differs'):
                support.metadata_binding(self.inventory,final)

    def test_nonrelocation_bytes_of_each_new_object_are_bound(self):
        for row in support.added_text_binding(self.inventory,self.proposed,self.final()):
            at=row['text_base']-self.final()['sections']['.text']['address']
            with self.assertRaisesRegex(ValueError,'Complete linked successor text differs'):
                support.added_text_binding(self.inventory,self.proposed,self.mutate('.text',at))

    def test_call_operands_of_each_new_object_are_bound(self):
        for row in support.added_text_binding(self.inventory,self.proposed,self.final()):
            at=row['text_base']-self.final()['sections']['.text']['address']+row['relocations'][0]['offset']
            with self.assertRaisesRegex(ValueError,'Complete linked successor text differs'):
                support.added_text_binding(self.inventory,self.proposed,self.mutate('.text',at,bits=32))

    def test_added_export_must_remain_in_executable_text(self):
        final=self.final();final['symbols'][support.EXPORT]['section']=final['sections']['.hia.uabi']['index']
        with self.assertRaisesRegex(ValueError,'Successor export declaration'):
            support.added_text_binding(self.inventory,self.proposed,final)

    def test_existing_import_signature_change_is_rejected(self):
        changed=copy.deepcopy(self.proposed)
        row=next(r for r in changed['objects']['owned']['records'] if r['kind']==1 and r['name']=='native_disk_init_vm_frame')
        row['effects']=14
        with self.assertRaisesRegex(ValueError,'Retained owned import contract changed'):
            support.provider_binding({},self.selected,changed,self.inventory)

    def test_added_import_cannot_acquire_a_privileged_effect(self):
        changed=copy.deepcopy(self.proposed)
        row=next(r for r in changed['objects']['owned']['records'] if r['kind']==1 and r['name']=='native_vfs_frame_path_stat_root_bridge')
        row['effects']=30
        with self.assertRaisesRegex(ValueError,'Added ordinary edge contract differs'):
            support.provider_binding({},self.selected,changed,self.inventory)

    def test_all_103_complete_text_ranges_are_ordered(self):
        self.assertEqual(len(support.native_ranges(self.rows(),self.final(),self.inventory)),103)
        changed=self.rows();changed[-1]['text_base']=changed[0]['text_base']
        with self.assertRaisesRegex(ValueError,'link order changed or complete text intervals overlap'):
            support.native_ranges(changed,self.final(),self.inventory)

    def test_missing_or_reordered_original_rows_are_refused(self):
        rows=self.rows();rows[0],rows[1]=rows[1],rows[0]
        for candidate in (rows,self.rows()[:-1]):
            with self.assertRaisesRegex(ValueError,'Complete 103-object row inventory differs'):
                support.native_ranges(candidate,self.final(),self.inventory)

    def test_both_metadata_selectors_resolve_exactly_one_sealed_input(self):
        result=support.descriptor_binding(self.sealing,self.inventory,self.script)
        self.assertEqual(result['sealed_native_objects'],103)
        self.assertEqual(set(result['owners']),{'ordinary','owned'})

    def test_wrong_owner_duplicate_fd_and_missing_seals_are_refused(self):
        changes=[]
        value=copy.deepcopy(self.sealing);value['metadata_descriptors']['ordinary']=value['native_descriptors'][0];changes.append(value)
        value=copy.deepcopy(self.sealing);value['native_descriptors'][0]=value['native_descriptors'][-1];changes.append(value)
        value=copy.deepcopy(self.sealing);value['native_seals']=0;changes.append(value)
        value=copy.deepcopy(self.sealing);value['linker_seals']=True;changes.append(value)
        for value in changes:
            with self.assertRaises((ValueError,AssertionError)):
                support.descriptor_binding(value,self.inventory,self.script)

    def test_descriptor_values_are_exact_integers_and_distinct(self):
        for descriptors in ({'ordinary':True,'owned':4},{'ordinary':-1,'owned':4},
                            {'ordinary':3,'owned':3},{'ordinary':3},{'ordinary':3,'owned':4,'extra':5}):
            with self.assertRaises(ValueError):support.author.linker_bytes(descriptors)

    def test_unrestricted_descriptor_glob_is_refused(self):
        pattern=support.author.descriptor_pattern(self.sealing['metadata_descriptors']['ordinary']).encode()
        with self.assertRaisesRegex(ValueError,'Complete resolved linker script differs'):
            support.descriptor_binding(self.sealing,self.inventory,self.script.replace(pattern,b'/proc/self/fd/*'))

    def test_observer_direct_call_is_bound_in_both_images(self):
        result=support.observer_linked_calls(self.observer.read_bytes(),self.linked,self.image)
        self.assertEqual(len(result['images'][0]['calls']),1)
        self.assertTrue(result['direct_call_sites_bound'])

    def test_observer_cannot_call_the_retained_old_entry(self):
        result=support.observer_linked_calls(self.observer.read_bytes(),self.linked,self.image)
        call=result['images'][0]['calls'][0];site=call['call_address'];final=self.final();raw=bytearray(self.raw[64])
        offset=final['sections']['.text']['offset']+site-final['sections']['.text']['address']
        target=final['symbols']['native_disk_init_usercopy_frame']['value']
        struct.pack_into('<i',raw,offset+1,target-site-5)
        path=self.root/'old-entry.elf';path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError,'Final observer call does not target'):
            support.observer_linked_calls(self.observer.read_bytes(),path,self.image)

    def test_original_101_proof_refusal_is_never_replaced(self):
        with patch.object(support.current,'linked_binding',side_effect=ValueError('original 101 refused')) as guard:
            with self.assertRaisesRegex(ValueError,'original 101 refused'):
                support.linked_binding({},self.selected,self.proposed,self.inventory,self.linked,self.image)
        guard.assert_called_once_with({},self.linked,self.image)

    def test_complete_generated_observer_and_stack_changes_are_rejected(self):
        original=Path.read_bytes
        for target in (support.author.BOOT,support.author.STACK):
            def changed(path):
                data=original(path)
                return data+b'\n# extra unreviewed bytes\n' if path==target else data
            with patch.object(Path,'read_bytes',changed),self.assertRaisesRegex(ValueError,'Complete derived root-stat source differs'):
                support.author.check()

    def test_existing_output_is_not_overwritten(self):
        path=self.root/'existing-output';path.mkdir(exist_ok=True);marker=path/'preserve';marker.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            support.build(path,'unused.json','unused-selection.json','unused-successor.json')
        self.assertEqual(marker.read_bytes(),b'keep')

    def test_guest_promotion_is_refused_before_dependency_reads(self):
        report=dict(schema=support.SCHEMA,status='LINKED',**dict.fromkeys(support.FALSE_CLAIMS,False))
        report['guest_qualified']=True
        with patch.object(support,'read_inputs') as gate,self.assertRaisesRegex(ValueError,'Unsupported qualification claim'):
            support.verify(report)
        gate.assert_not_called()


class CurrentPolicyNamespaceTests(unittest.TestCase):
    def setUp(self):
        import check_disk_init_path_stat_root_current_stack as current
        import test_disk_init_syscall_exit_stack as controls
        from types import FunctionType
        self.current,self.controls=current,controls
        namespace=dict(controls.policy_reject.__globals__)
        namespace['proof']=current
        self.reject=FunctionType(controls.policy_reject.__code__,namespace,
                                 controls.policy_reject.__name__)
        self.original_globals=dict(current.original.__dict__)
        self.control_globals=dict(controls.__dict__)
        self.policy=current.POLICY
        self.raw=self.policy.read_bytes()
        self.tmp=tempfile.TemporaryDirectory(prefix='current103-policy-controls-')
        self.addCleanup(self.tmp.cleanup)

    def tearDown(self):
        self.assertEqual(self.current.original.__dict__,self.original_globals)
        self.assertEqual(self.controls.__dict__,self.control_globals)
        self.assertEqual(self.current.POLICY,self.policy)
        self.assertEqual(self.policy.read_bytes(),self.raw)

    def test_original_validator_and_actual_proof_use_current_policy(self):
        self.assertEqual(self.current.load_policy(),self.current.original.load_policy())
        self.assertIs(self.current.prove.__globals__['load_policy'],self.current.load_policy)
        path=Path(self.tmp.name)/'current-policy.json'
        value=json.loads(self.raw);value['current_namespace_probe']=103
        path.write_text(json.dumps(value))
        with patch.object(self.current,'POLICY',path):
            self.assertEqual(self.current.load_policy()['current_namespace_probe'],103)
            self.assertNotIn('current_namespace_probe',self.current.original.load_policy())

    def test_complete_original_policy_refusals_use_private_namespace(self):
        cases=(('larger-stack','syscall_stack_bytes',524288),
               ('smaller-multiple','minimum_capacity_multiple',2),
               ('no-reserve','additional_reserve_bytes',0),
               ('invented-hardware-frame','hardware_entry_stack_bytes',8))
        for name,field,value in cases:
            with self.subTest(name=name):
                result=self.reject(Path(self.tmp.name),name,field,value)
                self.assertEqual(result['status'],'REJECT')
                self.assertEqual(result['stage'],'policy')
                self.assertEqual(result['guest_executions'],0)
                self.assertEqual(result['changed_images_executed'],0)
                target=Path(result['policy']['path'])
                self.assertEqual(json.loads(target.read_bytes())[field],value)

    def test_prior_alias_reproduces_the_policy_rebinding_gap(self):
        with patch.object(self.current,'load_policy',self.current.original.load_policy):
            with self.assertRaisesRegex(AssertionError,'changed stack policy accepted'):
                self.reject(Path(self.tmp.name),'prior-alias','minimum_capacity_multiple',2)
        result=self.reject(Path(self.tmp.name),'current-validator','minimum_capacity_multiple',2)
        self.assertEqual(result['status'],'REJECT')


if __name__=='__main__':unittest.main()
