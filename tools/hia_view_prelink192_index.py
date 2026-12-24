#!/usr/bin/env python3
"""Independent bounded neutral-only name-index metadata profile."""
import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import load_gate as native,sha
from hia_link_views_support import gate_call_guarded
import hia_view_prelink192_indegree as previous
LOCK=ROOT/'compatibility/hia-view-prelink192-index-ordinary-lock.json'
SOURCE=ROOT/'src/hia_view_prelink192_index.hepta'
def load_lock():
 old=previous.load_lock();d=json.loads(LOCK.read_bytes())
 assert d['schema']=='heptakernel.hia-view-prelink192-index-ordinary-lock.v1'
 assert sha(previous.LOCK.read_bytes())==d['base_lock_sha256'] and old['source_sha256']==d['base_source_sha256']
 for k in ('object_capacity','abi_record_capacity','output_bytes','workspace_bytes','maximum_input_bytes','maximum_object_bytes','compiler_sha256'):assert d[k]==old[k]
 assert d['temporary_name_index_gap']==[112736,129120] and d['slots']==2048 and d['slot_bytes']==8 and d['maximum_occupied_slots']==1024 and d['maximum_probe_steps']==1025
 assert d['temporary_gap_restored_on_all_resolver_returns'] and not d['original_profile_locks_replaced'] and not d['production_changed'] and d['whole_linux_acceptance']=='HOLD'
 assert sha(SOURCE.read_bytes())==d['source_sha256']
 return d
def load_gate(directory,compiler):
 d=load_lock();assert sha(Path(compiler).read_bytes())==d['compiler_sha256']
 lib,f,r=native(Path(directory),SOURCE,Path(compiler))
 assert r['source_sha256']==d['source_sha256'] and r['object_sha256']==d['object_sha256'] and r['loaded_complete_text_sha256']==d['text_sha256']
 assert load_lock()==d
 return lib,f,dict(r,profile=d['profile'])
def gate_call(function,raw):
 """Metadata-only caller must supply explicitly approved neutral test objects."""
 return gate_call_guarded(function,raw,output_size=1600,scratch_size=131072)
