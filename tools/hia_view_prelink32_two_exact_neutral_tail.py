#!/usr/bin/env python3
"""Separate exact two-object neutral-only metadata gate."""
import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import load_gate as native,sha
from hia_link_views_support import gate_call_guarded
import hia_view_prelink32_exact_neutral_tail as previous
LOCK=ROOT/'compatibility/hia-view-prelink32-two-exact-neutral-tail-lock.json'
SOURCE=ROOT/'src/hia_view_prelink32_two_exact_neutral_tail.hepta'
REVIEW=ROOT/'validation/native-hia-view-prelink32-two-exact-neutral-tail-v1-20261224/reviewed-dispatch-object.hex'
def load_lock():
 old=previous.load_lock();d=json.loads(LOCK.read_bytes())
 assert d['schema']=='heptakernel.hia-view-prelink32-two-exact-neutral-tail-lock.v1'
 assert sha(previous.LOCK.read_bytes())==d['base_lock_sha256'] and old['source_sha256']==d['base_source_sha256']
 for k in ('object_capacity','abi_record_capacity','output_bytes','workspace_bytes','maximum_input_bytes','maximum_object_bytes','compiler_sha256'):assert d[k]==old[k]
 assert old['reviewed_neutral_object_sha256']==d['prior_reviewed_object_sha256']
 b=bytes.fromhex(REVIEW.read_text());assert len(b)==d['new_reviewed_object_bytes']==9608 and sha(b)==d['new_reviewed_object_sha256']
 assert d['new_reviewed_relocation_offsets']==[99,116,144,167,187,210,230,247] and d['whole_object_exact_le64_comparisons']==1201 and d['exact_constant_runs']==341
 assert not d['unknown_e9_admitted'] and not d['original_profile_locks_replaced'] and not d['production_changed'] and d['whole_linux_acceptance']=='HOLD'
 assert sha(SOURCE.read_bytes())==d['source_sha256']
 return d
def load_gate(directory,compiler):
 d=load_lock();assert sha(Path(compiler).read_bytes())==d['compiler_sha256']
 lib,f,r=native(Path(directory),SOURCE,Path(compiler))
 assert r['source_sha256']==d['source_sha256'] and r['object_sha256']==d['object_sha256'] and r['loaded_complete_text_sha256']==d['text_sha256']
 assert load_lock()==d;return lib,f,dict(r,profile=d['profile'])
def gate_call(function,raw):
 return gate_call_guarded(function,raw,output_size=320,scratch_size=65536)
