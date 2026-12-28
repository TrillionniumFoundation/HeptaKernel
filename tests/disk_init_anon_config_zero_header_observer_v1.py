# Versioned pre-configuration observer; original source is retained below.
#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare bounded VM publication roots with independently supplied expectations.

Inputs are copied read-only guest observations. Only hardware A/D bits of
present PTEs are masked. Owned nonpresent leaves compare every bit, including
any A/D retained from the caller model's prior normal accesses. Unowned leaves
remain exact zero. Later states need an explicit independent caller model.
"""
from __future__ import annotations
import hashlib,struct
if not __debug__:raise SystemExit('Anonymous observation requires assertions')
sha=lambda raw:hashlib.sha256(raw).hexdigest()
words=lambda values:struct.pack('<'+'Q'*len(values),*values)
MAGIC=lambda text:int.from_bytes(text.encode(),'little')

def header_words(symbols):
 return [MAGIC('HKVMC001'),1,symbols['__kernel_start'],symbols['__kernel_end'],
  symbols['pml4'],symbols['pdpt'],symbols['kernel_pd'],symbols['user_pd'],
  symbols['anon_context'],40960,symbols['anon_pt_a'],symbols['anon_pt_b'],
  0x40200000,64,0xc01000,0x4000000,symbols['pmm_work'],12288,
  symbols['user_memory_work'],12288,4096,544,4096]+[0]*9

def observe(get,symbols,initialized,*,expected=None):
 assert initialized is False, "only a proven pre-configuration refusal is admitted"
 header=get('anon_context',256);assert header==bytes(256),'unpublished zero HIA configuration header'
 init=get('anon_init_state',16);assert init==words([int(initialized),0]),'exact init calls/status'
 if expected is None:
  if initialized:
   pool=struct.unpack('<16Q',get('pmm_work',128));claim=struct.unpack('<32Q',get('user_memory_work',256))
   state=[MAGIC('HKVMR001'),1,1,0,pool[4],pool[5],0,claim[7],0,0,0,0,0,0,0,0]
   book=[MAGIC('HKVM0001'),1,1,64]+[0]*64
  else:state=[0]*16;book=[0]*68
  expected=dict(state=state,book=book,tables=[[0]*512,[0]*512])
 else:
  assert initialized and set(expected).issubset({'state','book','tables','metadata'})
  assert set(expected)>={'state','book','tables'}
  state,book=expected['state'],expected['book']
 assert len(state)==16 and len(book)==68 and len(expected['tables'])==2
 state_raw=get('anon_state',128);book_raw=get('anon_book',544)
 assert state_raw==words(state),'complete VM publication state'
 assert book_raw==words(book),'complete official anonymous ownership book'
 if initialized:
  assert state[0]==MAGIC('HKVMR001') and state[1]==1 and state[2]>0 and state[3] in (0,1)
  assert book[:4]==[MAGIC('HKVM0001'),1,state[2],64]
  live=[x for x in book[4:] if x];assert len(set(live))==len(live)==state[6]
  assert state[12]+1==state[2]
 else:assert not any(state+book)
 tables=[];actual_tables={}
 for i,name in enumerate(('anon_pt_a','anon_pt_b')):
  raw=get(name,4096);actual=list(struct.unpack('<512Q',raw));wanted=expected['tables'][i];assert len(wanted)==512
  for index,(value,target) in enumerate(zip(actual,wanted,strict=True)):
   mask=0x60 if target&1 else 0
   assert value&~mask==target&~mask,('anonymous PTE',name,index,value,target)
  tables.append(dict(name=name,address=symbols[name],bytes=4096,sha256=sha(raw),all_512_entries_compared=True,
   expected_sha256=sha(words(wanted)),hardware_ad_bits_only_for_present_leaves=True,
   owned_nonpresent_ad_bits_compared_exactly=True))
  actual_tables[symbols[name]]=actual
 if initialized:
  active=symbols['anon_pt_a'] if state[3]==0 else symbols['anon_pt_b']
  active_expected=expected['tables'][state[3]]
  for index,(pa,target) in enumerate(zip(book[4:]+[0]*448,active_expected,strict=True)):
   if pa:
    assert target&~0x63==pa|(1<<63)|4,('owned anonymous PA/NX/user binding',index,pa,target)
    assert target&3 in (0,1,3),('owned anonymous permission pair',index,target)
   else:assert target==0,('unowned anonymous slot',index,target)
 else:active=None
 metadata=None
 if 'metadata' in expected:
  raw=get('pmm_metadata',4096);assert raw==expected['metadata'],'independent complete official PMM image'
  metadata=dict(bytes=4096,sha256=sha(raw),independent_complete_image=True)
 return dict(status='PASS',initialized=initialized,initialization_calls=int(initialized),
  header_sha256=sha(header),header_bytes_compared=256,init_state_sha256=sha(init),init_state_bytes_compared=16,
  state_words=state,state_sha256=sha(state_raw),state_bytes_compared=128,
  book_words=book,book_sha256=sha(book_raw),book_bytes_compared=544,book_frames=book[4:],
  live_pages=state[6] if initialized else 0,generation=state[2],published_transitions=state[12],
  active_table_address=active,tables=tables,table_bytes_compared=8192,
  actual_table_words=actual_tables,official_metadata=metadata,
  expectations_from_caller_model=True,private_staging_regions_not_independently_reconstructed=True,
  full_linux_acceptance='HOLD')

# Configuration zero-header derivation receipt.
from pathlib import Path as _Path
import json as _json

def source_binding():
 original = _Path(__file__).resolve().with_name("disk_init_anon_observer.py")
 raw = original.read_bytes()
 assert hashlib.sha256(raw).hexdigest() == "7866d631e755848dde175bc9d34ff1763f8b3f9c575d73cb5d9e20de358b73db"
 old_type = ' assert type(initialized) is bool\n'
 new_type = ' assert initialized is False, "only a proven pre-configuration refusal is admitted"\n'
 old_header = " header=get('anon_context',256);assert header==words(header_words(symbols)),'immutable VM header'\n"
 new_header = " header=get('anon_context',256);assert header==bytes(256),'unpublished zero HIA configuration header'\n"
 text = raw.decode("utf-8")
 assert text.count(old_type) == text.count(old_header) == 1
 derived = text.replace(old_type,new_type).replace(old_header,new_header)
 prefix = "# Versioned pre-configuration observer; original source is retained below.\n"
 marker = "\n# Configuration zero-header derivation receipt.\n"
 current = _Path(__file__).read_text()
 assert current.count(marker) == 1 and current.split(marker)[0] == prefix + derived
 assert derived.replace(new_type,old_type).replace(new_header,old_header) == text
 return dict(schema="heptakernel.production-anon-config-zero-header-observer.v1",
     status="SOURCE_DERIVATION_PASS", original_source=str(original),
     original_source_sha256=hashlib.sha256(raw).hexdigest(),
     derived_source_sha256=hashlib.sha256(current.encode()).hexdigest(),
     exact_reversible_edits=2, original_complete_source_preserved=True,
     admission_precondition="initialized is False after independently established early refusal",
     only_expected_data_difference=dict(symbol="anon_context",offset=0,bytes=256,expected="all zero"),
     original_init_counter_state_book_and_both_tables_checks_preserved=True,
     original_globals_modified=False, guest_bytes_modified=False)

if __name__ == "__main__":
 print(_json.dumps(source_binding(),sort_keys=True))
