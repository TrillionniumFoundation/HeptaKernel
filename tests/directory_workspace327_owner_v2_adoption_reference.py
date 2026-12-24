#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent physical layout and byte models for the isolated adoption guest.

These constants are a proposed backing layout until a linked ELF and actual
guest dump establish the addresses. Model functions never execute subjects.
"""
from __future__ import annotations
import struct
PAGE=4096
RESIDENT_FIRST,RESIDENT_END=0x100000,0x5de000
ADOPTION_TEXT_FIRST,ADOPTION_TEXT_LIMIT=0x300000,0x3f0000
BOOTSTRAP_TABLES=0x3f0000
ADOPTION_STACK_FIRST,ADOPTION_STACK_END=0x200000,0x210000
CPL3_STACK_FIRST,CPL3_STACK_END=0x220000,0x260000
CONTEXTS=(0x280000,0x2a0000)
CONTEXT_BYTES=122880
COPY_PAGES=(0x2c0000,0x2c3000)
COPY_GUARDS=(0x2c2000,0x2c5000)
RAW_FRAME=0x2f0000
IMAGES=(0x409000,0x410000)
INITIAL_REFERENCES=(0x417000,0x41d000)
ALIAS_CANDIDATES=(0x423000,0x429000)
LEASE_CONFIG,LEASE_STATE=0x43b000,0x43b080
CLAIM=0x43c000
PAIR,PAIR_WORK=0x443000,0x450000
BOOT=0x45e000
PAGING_CONFIGS=(0x462000,0x462040)
MAPPING_INPUT,MAPPING_RECORD,RAM_WORK=0x463000,0x49a000,0x4dd000
RETIREMENT_INPUT,RETIREMENT_RECORD=0x501000,0x550000
TRACE=0x4e3000
CONTROL=0x4f3000
LEASE_REFERENCES=(0x42f000,0x435000)
IMAGE_E820_REQUEST,IMAGE_E820_REPLY=0x4f4000,0x4f4c18
IMAGE_RESERVATION_REQUEST,IMAGE_RESERVATION_REPLY=0x4f5000,0x4f5800
PAYLOAD,PAYLOAD_BYTES,OWNER_BYTES=0x620000,1339392,1336192
PAYLOAD_GUARDS=(0x61f000,0x767000)
IMAGE_SNAPSHOT,IMAGE_SNAPSHOT_MAX=0x4000000,8388608
TABLE_BYTES,INITIAL_IMAGE_BYTES=24576,24704
CLAIM_BYTES,BOOT_BYTES,PAIR_BYTES,PAIR_WORK_BYTES=24640,16384,49408,53504
MAPPING_INPUT_BYTES,MAPPING_RECORD_BYTES,RAM_WORK_BYTES=221696,271104,24576
RETIREMENT_INPUT_BYTES,RETIREMENT_RECORD_BYTES=320320,369728
TRACE_BYTES=65536
MASK=(1<<64)-1

def words(*values):
    return struct.pack('<'+'Q'*len(values),*values)

def region(name,base,size):
    return dict(name=name,first=base,last=base+size,bytes=size)

def protected_regions():
    rows=[region('permanent-virtio-dma',0x400000,0x9000),region('permanent-virtio-device-page',0x500000,4096)]
    for n in range(2):
        rows.extend((region('actual-image-'+str(n),IMAGES[n],INITIAL_IMAGE_BYTES),
            region('initial-reference-'+str(n),INITIAL_REFERENCES[n],TABLE_BYTES),
            region('alias-candidate-'+str(n),ALIAS_CANDIDATES[n],TABLE_BYTES),
            region('lease-reference-'+str(n),LEASE_REFERENCES[n],TABLE_BYTES),
            region('paging-config-'+str(n),PAGING_CONFIGS[n],64)))
    rows.extend(region(*row) for row in (
        ('lease-config',LEASE_CONFIG,128),('lease-state',LEASE_STATE,256),
        ('claim',CLAIM,CLAIM_BYTES),('pair',PAIR,PAIR_BYTES),('pair-work',PAIR_WORK,PAIR_WORK_BYTES),
        ('boot',BOOT,BOOT_BYTES),('mapping-input',MAPPING_INPUT,MAPPING_INPUT_BYTES),
        ('mapping-record',MAPPING_RECORD,MAPPING_RECORD_BYTES),('ram-work',RAM_WORK,RAM_WORK_BYTES),
        ('retirement-input',RETIREMENT_INPUT,RETIREMENT_INPUT_BYTES),
        ('retirement-record',RETIREMENT_RECORD,RETIREMENT_RECORD_BYTES),('trace',TRACE,TRACE_BYTES),
        ('control',CONTROL,4096),('image-e820-request',IMAGE_E820_REQUEST,3096),
        ('image-e820-reply',IMAGE_E820_REPLY,16),('image-reservation-request',IMAGE_RESERVATION_REQUEST,1072),
        ('image-reservation-reply',IMAGE_RESERVATION_REPLY,16)))
    return tuple(rows)

def paging_config(slot):
    assert slot in (0,1)
    return words(1,RESIDENT_FIRST,RESIDENT_END,IMAGES[slot],COPY_PAGES[slot],COPY_GUARDS[slot],CONTEXTS[slot],slot)

def lease_config():
    return words(int.from_bytes(b'HKD327C1','little'),1,RESIDENT_END,
        *IMAGES,*LEASE_REFERENCES,CLAIM,PAYLOAD,PAYLOAD_BYTES,OWNER_BYTES,
        PAYLOAD_GUARDS[0],PAYLOAD_GUARDS[1],LEASE_STATE,0,0)

def layout():
    rows=protected_regions()
    assert all(0x400000<=r['first']<r['last']<=RESIDENT_END for r in rows)
    assert all(a['last']<=b['first'] or b['last']<=a['first']
        for index,a in enumerate(rows) for b in rows[index+1:]),rows
    assert LEASE_STATE%64==0 and len(lease_config())==128
    assert PAYLOAD+PAYLOAD_BYTES==PAYLOAD_GUARDS[1] and PAYLOAD_BYTES-OWNER_BYTES==3200
    assert IMAGE_SNAPSHOT>=0x4000000 and IMAGE_SNAPSHOT+IMAGE_SNAPSHOT_MAX==0x4800000
    assert all(p%PAGE==0 for p in (*IMAGES,*INITIAL_REFERENCES,*ALIAS_CANDIDATES,*LEASE_REFERENCES))
    external=[region('adoption-stack',ADOPTION_STACK_FIRST,ADOPTION_STACK_END-ADOPTION_STACK_FIRST),
        region('cpl3-stack',CPL3_STACK_FIRST,CPL3_STACK_END-CPL3_STACK_FIRST),
        *[region('context-'+str(n),CONTEXTS[n],CONTEXT_BYTES) for n in range(2)],
        *[region('copy-'+str(n),COPY_PAGES[n],8192) for n in range(2)],
        *[region('copy-guard-'+str(n),COPY_GUARDS[n],PAGE) for n in range(2)],
        region('raw-frame',RAW_FRAME,160),region('adoption-text-reservation',ADOPTION_TEXT_FIRST,ADOPTION_TEXT_LIMIT-ADOPTION_TEXT_FIRST),
        region('bootstrap-tables',BOOTSTRAP_TABLES,3*PAGE)]
    assert all(a['last']<=b['first'] or b['last']<=a['first']
        for index,a in enumerate(external) for b in external[index+1:])
    return dict(schema='heptakernel.directory327-owner-v2-adoption-layout.v3',
        status='DESIGNED_NOT_LINKED_OR_EXECUTED',protected_regions=rows,external_regions=external,
        resident_end=RESIDENT_END,actual_roots=list(IMAGES),initial_references=list(INITIAL_REFERENCES),
        alias_candidates=list(ALIAS_CANDIDATES),lease_references=list(LEASE_REFERENCES),
        lease_config=LEASE_CONFIG,lease_state=LEASE_STATE,claim=CLAIM,
        contexts=list(CONTEXTS),context_bytes=CONTEXT_BYTES,payload=PAYLOAD,payload_bytes=PAYLOAD_BYTES,
        owner_bytes=OWNER_BYTES,preserved_tail_bytes=3200,payload_guards=list(PAYLOAD_GUARDS),
        image_snapshot=IMAGE_SNAPSHOT,image_snapshot_max=IMAGE_SNAPSHOT_MAX,
        actual_E820_and_module_reservation_admission_required=True,
        initial_paging_whole_3072_words_and_actual_64_to_72MiB_translation_required=True,
        ordinary_stack_bound_transferred=False,guest_executions=0,default_runtime_adopted=False)
