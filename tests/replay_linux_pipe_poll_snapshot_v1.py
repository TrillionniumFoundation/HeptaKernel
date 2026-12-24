#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back the committed Dot transcript; this is saved evidence, not a new poll."""
import collections
import gzip
import hashlib
import json
from pathlib import Path

root=Path(__file__).resolve().parents[1]
v=root/'validation/native-linux-pipe-poll-v1-20261224'
receipt=json.loads((v/'receipt.json').read_bytes())
raw=gzip.decompress((v/'live-poll-transcript.json.gz').read_bytes())
assert hashlib.sha256(raw).hexdigest()==receipt['live_transcript_sha256']
assert hashlib.sha256((root/'src/linux_pipe_poll_snapshot_v1.hepta').read_bytes()).hexdigest()==receipt['hia_sha256']
assert hashlib.sha256((root/'compatibility/native-linux-pipe-poll-v1-source-lock.json').read_bytes()).hexdigest()==receipt['source_lock_sha256']
assert hashlib.sha256((root/'compatibility/native-linux-pipe-poll-snapshot-v1-abi.json').read_bytes()).hexdigest()==receipt['abi_contract_sha256']
rows=json.loads(raw)
assert len(rows)==receipt['live_poll_checks']==560
cases=collections.Counter()
for row in rows:
    h,t,limit,r,w,g,f,m=row['snapshot']
    occupancy=(h-t)&0xffffffff
    mask=0
    if m&1:
        mask|=0x41 if h!=t else 0
        mask|=0x10 if w==0 and g!=f else 0
    if m&2:
        mask|=0x104 if occupancy<limit else 0
        mask|=0x08 if r==0 else 0
    assert row['occupancy']==occupancy and row['mask']==mask
    cases[row['case']]+=1
for key in ['anon-partial-slot-held','anon-last-reader-full','anon-last-writer-buffered',
            'fifo-old-reader-hup','fifo-new-reader-hup-suppressed','fifo-rdwr-buffered']:
    assert cases[key]==8
assert receipt['native_cold_objects_identical'] and receipt['snapshot_cases']==11596
assert receipt['shape_refusals_preserved']==280 and receipt['width_refusals_preserved']==112
assert receipt['protected_page_calls']==6 and len(receipt['compiled_mutants_detected'])==6
assert receipt['stack_receipt']==json.loads((v/'stack-receipt.json').read_bytes())
print(json.dumps({'status':'PASS','saved_poll_rows':len(rows),'label_counts':dict(sorted(cases.items())),
                  'live_calls_made':0,'native_calls_made':0,'scope':'saved transcript readback'},sort_keys=True))
