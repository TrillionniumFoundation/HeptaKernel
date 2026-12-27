#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay committed guest bytes without trusting a pass summary."""
import gzip, hashlib, json, struct
from pathlib import Path
from pipe_guest_v1_scenario import *
V=Path(__file__).resolve().parents[1]/'validation/native-linux-pipe-guest-v1-20261224'
receipt=json.loads((V/'receipt.json').read_bytes())
for board in ('pc','q35'):
    raw=gzip.decompress((V/f'{board}.ipc.gz').read_bytes())
    observed=gzip.decompress((V/f'{board}.capture.gz').read_bytes())
    assert hashlib.sha256(raw).hexdigest()==receipt['guests'][board]['sha256']
    assert hashlib.sha256(observed).hexdigest()==receipt['guests'][board]['fault_observer_sha256']
    size=160+CTX+WINDOW;m=GuestModel();assert len(raw)==len(SCENARIO)*(8+2*size)
    assert observed.startswith(b'SCE01') and observed[-24:]==bytes([0xa5])*24
    meta=struct.unpack_from('<20Q',observed,5)
    assert meta[0]==6
    for i,(label,n,x,y,z,want,act,_) in enumerate(SCENARIO):
        off=i*(8+2*size);assert struct.unpack_from('<Q',raw,off)[0]==meta[14]-160
        before=raw[off+8:off+8+size];after=raw[off+8+size:off+8+2*size]
        user_action(m.user,act);assert before[160:160+CTX]==m.context() and before[160+CTX:]==m.user,label
        assert struct.unpack_from('<3Q',before,72)==(x,y,z) and struct.unpack_from('<Q',before,112)[0]==n
        assert struct.unpack_from('<Q',before,128)[0]==0x43 and struct.unpack_from('<Q',before,152)[0]==0x3b
        assert m.step(n,x,y,z)==want and struct.unpack_from('<q',after,112)[0]==want
        assert before[:112]==after[:112] and before[120:160]==after[120:160]
        assert after[160:160+CTX]==m.context() and after[160+CTX:]==m.user,label
    print(board,len(SCENARIO),'exact replay')
