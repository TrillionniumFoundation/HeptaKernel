#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Data-driven stateless codepage extension, unchanged exhaustive reference engine."""
from linux_string_native_v1 import ROOT
import linux_nls_singlebyte_native_v1 as base
import json
ROSTER=ROOT/'compatibility/native-linux-nls-singlebyte-roster-v1.json'
def profiles():
    data=json.loads(ROSTER.read_text());assert data['schema']=='heptakernel.ordinary-single-byte-roster.v1' and data['linux_revision']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';p={k:(r['filename'],r['source_sha256'],r['git_blob'],r['reverse_pages']) for k,r in data['profiles'].items()}
    assert all(p[k]==v for k,v in base.PROFILES.items());return p
if __name__=='__main__':base.PROFILES=profiles();base.main()
