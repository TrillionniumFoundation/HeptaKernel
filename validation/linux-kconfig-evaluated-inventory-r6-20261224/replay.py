#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rejoin the three preserved actual Kbuild result artifacts exactly."""
from pathlib import Path
import json
import sys
import tarfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'tools'))
import linux_kconfig_evaluated_inventory as inventory
import linux_kconfig_evaluated as fixed


def main():
    profiles=[];lexical=None
    for name in ('linux-kconfig-evaluated-x86-20261224','linux-kconfig-evaluated-cross-20261224','linux-kconfig-evaluated-arm-20261224','linux-kconfig-evaluated-cross2-20261224','linux-kconfig-evaluated-cross3-20261224','linux-kconfig-evaluated-cross4-20261224','linux-kconfig-evaluated-um-20261224','linux-kconfig-evaluated-csky-20261224'):
        rows,scope=inventory.read_profiles(inventory.read_evidence(HERE.parent/name))
        if lexical is None:lexical=scope
        elif lexical!=scope:raise ValueError('source scope differs')
        profiles.extend(rows)
    report,union,memberships=inventory.assemble(profiles,lexical)
    if fixed.json_bytes(report)!=(HERE/'report.json').read_bytes():raise ValueError('report differs')
    manifest=json.loads((HERE/'member-sha256.json').read_bytes());archive=HERE/'tables.tar.xz'
    if fixed.digest(archive.read_bytes())!=manifest['archive_sha256']:raise ValueError('archive hash differs')
    expected={'union.json':fixed.json_bytes(union),'memberships.json':fixed.json_bytes(memberships)}
    with tarfile.open(archive,'r:xz') as t:
        members=t.getmembers()
        if not all(m.isfile() for m in members) or len(members)!=2 or {m.name for m in members}!=set(expected):raise ValueError('table roster')
        for m in members:
            raw=t.extractfile(m).read()
            if raw!=expected[m.name] or fixed.digest(raw)!=manifest['members'][m.name]:raise ValueError('table bytes differ')
    print(json.dumps({'status':'PASS_REJOINED_63_ACTUAL_PROFILES','counts':report['counts']}))

if __name__=='__main__':main()
