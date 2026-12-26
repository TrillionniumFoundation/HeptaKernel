#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys,json,tarfile
HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parents[1]/'tools'))
import linux_kconfig_evaluated as fixed
import linux_uapi_syscall_number_aggregate as inventory
report,rows,text=inventory.aggregate([HERE.parent/'linux-uapi-syscall-constants-generated-cross2-20261224',
                                       HERE.parent/'linux-uapi-syscall-constants-generated-cross3-20261224'],
                                      HERE.parent/'linux-uapi-syscall-xtensa-text-observed-20261224')
if fixed.json_bytes(report)!=(HERE/'report.json').read_bytes():raise ValueError('exact aggregate report differs')
m=json.loads((HERE/'manifest.json').read_bytes());raw=(HERE/'tables.tar.xz').read_bytes()
if fixed.digest(raw)!=m['archive_sha256']:raise ValueError('aggregate table archive differs')
expect={'numeric-rows.json':fixed.json_bytes(rows),'held-xtensa-text-rows.json':fixed.json_bytes(text)}
with tarfile.open(HERE/'tables.tar.xz','r:xz') as t:
    members=t.getmembers()
    if len(members)!=2 or set(x.name for x in members)!=set(expect) or not all(x.isfile() for x in members):raise ValueError('table members')
    for x in members:
        raw=t.extractfile(x).read()
        if raw!=expect[x.name] or fixed.digest(raw)!=m['members'][x.name]:raise ValueError('exact table row bytes differ')
print(json.dumps({'status':'PASS_COMPLETE_BOUNDED_OBSERVED_NUMERIC_SCOPE_UNION','numeric':report['numeric_totals'],
                  'held_xtensa_text_rows':report['held_xtensa_text_only']['source_rows'],'target_execution':False}))
