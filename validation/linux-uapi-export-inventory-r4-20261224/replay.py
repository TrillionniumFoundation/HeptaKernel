#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys,json
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'tools'))
import linux_kconfig_evaluated as fixed
import linux_uapi_export_inventory as inventory
report=inventory.assemble([HERE.parent/'linux-uapi-export-evaluated-20261224',
                           HERE.parent/'linux-uapi-export-evaluated-cross2-20261224',
                           HERE.parent/'linux-uapi-export-evaluated-cross3-20261224',
                           HERE.parent/'linux-uapi-export-evaluated-cross4-20261224'])
if fixed.json_bytes(report)!=(HERE/'report.json').read_bytes():
    raise ValueError('exact cumulative UAPI inventory differs')
print(json.dumps({'status':'PASS_REJOINED_21_REAL_UAPI_EXPORTS','counts':report['counts']}))
