#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys,json
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'tools'))
import linux_kconfig_evaluated as fixed
import linux_uapi_export_observed_inventory as observation
roots=['linux-uapi-export-evaluated-20261224','linux-uapi-export-evaluated-cross2-20261224',
       'linux-uapi-export-evaluated-cross3-20261224','linux-uapi-export-evaluated-cross4-20261224']
r=observation.assemble([HERE.parent/n for n in roots],HERE.parent/'linux-uapi-export-evaluated-hexagon-v60-20261224',
                       HERE.parent/'linux-uapi-export-observed-xtensa-20261224')
if fixed.json_bytes(r)!=(HERE/'report.json').read_bytes():raise ValueError('exact observation union differs')
print(json.dumps({'status':'PASS_REJOINED_OBSERVATION_ONLY_UAPI_ARCH_ROUTES','qualified':r['qualified_original_counts'],
                  'observed':r['observed_header_counts']}))
