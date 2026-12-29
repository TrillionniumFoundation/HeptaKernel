#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
from pathlib import Path
import sys,json
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/'tools'))
import linux_kconfig_evaluated as fixed
import linux_kconfig_observed_inventory as observation

qualified=['linux-kconfig-evaluated-x86-20261224','linux-kconfig-evaluated-arm-20261224',
           'linux-kconfig-evaluated-cross-20261224','linux-kconfig-evaluated-cross2-20261224',
           'linux-kconfig-evaluated-cross3-20261224','linux-kconfig-evaluated-cross4-20261224',
           'linux-kconfig-evaluated-um-20261224','linux-kconfig-evaluated-csky-20261224']
report=observation.assemble([HERE.parent/name for name in qualified],
                            HERE.parent/'linux-kconfig-evaluated-hexagon-hold-20261224',
                            HERE.parent/'linux-kconfig-evaluated-xtensa-hold-20261224')
if fixed.json_bytes(report)!=(HERE/'report.json').read_bytes():
    raise ValueError('observed structure inventory differs')
print(json.dumps({'status':'PASS_REJOINED_ORIGINAL_STRUCTURAL_OBSERVATION_WITH_TARGET_HOLDS',
                  'qualified':report['qualified_target_counts'],'observed':report['observed_original_config_counts']}))
