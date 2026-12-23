#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Re-read saved retained-image snapshot guest observations without booting a guest."""
import argparse,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_guest_disk_init_task_pair_image_snapshot_v1 as subject
p=argparse.ArgumentParser();p.add_argument('--report',required=True,type=Path);a=p.parse_args()
r=subject.verify(a.report)
print(json.dumps(dict(status=r['status'],original_guest_boots=r['guest_boots'],original_snapshot_calls=r['actual_snapshot_calls'],new_guest_boots=0,new_native_calls=0),sort_keys=True))
