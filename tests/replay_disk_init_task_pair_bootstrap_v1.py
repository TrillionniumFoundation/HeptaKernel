#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recheck exact original producers, whole images and saved pair guest bytes."""
from pathlib import Path
import argparse,json,sys
if sys.flags.optimize or not __debug__:raise SystemExit('Pair replay requires assertions')
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_guest_disk_init_task_pair_bootstrap_v1 as guest


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    before=guest.identity(a.report);r=guest.verify(a.report);assert guest.identity(a.report)==before
    print(json.dumps(dict(status='PASS',report=before,guest_boots=r['guest_boots'],
        genuine_pair_publications=r['genuine_pair_publications'],missing_right_domain_refusals=r['missing_right_domain_refusals'],
        new_compiler_calls=0,new_subject_calls=0,new_guest_boots=0),sort_keys=True))


if __name__=='__main__':main()
