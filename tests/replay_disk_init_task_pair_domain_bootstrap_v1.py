#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete saved genuine-pair/domain evidence without a new guest."""
import argparse, json
from pathlib import Path
import test_guest_disk_init_task_pair_domain_bootstrap_v1 as guest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    report = guest.verify(args.report)
    print(json.dumps(dict(status=report['status'], guest_boots=report['guest_boots'],
        genuine_domain_pairs=report['genuine_domain_pairs'],
        missing_right_domain_refusals=report['missing_right_domain_refusals'],
        new_compiler_calls=0, new_subject_calls=0, new_guest_boots=0), sort_keys=True))


if __name__ == '__main__':
    main()
