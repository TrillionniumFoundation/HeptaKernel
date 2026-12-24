#!/usr/bin/env python3
"""Additive new bit-scan registry entry; retain the unchanged ordinary native gate."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_time64_native as native

def main():
    # Only registry addition; existing loader, prelink, stack, snapshots and replay
    # remain unchanged, including original stack capacity and negative controls.
    native.COMPONENTS["bit_scan"]="linux_bit_scan_v1"
    return native.main()

if __name__=="__main__":
    main()
