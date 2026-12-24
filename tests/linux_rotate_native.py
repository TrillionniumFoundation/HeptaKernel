#!/usr/bin/env python3
"""Add the rotate candidate to the unchanged native evidence runner."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_time64_native as native
def main():
    native.COMPONENTS["rotate"]="linux_rotate_v1"
    return native.main()
if __name__=="__main__":
    main()
