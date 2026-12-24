#!/usr/bin/env python3
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import linux_time64_native as native
def main():
    native.COMPONENTS["find_bit"]="linux_find_bit_v1"
    return native.main()
if __name__=="__main__":main()
