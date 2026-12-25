#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose two separately authored ordinary copied-byte functions with exact source identity."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--encode-root',required=True,type=Path);p.add_argument('--check',action='store_true');a=p.parse_args();enc=(a.encode_root/'src/linux_base64_encode_stack_alt_v2.hepta').read_bytes();dec=(R/'src/linux_base64_decode_stream_v7.hepta').read_bytes();assert sha(enc)=='7225a5f49d17eb89281a623249443dc09bbbac30088f7b01dbf9347544478968';assert sha(dec)=='7fc5b61190f3011a382631cd015211e235b6aa6a9db8d0ca7bb62adfa07fb25d';anchor=b'fn native_linux_base64_decode_v1(';assert enc.count(anchor)==dec.count(anchor)==1 and enc.splitlines()[:2]==dec.splitlines()[:2];out=enc[:enc.index(anchor)]+dec[dec.index(anchor):];path=R/'src/linux_base64_stack_joint_v1.hepta'
 if a.check:assert path.read_bytes()==out
 else:path.write_bytes(out)
 print(sha(out))
if __name__=='__main__':main()
