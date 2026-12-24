#!/usr/bin/env python3
import pathlib,subprocess,sys
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
sys.path.insert(0,str(root/'tests'))
import test_linux_int_log_v1_native as test
old=test.SRC;first=root/'validation/native-linux-intlog-stack-candidate-20261224'
assert subprocess.check_output([sys.executable,str(first/'author.py'),str(old)])==(first/'candidate.hepta').read_bytes()
assert subprocess.check_output([sys.executable,str(here/'author.py'),str(first/'candidate.hepta')])==(here/'candidate.hepta').read_bytes()
verify=test.verify_table
def table():
 test.SRC=old
 try:return verify()
 finally:test.SRC=here/'candidate.hepta'
test.verify_table=table
test.main()
