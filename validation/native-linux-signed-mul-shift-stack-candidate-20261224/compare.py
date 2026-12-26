#!/usr/bin/env python3
import pathlib,hashlib,sys
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
orig=root/'tests/test_linux_signed_mul_shift_v1_native.py';raw=orig.read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='b519fdffef41a6652858512f8ebd60ab71405b25'
s=raw.decode().replace("PROVIDER=ROOT/'src/linux_signed_mul_shift_scalar_v1.hepta'","PROVIDER=ROOT/'validation/native-linux-signed-mul-shift-stack-candidate-20261224/candidate.hepta'").replace("relp.count('R_X86_64_PLT32')==2 and relp.count(D)==2","relp.count('R_X86_64_PLT32')==1 and relp.count(D)==1").replace("{D:2,P:1}","{D:1,P:1}").replace("negated:u64 = int.sub.wrap(z,res)","result:u64 = int.sub.wrap(outbits,mask)").replace("negated:u64 = int.add.wrap(z,res)","result:u64 = int.add.wrap(outbits,mask)").replace("mag:u64 = int.sub.wrap(z,na)","mag:u64 = int.sub.wrap(toggled,mask)").replace("mag:u64 = int.add.wrap(z,na)","mag:u64 = int.add.wrap(toggled,mask)")
sys.path.insert(0,str(root/'tests'));exec(compile(s,str(orig),'exec'),{'__file__':str(orig),'__name__':'__main__'})
