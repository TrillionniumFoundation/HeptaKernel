from pathlib import Path
import hashlib
p=Path("/workspace/scratch/8180d1087e74/pmm-weight-compile-01/observe_compile.py")
b=p.read_bytes()
assert len(b)==9869 and hashlib.sha256(b).hexdigest()=='87584bec12ea4ef5a91f82fd1373ce05ced05f581f7713508a40ac7ac08bc072'
exec(compile(b,str(p),'exec'),{'__name__':'__main__','__file__':str(p)})
