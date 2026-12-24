#!/usr/bin/env python3
"""Exact fixed historical slow-prime test with an isolated alternate scalar provider."""
import hashlib, pathlib, sys
P=pathlib.Path
original=P(sys.argv.pop(1)).resolve()
candidate=P(sys.argv.pop(1)).resolve()
raw=original.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='01c776878d7d8bb4facb85eb6b04150a8fcfef46d990c5caec335f33add05548'
s=raw.decode()
def patch(a,b):
 global s
 assert s.count(a)==1,a
 s=s.replace(a,b)
patch("PROVIDER=ROOT/'src/linux_slow_prime_scalar_v1.hepta'", "PROVIDER=Path("+repr(str(candidate))+")")
patch("pr.count('R_X86_64_PLT32')==1 and pr.count(D)==1", "pr.count('R_X86_64_PLT32')==2 and pr.count(D)==2")
patch(r"block found(fx:u64)\n  ret(fx)",r"block done(v:u64)\n  ret(v)")
patch(r"block found(fx:u64)\n  one_wrong:u64",r"block done(v:u64)\n  one_wrong:u64")
patch("int.sub.wrap(fx,one_wrong)","int.sub.wrap(v,one_wrong)")
sys.path.insert(0,str(original.parent))
exec(compile(s,str(original),'exec'),{'__file__':str(original),'__name__':'__main__'})
