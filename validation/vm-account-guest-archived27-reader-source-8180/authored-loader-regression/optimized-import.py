from pathlib import Path
import hashlib
p=Path("/tmp/heptakernel-8180-guest-archived27-reader-source-01/checkout/tools/review_vm_account_guest_archived27_saved.py.in")
raw=p.read_bytes()
if len(raw)!=37408 or hashlib.sha256(raw).hexdigest()!="a82028e02cc1cc2618ad68f1dd3dc13cf0933e428cebc1f64ce7e4f79a20f8ec":
    raise SystemExit("Wrong complete source bytes")
exec(compile(raw,str(p),"exec",dont_inherit=True),{"__name__":"_authored_optimized_import","__file__":str(p),"__package__":None})
raise SystemExit("Unexpected optimized admission")
