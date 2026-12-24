"""Physical retained objects; replay census and rejection only, no dynamic re-test."""
import importlib.util,json,sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("v3",root/"tools/verify_linux_abi_value_export_ledger_v3.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def directories(pass_name):
    def d(name):return root.parent/("hk_"+name+"_20261224")/"build"/pass_name
    return ([d("compat_sysinfo_large_values"),d("sysinfo_remaining_pages"),d("compat_sysinfo_remaining_pages")],[d("mips64_compat_rlimit_values"),d("sparc64_compat_statfs64_values"),d("sparc64_compat_statfs32_values")])
def joint(v):
    return [root/"build"/f"v{v}_light"/c for c in ("cold_a","cold_b")]
def main():
    expected=json.loads((root/"compatibility/linux-abi-value-export-ledger-v3.json").read_bytes())
    for pass_name,rev in (("pass1",False),("pass2",True)):
        old,new=directories(pass_name)
        a,b,c=(joint(v)[::(-1 if rev else 1)] for v in (14,16,17))
        actual=m.build(root,[*a,*b,old],c,new)
        assert actual==expected
    old,new=directories("pass1")
    args=[*joint(14),*joint(16),old];v17=joint(17)
    rejected=[]
    for label,j,d in (("wrong prior provider",[joint(16)[0],v17[1]],new),("wrong same filename wrapper",v17,[new[0],new[2],new[1]]),("missing standalone",v17,new[:2])):
        try:m.build(root,args,j,d)
        except ValueError as e:rejected.append({"control":label,"rejected":str(e)})
        else:raise AssertionError("accepted "+label)
    print(json.dumps({"status":"PASS_READONLY_PHYSICAL_REVALIDATION","independent_cold_orders":2,"new_scope_count":3,"controls":rejected},sort_keys=True,indent=2))
if __name__=="__main__":main()
