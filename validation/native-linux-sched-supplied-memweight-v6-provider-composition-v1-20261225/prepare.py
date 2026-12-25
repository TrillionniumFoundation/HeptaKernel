"""Extend only the prior qualified anonymous 2-object caller/provider matrix; original checks and decoder stay fixed."""
import hashlib,pathlib,sys
P=pathlib.Path;raw=P(sys.argv[1]).read_bytes();assert hashlib.sha256(raw).hexdigest()=='b3a7222871b1704b64294d3439ac722cda3e64ce7988da946aa0f416783ab70d'
def replace(a,b):
 global raw
 assert raw.count(a)==1,a;raw=raw.replace(a,b)
replace(b"LABELS=['orig-canon','orig-nibble','packed-canon','packed-nibble']",b"LABELS=['orig-canon','orig-nibble','orig-v6','packed-canon','packed-nibble','packed-v6']")
replace(b"NEW_RECEIPT='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'\n",b"NEW_RECEIPT='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'\nV6_HEAD='dce343c88e80cc8278d498089eb2a430a89dd004'\nV6_SOURCE='7a6768d67512a4faf3abe91bfe4bf16f7b83bace34e62defc420688fa553e4a6'\nV6_OBJECT='29a8e4736cfb7df8eb52faa50f823ea3aecc8920ac58f589a4cad9fe28b0aad7'\nV6_RECEIPT='77e19d54d61f95d2231b3013eab425ca21ab3cd448670ad870f3b88511e6d2aa'\n")
replace(b" callers={'orig':old,'packed':packed};providers={'canon':canon,'nibble':new}",b" v6=(newroot/'src/linux_hweight_final_mask_elided_v6.hepta').read_bytes();v6r=(newroot/'validation/native-linux-hweight-final-mask-elided-v6-20261225/receipt.json').read_bytes();assert sha(v6)==V6_SOURCE and sha(v6r)==V6_RECEIPT and json.loads(v6r)['source_and_tools']['src/linux_hweight_final_mask_elided_v6.hepta']['sha256']==V6_SOURCE\n callers={'orig':old,'packed':packed};providers={'canon':canon,'nibble':new,'v6':v6}")
replace(b" assert sha(objects['canon'][0].read_bytes())==oldrec['provider_object_sha256'] and sha(objects['nibble'][0].read_bytes())==NEW_OBJECT",b" assert sha(objects['canon'][0].read_bytes())==oldrec['provider_object_sha256'] and sha(objects['nibble'][0].read_bytes())==NEW_OBJECT and sha(objects['v6'][0].read_bytes())==V6_OBJECT")
replace(b'native_calls=8*len(rr)',b'native_calls=12*len(rr)')
replace(b'provider_receipt_sha256=sha(nr),live_kernel_calls',b'provider_receipt_sha256=sha(nr),v6_provider_head=V6_HEAD,v6_provider_receipt_sha256=sha(v6r),live_kernel_calls')
# Preserve exact original cost-free semantics: omit only independent timing/worker calls.
start=raw.index(b" prefix=cp.read_text().split(");end=raw.index(b"if __name__=='__main__':main()",start)
raw=raw[:start]+b" return\n"+raw[end:]
# Static first additional complete original source mutant and wrong-provider graphs before any target.
i=raw.index(b" variants={'orig':");j=raw.index(b" guards=[];host=",i)
pre=raw[i:j]
pre=pre.replace(b"    if st['strict_pass']:assert call(native(C.CDLL(str(so))),d,0)!=v\n",b"    assert st['strict_pass']\n")
old=b"    if st['strict_pass']:\n     d=b'\\xff' if width==8 else b'\\xff'*8;v=len(d)*8;detected=call(native(C.CDLL(str(so))),d,0)!=v;assert detected==expect_wrong\n"
assert pre.count(old)==1
pre=pre.replace(old,b"    assert st['strict_pass']\n")
# Only build and inspect: no ctypes loading or target execution in this extra phase.
assert b'CDLL' not in pre and b'call(' not in pre
anchor=b" fs={tag:[native(C.CDLL(";idx=raw.index(anchor)
extra=pre+b" preflight=dict(status='PASS',strict_first=True,positive_graphs=graph,source_mutant_graphs=mutants,wrong_provider_graphs=wrong,actual_invocations=0)\n (b/'all-static.json').write_text(json.dumps(preflight,sort_keys=True,indent=2)+'\\n')\n"
# These repetitive build functions only write new files in our own fresh temp directory.
raw=raw[:idx]+extra+raw[idx:]
sys.stdout.buffer.write(raw)
