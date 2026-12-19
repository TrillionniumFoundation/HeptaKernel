import collections,hashlib,json,pathlib,re
p=pathlib.Path("/tmp/heptakernel-8180-ready-static-data-k-02/data-01/disassembly.stdout")
raw=p.read_bytes()
assert len(raw)==656037 and hashlib.sha256(raw).hexdigest()=="d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4"
ranges=[("f12",22013,23664),("f10",25073,27052),("f31",56698,57743)]
out={}
for name,start,end in ranges:
 rows=[]
 for line in raw.decode("ascii").splitlines():
  m=re.fullmatch(r"\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.+)",line)
  if m and start<=int(m[1],16)<end:
   rows.append({"at":int(m[1],16),"bytes":bytes.fromhex(m[2]).hex(),"assembly":m[3]})
 counts=collections.Counter(x["assembly"].split()[0] for x in rows)
 out[name]={"range":[start,end],"rows":len(rows),"mnemonics":dict(counts),"encodings":{op:sorted({x["bytes"] for x in rows if x["assembly"].split()[0]==op}) for op in counts if op not in {"mov","movabs","cmp","and","test","push","sub","jmp"}}}
print(json.dumps({"status":"SAVED_LISTING_ONLY_PREFIX_INVENTORY","decoder_calls":0,"target_calls":0,"prefixes":out},sort_keys=True))
