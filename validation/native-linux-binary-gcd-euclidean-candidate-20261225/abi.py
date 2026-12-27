import pathlib,sys,subprocess,tempfile,struct,hashlib,json
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve()
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(C.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
 d=pathlib.Path(tmp);v=[]
 for i,s in enumerate([R/'hk_math_values_20261224/ordinary_math_v23_remote_sources/src/linux_binary_gcd_values_scalar_v1.hepta',P/'candidate.hepta']):
  b=subprocess.check_output([str(C)],input=s.read_bytes(),env={'PATH':''});o=d/f'{i}.o';o.write_bytes(b)
  a=d/f'{i}.bin';subprocess.check_call(['objcopy','--dump-section','.hia.abi='+str(a),str(o),str(d/'copy.o')])
  r=a.read_bytes();assert r[:8]==b'HIALVW01';version,n,stride=struct.unpack_from('<QQQ',r,8);assert version==1 and stride==320
  records=[r[32+j*stride:32+(j+1)*stride] for j in range(n)]
  v.append((sha(b),records))
 exp=lambda rs:sorted(r for r in rs if struct.unpack_from('<Q',r)[0]==2)
 assert len(exp(v[0][1]))==2 and exp(v[0][1])==exp(v[1][1])
 print(json.dumps({'old_records':len(v[0][1]),'new_records':len(v[1][1]),'exact_export_records_sha256':sha(b''.join(exp(v[1][1]))),'exports_byte_equal':2,'old_object':v[0][0],'new_object':v[1][0]},indent=2))
