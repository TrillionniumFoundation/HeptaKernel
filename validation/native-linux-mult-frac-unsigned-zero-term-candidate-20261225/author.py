import pathlib,hashlib,sys,re
P=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(old).hexdigest()=='b3cdf9b65938e16d9cb7813ac5512bd1712749aa5f4c32a003d49b310a3040ae'
m=re.search(rb'^fn native_linux_mult_frac_u64_scalar_v1\([^\n]*\) -> \(u64\) effects\(trap\) entry\(start\)\n.*?^end\n',old,re.M|re.S);assert m
new=b'''fn native_linux_mult_frac_u64_scalar_v1(x:u64,n:u64,d:u64) -> (u64) effects(trap) entry(start)
block start(x:u64,n:u64,d:u64)
  zero:u64 = const() {"value":0}
  small:bool = compare.lt(x,d)
  branch small finish(zero,x,n,d) divide(x,n,d)
block divide(dx:u64,dn:u64,dd:u64)
  q:u64 = call(dx,dd) {"function":"native_linux_div64_u64_scalar_v1"}
  p:u64 = int.mul.wrap(q,dd)
  r:u64 = int.sub.wrap(dx,p)
  qprod:u64 = int.mul.wrap(q,dn)
  z:u64 = const() {"value":0}
  exact:bool = compare.eq(r,z)
  branch exact done(qprod) finish(qprod,r,dn,dd)
block finish(fq:u64,fr:u64,fn:u64,fd:u64)
  rprod:u64 = int.mul.wrap(fr,fn)
  part:u64 = call(rprod,fd) {"function":"native_linux_div64_u64_scalar_v1"}
  sum:u64 = int.add.wrap(fq,part)
  ret(sum)
block done(result:u64)
  ret(result)
end
'''
(P/'candidate.hepta').write_bytes(old[:m.start()]+new+old[m.end():])
