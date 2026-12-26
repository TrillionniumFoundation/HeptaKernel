"""Construct two-digit normalized radix 2^32 unsigned ordinary quotient."""
import pathlib,hashlib,sys
P=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(old).hexdigest()=='528124e769c74495bb8595eca3eb1e6fb4d1930829ae655a34e0ca734e57a7e8'
begin=old.index(b'block fit(fh:u64')
end=old.index(b'\nfn native_linux_mul_u64_u64_div_u64_scalar_v1',begin)
middle='''block fit(fh:u64,flw:u64,fdv:u64)
  good:bool = compare.lt(fh,fdv)
  branch good normalize(fh,flw,fdv) overflow()
block overflow()
  sentinel:u64 = const() {"value":18446744073709551615}
  ret(sentinel)
block normalize(nh:u64,nl:u64,nd:u64)
  shift:u64 = call(nd) {"function":"wide_norm_shift"}
  zero2:u64 = const() {"value":0}
  no_shift:bool = compare.eq(shift,zero2)
  branch no_shift digits(nh,nl,nd) shift_words(nh,nl,nd,shift)
block shift_words(sh:u64,sl:u64,sd:u64,ss:u64)
  sixtyfour:u64 = const() {"value":64}
  back:u64 = int.sub.wrap(sixtyfour,ss)
  carry:u64 = int.shr.checked(sl,back)
  hpart:u64 = int.shl.checked(sh,ss)
  nhigh:u64 = bit.or(hpart,carry)
  nlow:u64 = int.shl.checked(sl,ss)
  divisor:u64 = int.shl.checked(sd,ss)
  jump digits(nhigh,nlow,divisor)
block digits(dh:u64,dl:u64,dd:u64)
  bits:u64 = const() {"value":32}
  mask:u64 = const() {"value":4294967295}
  d1:u64 = int.shr.checked(dd,bits)
  d0:u64 = bit.and(dd,mask)
  u1:u64 = int.shr.checked(dl,bits)
  u0:u64 = bit.and(dl,mask)
  q1:u64 = call(dh,u1,d1,d0) {"function":"wide_radix_digit"}
  hshift:u64 = int.shl.checked(dh,bits)
  nmid:u64 = bit.or(hshift,u1)
  prod:u64 = int.mul.wrap(q1,dd)
  rem:u64 = int.sub.wrap(nmid,prod)
  q0:u64 = call(rem,u0,d1,d0) {"function":"wide_radix_digit"}
  qhigh:u64 = int.shl.checked(q1,bits)
  result:u64 = bit.or(qhigh,q0)
  ret(result)
end
fn wide_norm_shift(d:u64) -> (u64) effects(trap) entry(start)
block start(d:u64)
  initial:u64 = const() {"value":0}
  step:u64 = const() {"value":32}
  jump loop(d,initial,step)
block loop(lword:u64,lcount:u64,lstep:u64)
  zero:u64 = const() {"value":0}
  done:bool = compare.eq(lstep,zero)
  branch done finish(lcount) scan(lword,lcount,lstep)
block scan(sw:u64,sc:u64,ss:u64)
  sixtyfour:u64 = const() {"value":64}
  rev:u64 = int.sub.wrap(sixtyfour,ss)
  high:u64 = int.shr.checked(sw,rev)
  zero2:u64 = const() {"value":0}
  low:bool = compare.eq(high,zero2)
  shifted:u64 = int.shl.checked(sw,ss)
  added:u64 = int.add.wrap(sc,ss)
  word:u64 = select(low,shifted,sw)
  count:u64 = select(low,added,sc)
  one:u64 = const() {"value":1}
  next:u64 = int.shr.checked(ss,one)
  jump loop(word,count,next)
block finish(out:u64)
  ret(out)
end
fn wide_radix_digit(hi:u64,digit:u64,d1:u64,d0:u64) -> (u64) effects(trap) entry(start)
block start(hi:u64,digit:u64,d1:u64,d0:u64)
  quotient:u64 = int.div.checked(hi,d1)
  product:u64 = int.mul.wrap(quotient,d1)
  rhat:u64 = int.sub.wrap(hi,product)
  jump check(quotient,rhat,digit,d1,d0)
block check(cq:u64,cr:u64,cu:u64,cd1:u64,cd0:u64)
  base:u64 = const() {"value":4294967296}
  over_r:bool = compare.ge(cr,base)
  branch over_r done(cq) check_q(cq,cr,cu,cd1,cd0)
block check_q(qq:u64,qr:u64,qu:u64,qd1:u64,qd0:u64)
  base2:u64 = const() {"value":4294967296}
  over_q:bool = compare.ge(qq,base2)
  branch over_q correct(qq,qr,qu,qd1,qd0) product_test(qq,qr,qu,qd1,qd0)
block product_test(pq:u64,pr:u64,pu:u64,pd1:u64,pd0:u64)
  bits:u64 = const() {"value":32}
  lhs:u64 = int.mul.wrap(pq,pd0)
  rwide:u64 = int.shl.checked(pr,bits)
  rhs:u64 = bit.or(rwide,pu)
  too_large:bool = compare.gt(lhs,rhs)
  branch too_large correct(pq,pr,pu,pd1,pd0) done(pq)
block correct(kq:u64,kr:u64,ku:u64,kd1:u64,kd0:u64)
  one:u64 = const() {"value":1}
  qnext:u64 = int.sub.wrap(kq,one)
  rnext:u64 = int.add.wrap(kr,kd1)
  jump check(qnext,rnext,ku,kd1,kd0)
block done(out:u64)
  ret(out)
end'''
(P/'candidate.hepta').write_bytes(old[:begin]+middle.encode()+old[end:])
