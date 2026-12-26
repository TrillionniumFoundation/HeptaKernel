"""Same radix estimator/corrections, one fused normalization/two-digit state machine."""
import pathlib,hashlib,sys
P=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(old).hexdigest()=='528124e769c74495bb8595eca3eb1e6fb4d1930829ae655a34e0ca734e57a7e8'
begin=old.index(b'block fit(fh:u64')
end=old.index(b'\nfn native_linux_mul_u64_u64_div_u64_scalar_v1',begin)
middle='''block fit(fh:u64,flw:u64,fdv:u64)
  good:bool = compare.lt(fh,fdv)
  step:u64 = const() {"value":32}
  branch good norm(fh,flw,fdv,step) overflow()
block overflow()
  sentinel:u64 = const() {"value":18446744073709551615}
  ret(sentinel)
block norm(nh:u64,nl:u64,nd:u64,ns:u64)
  z:u64 = const() {"value":0}
  stop:bool = compare.eq(ns,z)
  first:bool = const() {"value":false}
  branch stop digit_begin(nh,nl,nd,z,first) norm_step(nh,nl,nd,ns)
block norm_step(sh:u64,sl:u64,sd:u64,ss:u64)
  sixtyfour:u64 = const() {"value":64}
  rev:u64 = int.sub.wrap(sixtyfour,ss)
  upper:u64 = int.shr.checked(sd,rev)
  zero2:u64 = const() {"value":0}
  take:bool = compare.eq(upper,zero2)
  carry:u64 = int.shr.checked(sl,rev)
  hshift:u64 = int.shl.checked(sh,ss)
  high:u64 = bit.or(hshift,carry)
  low:u64 = int.shl.checked(sl,ss)
  divisor:u64 = int.shl.checked(sd,ss)
  hnext:u64 = select(take,high,sh)
  lnext:u64 = select(take,low,sl)
  dnext:u64 = select(take,divisor,sd)
  one:u64 = const() {"value":1}
  snext:u64 = int.shr.checked(ss,one)
  jump norm(hnext,lnext,dnext,snext)
block digit_begin(bh:u64,bl:u64,bd:u64,bq:u64,bphase:bool)
  bits:u64 = const() {"value":32}
  d1:u64 = int.shr.checked(bd,bits)
  guess:u64 = int.div.checked(bh,d1)
  prod:u64 = int.mul.wrap(guess,d1)
  rhat:u64 = int.sub.wrap(bh,prod)
  jump check(bh,bl,bd,bq,bphase,guess,rhat)
block check(ch:u64,cl:u64,cd:u64,cq:u64,cp:bool,cguess:u64,crhat:u64)
  base:u64 = const() {"value":4294967296}
  over_r:bool = compare.ge(crhat,base)
  branch over_r digit_finish(ch,cl,cd,cq,cp,cguess) check_q(ch,cl,cd,cq,cp,cguess,crhat)
block check_q(qh:u64,ql:u64,qd:u64,qq:u64,qp:bool,qguess:u64,qrhat:u64)
  base2:u64 = const() {"value":4294967296}
  over_q:bool = compare.ge(qguess,base2)
  branch over_q correct(qh,ql,qd,qq,qp,qguess,qrhat) product_test(qh,ql,qd,qq,qp,qguess,qrhat)
block product_test(ph:u64,pl:u64,pd:u64,pq:u64,pp:bool,pguess:u64,prhat:u64)
  bits2:u64 = const() {"value":32}
  mask:u64 = const() {"value":4294967295}
  d0:u64 = bit.and(pd,mask)
  lhs:u64 = int.mul.wrap(pguess,d0)
  digit:u64 = int.shr.checked(pl,bits2)
  rwide:u64 = int.shl.checked(prhat,bits2)
  rhs:u64 = bit.or(rwide,digit)
  too_large:bool = compare.gt(lhs,rhs)
  branch too_large correct(ph,pl,pd,pq,pp,pguess,prhat) digit_finish(ph,pl,pd,pq,pp,pguess)
block correct(kh:u64,kl:u64,kd:u64,kq:u64,kp:bool,kg:u64,kr:u64)
  one2:u64 = const() {"value":1}
  bits3:u64 = const() {"value":32}
  divhigh:u64 = int.shr.checked(kd,bits3)
  gnext:u64 = int.sub.wrap(kg,one2)
  rnext:u64 = int.add.wrap(kr,divhigh)
  jump check(kh,kl,kd,kq,kp,gnext,rnext)
block digit_finish(dh:u64,dl:u64,dd:u64,dq:u64,dp:bool,dg:u64)
  bits4:u64 = const() {"value":32}
  qhigh:u64 = int.shl.checked(dq,bits4)
  result:u64 = bit.or(qhigh,dg)
  branch dp done(result) next_digit(dh,dl,dd,result,dg)
block next_digit(xh:u64,xl:u64,xd:u64,xq:u64,xg:u64)
  bits5:u64 = const() {"value":32}
  u1:u64 = int.shr.checked(xl,bits5)
  hpart:u64 = int.shl.checked(xh,bits5)
  merged:u64 = bit.or(hpart,u1)
  mul:u64 = int.mul.wrap(xg,xd)
  rem:u64 = int.sub.wrap(merged,mul)
  more:u64 = int.shl.checked(xl,bits5)
  second:bool = const() {"value":true}
  jump digit_begin(rem,more,xd,xq,second)
block done(out:u64)
  ret(out)
end'''
(P/'candidate-fused.hepta').write_bytes(old[:begin]+middle.encode()+old[end:])
