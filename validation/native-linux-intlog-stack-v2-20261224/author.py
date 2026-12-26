#!/usr/bin/env python3
import hashlib,pathlib,sys
P=pathlib.Path;s=P(sys.argv[1]).read_text()
assert hashlib.sha256(s.encode()).hexdigest()=='ab9705f401803427870015dd379b61d63b74c3526dd35f499b856b2751321c87'
a=s.index('fn native_linux_intlog2_scalar_v1');b=s.index('fn native_linux_int_log_v1',a)
s=s[:a]+'''fn native_linux_intlog2_scalar_v1(value:u32) -> (u32) effects(trap) entry(start)
block start(value:u32)
  mode:bool = const() {"value":false}
  r:u32 = call(value,mode) {"function":"log_core"}
  ret(r)
end
fn native_linux_intlog10_scalar_v1(value:u32) -> (u32) effects(trap) entry(start)
block start(value:u32)
  mode:bool = const() {"value":true}
  r:u32 = call(value,mode) {"function":"log_core"}
  ret(r)
end
fn log_core(value:u32,mode:bool) -> (u32) effects(trap) entry(start)
block start(value:u32,mode:bool)
  w:u64 = int.cast(value) {"mode":"wrap"}
  zero:u64 = const() {"value":0}
  empty:bool = compare.eq(w,zero)
  msb:u64 = const() {"value":31}
  branch empty zero_result() normalize(w,msb,mode)
block zero_result()
  zr:u32 = const() {"value":0}
  ret(zr)
block normalize(nv:u64,nm:u64,md:bool)
  top:u64 = const() {"value":2147483648}
  more:bool = compare.lt(nv,top)
  branch more shift(nv,nm,md) interpolate(nv,nm,md)
block shift(sv:u64,sm:u64,sd:bool)
  one:u64 = const() {"value":1}
  shifted:u64 = int.shl.checked(sv,one)
  next_m:u64 = int.sub.wrap(sm,one)
  jump normalize(shifted,next_m,sd)
block interpolate(iv:u64,im:u64,id:bool)
  bits23:u64 = const() {"value":23}
  high:u64 = int.shr.checked(iv,bits23)
  mask8:u64 = const() {"value":255}
  idx:u64 = bit.and(high,mask8)
  table0:u64 = call(idx) {"function":"log_table"}
  one_i:u64 = const() {"value":1}
  next_raw:u64 = int.add.wrap(idx,one_i)
  next_idx:u64 = bit.and(next_raw,mask8)
  table1:u64 = call(next_idx) {"function":"log_table"}
  r:u32 = call(iv,im,table0,table1,id) {"function":"log_finish"}
  ret(r)
end
fn log_finish(iv:u64,im:u64,table0:u64,table1:u64,mode:bool) -> (u32) effects(trap) entry(start)
block start(iv:u64,im:u64,table0:u64,table1:u64,mode:bool)
  delta_raw:u64 = int.sub.wrap(table1,table0)
  mask16:u64 = const() {"value":65535}
  delta:u64 = bit.and(delta_raw,mask16)
  mask23:u64 = const() {"value":8388607}
  low:u64 = bit.and(iv,mask23)
  product:u64 = int.mul.wrap(low,delta)
  bits15:u64 = const() {"value":15}
  interpolation:u64 = int.shr.checked(product,bits15)
  bits24:u64 = const() {"value":24}
  integral:u64 = int.shl.checked(im,bits24)
  bits8:u64 = const() {"value":8}
  table_scaled:u64 = int.shl.checked(table0,bits8)
  sum:u64 = int.add.wrap(integral,table_scaled)
  total:u64 = int.add.wrap(sum,interpolation)
  result:u32 = int.cast(total) {"mode":"wrap"}
  branch mode scaled(result) done(result)
block scaled(l2:u32)
  logwide:u64 = int.cast(l2) {"mode":"wrap"}
  coefficient:u64 = const() {"value":646456993}
  prod:u64 = int.mul.wrap(logwide,coefficient)
  shift:u64 = const() {"value":31}
  q:u64 = int.shr.checked(prod,shift)
  r:u32 = int.cast(q) {"mode":"wrap"}
  jump done(r)
block done(dr:u32)
  ret(dr)
end
'''+s[b:]
a=s.index("fn native_linux_intlog2_scalar_v1")
b=s.index("fn log_finish",a)
c=s.index("fn log_core",a)
core=s[c:b]
core=core.replace("fn log_core(value:u32,mode:bool) -> (u32)","fn NAME(value:u32) -> (u32)").replace("block start(value:u32,mode:bool)","block start(value:u32)").replace("normalize(w,msb,mode)","normalize(w,msb)").replace("block normalize(nv:u64,nm:u64,md:bool)","block normalize(nv:u64,nm:u64)").replace("shift(nv,nm,md) interpolate(nv,nm,md)","shift(nv,nm) interpolate(nv,nm)").replace("block shift(sv:u64,sm:u64,sd:bool)","block shift(sv:u64,sm:u64)").replace("normalize(shifted,next_m,sd)","normalize(shifted,next_m)").replace("block interpolate(iv:u64,im:u64,id:bool)","block interpolate(iv:u64,im:u64)").replace('  r:u32 = call(iv,im,table0,table1,id)', '  mode:bool = const() {"value":MODE}\n  r:u32 = call(iv,im,table0,table1,mode)')
s=s[:a]+core.replace("NAME","native_linux_intlog2_scalar_v1").replace("MODE","false")+core.replace("NAME","native_linux_intlog10_scalar_v1").replace("MODE","true")+s[b:]
print(s,end='')
