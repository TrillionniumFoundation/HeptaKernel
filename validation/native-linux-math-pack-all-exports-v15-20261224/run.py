#!/usr/bin/env python3
"""Ordinary exact v15 pack: directly invoke all declared exports."""
import ctypes as C,hashlib,json,pathlib,struct,sys
sys.dont_write_bytecode=True
P=pathlib.Path
repo,pack=map(P,sys.argv[1:3]);repo=repo.resolve();pack=pack.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
lib=pack/'ordinary_math_v15.so';catalog=pack/'catalog.json'
assert sha(lib.read_bytes())=="6fbcbd0656c00eb25cb7ddc589eb733489c27e475fbe23c27dfb9dc67c62c6c8"
assert sha(catalog.read_bytes())=="5411cd35f02a2e586762c72bd747b465366c5c4b7135ca873d7c5019eab292b6"
cat=json.loads(catalog.read_text())['exports'];assert len(cat)==221
raw=(repo/'validation/native-linux-math-closure-v15-20261224/receipt.json').read_bytes();assert blob(raw)=="61849f43657bfaab738e8995b6a48b46ba0611f7";old=json.loads(raw)
l=C.CDLL(str(lib));T={'u64':C.c_uint64,'u32':C.c_uint32,'i64':C.c_int64,'i32':C.c_int32,'u8':C.c_uint8,'bool':C.c_bool};M=2**64-1;U=2**32-1
rows=[];seen=set();dig=hashlib.sha256()
def record(r):
 rows.append(r);dig.update(json.dumps(r,sort_keys=True).encode()+b'\n')
def scalar(name,args,expected,kind):
 d=cat[name];f=getattr(l,name);f.argtypes=[T[x] for x in d['hia_arguments']];f.restype=T[d['hia_result']]
 v=f(*args);assert v==expected,(name,args,v,expected)
 seen.add(name);record({'symbol':name,'args':args,'expected':expected,'actual':v,'case':kind})
def buf(name,payload,expected,kind):
 d=cat[name];assert d['hia_arguments']==['readbuf','mutbuf'] and d['hia_result']=='u64'
 f=getattr(l,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
 before=b'\x5d'*16+payload+b'\x6a'*16;i=C.create_string_buffer(before);sent=b'\x7b'*(len(expected)+16);o=C.create_string_buffer(sent)
 status=f(C.addressof(i)+16,len(payload),C.addressof(o)+8,len(expected))
 assert status==0 and i.raw==before+b'\0' and o.raw==sent[:8]+expected+sent[8+len(expected):]+b'\0',(name,status,o.raw.hex(),expected.hex())
 seen.add(name);record({'symbol':name,'input_hex':payload.hex(),'expected_output_hex':expected.hex(),'actual_status':status,'case':kind,'input_unchanged':True,'output_canaries_unchanged':True})
 before_out=o.raw;bad=f(C.addressof(i)+16,len(payload),C.addressof(o)+8,len(expected)-1)
 assert bad!=0 and i.raw==before+b'\0' and o.raw==before_out
 record({'symbol':name,'actual_status':bad,'case':'short_output_refusal','output_unchanged':True})
def q(*x):return struct.pack('<'+'Q'*len(x),*(v&M for v in x))
for r in old['smoke']:
 if 'args' in r:scalar(r['symbol'],r['args'],r['expected'],'historical_v15_smoke')
# Same original valid copied polynomial descriptor as full graph.
p32=struct.pack('<2iI3iI3i',3,1,2,1,2,1,0,0,0,1)
buf('native_linux_polynomial_calc32_linked_v1',p32,struct.pack('<i',1),'historical_v15_smoke')
missing=set(cat)-seen
# Independent elementary arithmetic values for previously uncalled exports in
# the combined graph. Existing per-function original C suites remain primary
# semantic evidence; this is one actual pack-level invocation per new entry.
cases={
'add_u64_u32_scalar_v1':([7,3],10),
'bits_per_32_v1':([8],4),
'bool_to_u64_v1':([True],1),
'check_add_i64_flag_v1':([2**63-1,1],True),
'check_add_u64_flag_v1':([M,1],True),
'check_shl_i64_flag_v1':([3,1],False),
'check_shl_result_u64_v1':([3,1],6),
'check_shl_u64_flag_v1':([M,1],True),
'check_sub_i64_flag_v1':([-2**63,1],True),
'check_sub_u64_flag_v1':([0,1],True),
'div64_u64_remainder_scalar_v1':([7,3],1),
'div64_u64_scalar_v1':([7,3],2),
'div_s64_remainder_scalar_v1':([-7,3],-1),
'div_s64_scalar_v1':([-7,3],-2),
'ffs32_v1':([8],4),
'ffs64_nonzero_v1':([8],3),
'fls64_nonzero_v1':([8],3),
'fls64_v1':([8],4),
'generic32_div64_s64_strict_ok_v1':([-7,3],True),
'generic32_div_s64_rem_v1':([-7,3],-1),
'ilog2_u32_fallback_v1':([8],3),
'int_sqrt32_v1':([81],9),
'integer_addsub_signed_overflow_v1':([6,2**31-1,1,2**31,M-(2**31-1),True],True),
'integer_addsub_wrap_v1':([M,1,True],0),
'integer_division_min_overflow_v1':([6,M-(2**31-1),M],True),
'integer_negative_v1':([7,M],True),
'intlog10_scalar_v1':([10],16777225),
'is_power_of_2_32_v1':([8],True),
'lcm32_linked_v1':([6,8],24),
'lcm32_v1':([6,8],24),
'lcm_not_zero64_linked_v1':([0,8],8),
'lcm_not_zero64_v1':([0,8],8),
'math64_round_mixed_flags_v1':([0,3,3,5,2],0),
'max3_value_linked_v1':([0,2,5,3],5),
'max3_value_v1':([0,2,5,3],5),
'max_t_value_linked_v1':([0,2,5],5),
'max_t_value_v1':([0,2,5],5),
'min3_value_linked_v1':([0,2,5,3],2),
'min3_value_v1':([0,2,5,3],2),
'min_not_zero_value_linked_v1':([0,0,5],5),
'min_not_zero_value_v1':([0,0,5],5),
'mul_u64_add_u64_div_u64_fit_linked_v1':([6,7,8,3],True),
'mul_u64_add_u64_div_u64_fit_scalar_v1':([6,7,8,3],True),
'mul_u64_add_u64_div_u64_generic_linked_v1':([6,7,8,3],16),
'mul_u64_add_u64_div_u64_generic_scalar_v1':([6,7,8,3],16),
'mul_u64_u32_add_u64_shr_scalar_v1':([6,7,8,1],25),
'mul_u64_u32_div_fit_scalar_v1':([6,7,3],True),
'mul_u64_u32_div_scalar_v1':([6,7,3],14),
'mul_u64_u32_shr_scalar_v1':([6,7,1],21),
'mult_frac_i32_domain_ok_v1':([7,3,2],True),
'mult_frac_i64_domain_ok_v1':([7,3,2],True),
'mult_frac_i64_strict_ok_v1':([7,3,2],True),
'mult_frac_i64_wrap_scalar_v1':([7,3,2],10),
'narrow_abs_diff_strict_ok_v1':([4,2,5],True),
'rounddown_pow2_32_value_v1':([17],16),
'rounddown_pow2_value_v1':([17],16),
'u128_max3_low_v1':([0,M,1,1,2,7],7),
'u128_min3_high_v1':([0,M,1,1,2,7],0)}
# Original independent fixed-point CORDIC coordinate arithmetic only.
sys.path.insert(0,str(repo/'tests'))
import test_linux_cordic_v1_native as cordic
ct,gen=cordic.verify_table();i,j=cordic.model(0,ct,gen)
cases['cordic_iq_packed_v1']=([0],cordic.pack(i,j))
# Basic unsigned reciprocal mathematical model, not advanced algorithm.
den=7;ell=(den-1).bit_length();m=((1<<32)*((1<<ell)-den)//den+1)&U;sh1=min(ell,1);sh2=max(ell-1,0)
cases['reciprocal_value_packed_v1']=([den],m|(sh1<<32)|(sh2<<40))
cases['reciprocal_divide_scalar_v1']=([17,m,sh1,sh2],2)
for n,(a,e) in cases.items():
 full='native_linux_'+n;assert full in missing;scalar(full,a,e,'new_joint_pack_smoke')
poly=q(3,1,2,1,2,1,0,0,0,1)
buffers={
'cordic_values_v1':(q(0),struct.pack('<2q',i,j)),
'div_u64_values_v1':(q(7,3),q(2,1)),
'int_log_v1':(q(1),q(0,0,0)),
'int_pow_v1':(q(3,4),q(81)),
'integer_overflow_values_v1':(q(0,1,2),q(3,0)),
'iter_div_u64_values_v1':(q(0,7,3),q(2,1)),
'math64_div_values_v1':(q(0,7,3),q(2,1)),
'math64_round_values_v1':(q(0,5,0,2),q(3,0)),
'math_abs_frac_values_v1':(q(0,7,3,2),q(10)),
'math_align_values_v1':(q(0,7,4),q(8,0)),
'mixed_integer_overflow_values_v1':(q(0,0,0,0,2,3),q(5,0)),
'narrow_math_values_v1':(q(0,7,3,2),q(10,0)),
'polynomial_calc_linked_v1':(poly,q(1)),
'polynomial_calc_v1':(poly,q(1)),
'rational_best_approximation_v1':(q(1,2,10,10),q(1,2)),
'reciprocal_div_values_v1':(q(0,17,den,0,0),q(m,sh1,sh2,2)),
'signed_mul_shift_values_v1':(q(0,-3,4,1),q(-6)),
'slow_prime_values_v1':(q(0,17),q(1)),
'wide_mul_div_linked_values_v1':(q(0,6,7,8,3),q(16,0)),
'wide_mul_div_values_v1':(q(0,6,7,8,3),q(16,0)),
'wide_mul_shift_values_v1':(q(0,6,7,0,1),q(21))}
for n,(p,e) in buffers.items():
 full='native_linux_'+n;assert full in missing;buf(full,p,e,'new_joint_pack_smoke')
assert seen==set(cat),(sorted(set(cat)-seen),sorted(seen-set(cat)))
actual_buffers={n for n,v in cat.items() if v['hia_arguments']==['readbuf','mutbuf']}
assert actual_buffers=={'native_linux_'+n for n in buffers}|{'native_linux_polynomial_calc32_linked_v1'}
assert len([r for r in rows if r['case']=='short_output_refusal'])==22
print(json.dumps({'pack_sha256':sha(lib.read_bytes()),'catalog_sha256':sha(catalog.read_bytes()),'historical_v15_receipt_blob':blob(raw),'unique_export_entries_actually_invoked_in_this_process':len(seen),'historical_v15_unique_smoke_symbols':len(cat)-len(missing),'new_joint_pack_smoke_symbols':len(missing),'native_calls':len(rows),'valid_buffer_entries':len(actual_buffers),'short_output_no_write_refusals':22,'records':rows,'transcript_sha256':dig.hexdigest(),'scope':'One actual user-space invocation per all 221 exported v15 entries, plus existing joint smoke fixtures and ordinary caller-owned copied-buffer positive and short-output no-write controls. Not exhaustive semantics, formal proof, actual kernel ABI, kernel memory/address, device, signal, state, or production replacement.'},indent=2,sort_keys=True))
