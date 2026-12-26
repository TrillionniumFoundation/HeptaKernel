#!/usr/bin/env python3
"""Small whole-candidate ordinary x86-64 link check; not a kernel build."""
import argparse, ctypes as C, hashlib, json, pathlib, re, subprocess, tempfile, struct
P=pathlib.Path
HEAD="2c849f7913840d7b34e8757671a2030caa0ac7f7"
PIN="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
def sha(b): return hashlib.sha256(b).hexdigest()
def run(*a): return subprocess.check_output(a,text=True)
p=argparse.ArgumentParser()
p.add_argument("checkout",type=P); p.add_argument("compiler",type=P); p.add_argument("external_fls",type=P)
a=p.parse_args(); root=a.checkout.resolve(); cc=a.compiler.resolve()
assert sha(cc.read_bytes())==PIN
assert run("git","-C",str(root),"rev-parse","HEAD").strip()==HEAD
paths=P(__file__).with_name("paths.txt").read_text().splitlines()
assert len(paths)==len(set(paths))==91
external="external/pr434/src/linux_bit_scan_v1.hepta"
paths.append(external)
def source(path): return a.external_fls if path==external else root/path
sources={}; exports={}; imports={}
pat=r"^fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)"
imp=r"^import (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\)"
def sig(args,res,eff): return [args,res,eff]
for path in paths:
    b=source(path).read_bytes(); s=b.decode()
    blob=("f64c03a973f19778d7dfe33166de4872fdf054fc" if path==external else run("git","-C",str(root),"rev-parse","HEAD:"+path).strip())
    assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==blob
    names=re.search(r"^exports\((.*?)\)",s,re.M).group(1).split(",")
    fns={name:sig(",".join(t.split(":")[1] for t in args.split(",") if t),res,eff)
         for name,args,res,eff in re.findall(pat,s,re.M)}
    for name in names:
        assert name not in exports
        exports[name]=(path,fns[name])
    imports[path]={name:sig(args,res,eff) for name,args,res,eff in re.findall(imp,s,re.M)}
    sources[path]={"blob":blob,"sha256":sha(b),"exports":names}
edges=[]
for path,values in imports.items():
    for name,v in values.items():
        provider,w=exports[name]; assert v==w and provider!=path
        edges.append({"caller":path,"symbol":name,"provider":provider,"signature":v})
def visit(path,prev):
    assert path not in prev
    for name in imports[path]: visit(exports[name][0],prev+[path])
for path in sources: visit(path,[])
with tempfile.TemporaryDirectory() as d:
    d=P(d); objects=[]
    for i,path in enumerate(paths):
        ob=d/f"{i:02d}.o"
        ob.write_bytes(subprocess.check_output([str(cc)],input=source(path).read_bytes(),env={"PATH":""}))
        objects.append(str(ob)); sources[path]["object_sha256"]=sha(ob.read_bytes())
        if path==external: assert sources[path]["object_sha256"]=="940d6703e47bf1a153a46b732b32a9002f530f560d08519e19332606368b176a"
        actual={line.split()[-1] for line in run("nm","-u",str(ob)).splitlines() if line.strip()}
        assert actual==set(imports[path]),(path,actual,set(imports[path]))
        rel=run("readelf","-Wr",str(ob))
        counts={name:sum("R_X86_64_PLT32" in line and re.search(r"\b"+name+r"\b",line)!=None for line in rel.splitlines()) for name in actual}
        assert all(counts.values()),(path,counts)
        sources[path]["plt32_import_counts"]=dict(sorted(counts.items()))
    smoke=[]
    typ={"u64":C.c_uint64,"i64":C.c_int64,"u32":C.c_uint32,"i32":C.c_int32,"u8":C.c_uint8,"bool":C.c_bool}
    M=2**64-1
    cases=[
      ("native_linux_gcd32_v1",[48,18],6),("native_linux_gcd64_v1",[48,18],6),
      ("native_linux_lcm64_v1",[48,18],144),("native_linux_lcm_not_zero32_v1",[0,18],18),
      ("native_linux_int_sqrt64_v1",[M],2**32-1),
      ("native_linux_reciprocal_scale_v1",[M,M],2**32-2),
      ("native_linux_int_pow_scalar_v1",[13,7],13**7),
      ("native_linux_intlog2_scalar_v1",[8],3<<24),
      ("native_linux_div_u64_scalar_v1",[M,7],M//7),
      ("native_linux_div_u64_remainder_scalar_v1",[M,7],M%7),
      ("native_linux_div64_s64_scalar_v1",[-19,3],-6),
      ("native_linux_div64_s64_remainder_scalar_v1",[-19,3],-1),
      ("native_linux_slow_is_prime_number_v1",[1],True),
      ("native_linux_slow_next_prime_number_v1",[0],1),
      ("native_linux_wide_product_low_v1",[M,M,1],2),
      ("native_linux_wide_product_high_v1",[M,M,1],M-1),
      ("native_linux_mul_u64_u64_div_u64_scalar_v1",[M,M,M],M),
      ("native_linux_mul_u64_u64_div_u64_linked_v1",[M,M,M],M),
      ("native_linux_mul_u64_u64_shr_scalar_v1",[M,M,64],M-1),
      ("native_linux_mul_s64_u64_shr_scalar_v1",[-8,3,1],M-11),
      ("native_linux_mult_frac_u64_scalar_v1",[13,3,7],5),
      ("native_linux_mul_u32_u32_scalar_v1",[2**32-1,2**32-1],(2**32-1)**2),
      ("native_linux_check_mul_u64_flag_v1",[M,2],True),
      ("native_linux_check_mul_i64_flag_v1",[-2**63,-1],True),
      ("native_linux_lcm64_linked_v1",[48,18],144),
      ("native_linux_lcm_not_zero32_linked_v1",[0,18],18),
      ("native_linux_type_min_bits_v1",[7],2**63),
      ("native_linux_type_max_bits_v1",[8],1),
      ("native_linux_type_overflows_value_v1",[255,0,4],1),
      ("native_linux_narrow_abs_scalar_v1",[0,128],128),
      ("native_linux_narrow_abs_diff_scalar_v1",[0,127,128],255),
      ("native_linux_narrow_abs_strict_ok_v1",[4,2**31],False),
      ("native_linux_ilog2_u64_fallback_v1",[0],-1),
      ("native_linux_ilog2_literal_value_v1",[0],0),
      ("native_linux_is_power_of_2_v1",[2**63],True),
      ("native_linux_roundup_pow2_value_v1",[2**63],2**63),
      ("native_linux_roundup_pow2_value_v1",[2**63+1],0),
      ("native_linux_order_base_2_v1",[M],64),
      ("native_linux_bits_per_v1",[M],64),
      ("native_linux_max_pow2_factor_u32_v1",[1],1),
      ("native_linux_fls32_v1",[2**31],32),
      ("native_linux_min_t_value_v1",[4,128,0],M-127),
      ("native_linux_min_t_value_linked_v1",[4,128,0],M-127),
      ("native_linux_clamp_t_value_v1",[0,5,9,2],2),
      ("native_linux_clamp_t_value_linked_v1",[0,5,9,2],2),
      ("native_linux_round_closest_mixed_flags_v1",[6,6,2**31-1,2],4),
      ("native_linux_round_closest_mixed_flags_linked_v1",[6,6,2**31-1,2],4),
      ("native_linux_round_closest_mixed_kernel_value_v1",[7,7,11,3],4),
      ("native_linux_round_closest_mixed_kernel_value_linked_v1",[7,7,11,3],4),
      ("native_linux_integer_common_kind_v1",[2,7],7),
      ("native_linux_integer_normalize_v1",[4,128],M-127),
      ("native_linux_round_up_mixed_flags_v1",[6,6,2**31-1,2],4),
      ("native_linux_round_up_mixed_kernel_value_v1",[7,7,6,3],2),
      ("native_linux_generic32_div_s64_v1",[-2**63,-1],-2**63),
      ("native_linux_generic32_div64_s64_v1",[-2**63,-1],-2**63),
      ("native_linux_generic32_div_s64_strict_ok_v1",[-2**63,-1],False),
      ("native_linux_generic32_div64_s64_rem_v1",[-19,3],-1),
      ("native_linux_rational_best_approximation32_packed_v1",[31415,10000,255,31],(7<<32)|22),
      ("native_linux_rational_best_approximation32_packed_v1",[1,2**32-1,1,2**31],1<<32),
      ("native_linux_roundup_pow2_32_value_v1",[2**31],2**31),
      ("native_linux_roundup_pow2_32_value_v1",[2**31+1],0),
      ("native_linux_order_base_2_32_v1",[2**32-1],32),
      ("native_linux_mult_frac_i32_strict_ok_v1",[2**31-1,2,1],False),
      ("native_linux_mult_frac_i32_wrap_scalar_v1",[2**31-1,2,1],-2),
      ("native_linux_mult_frac_u32_scalar_v1",[13,3,7],5),
      ("native_linux_slow_is_prime_number32_v1",[1],True),
      ("native_linux_slow_next_prime_number32_v1",[2**32-2],2**32-1),
      ("native_linux_binary_gcd32_value_v1",[48,18],6),
      ("native_linux_binary_gcd64_value_v1",[12,12],12),
      ("native_linux_mul_u64_long_add_u64_lo16_value_v1",[M,2**32-1,1],M-(2**32-1)+2),
      ("native_linux_mul_u64_long_add_u64_hi16_value_v1",[M,2**32-1,1],2**32-2),





      ("native_linux_mult_frac_mixed_flags_v1",[2,7,6,2**31,(-2**32)&M,M],8),
      ("native_linux_mult_frac_mixed_kernel_value_v1",[0,0,0,5,3,2],7),
      ("native_linux_minmax_mixed_flags_v1",[0,0,4,0],0),
      ("native_linux_minmax_mixed_flags_v1",[0,2,6,0],2),
      ("native_linux_minmax_mixed_value_v1",[0,0|(4<<4),255,255,0],M),
      ("native_linux_castable_type_projection_v1",[0,0,0,M],1),
      ("native_linux_castable_type_projection_v1",[1,0,4,255],0),
      ("native_linux_overflows_type_projection_v1",[1,0,8,1],3),
      ("native_linux_overflows_type_projection_v1",[0,0,4,255],1),
      ("native_linux_uminmax_value_v1",[1,4,0,255,1],2**32-1),
      ("native_linux_uminmax_value_v1",[0,7,4,M,255],2**32-1),
      ("native_linux_rounddown_mixed_flags_v1",[6,6,2**31,M],4),
      ("native_linux_rounddown_mixed_value_v1",[4,0,251,3],M-2),
      ("native_linux_roundup_mixed_flags_v1",[0,6,0,2**31],4),
      ("native_linux_roundup_mixed_kernel_value_v1",[0,0,13,7],14),
      ("native_linux_roundup_mixed_flags_v1",[6,6,2**31+2,M],16),
      ("native_linux_div_round_up_pow2_mixed_flags_v1",[6,6,2**31+1,M],16),
      ("native_linux_div_round_up_pow2_mixed_kernel_value_v1",[0,0,5,4],2),
      ("native_linux_div_round_up_pow2_mixed_flags_v1",[6,6,2**31,M],8),
      ("native_linux_round_power2_mixed_flags_v1",[1,0,6,5,2**31],6),
      ("native_linux_round_power2_mixed_kernel_value_v1",[0,4,1,5,256],0),
      ("native_linux_round_power2_mixed_kernel_value_v1",[0,0,0,5,4],8),
      ("native_linux_round_power2_mixed_kernel_value_v1",[1,0,0,5,4],4),
      ("native_linux_wrapping_assign_value_v1",[0,0,3,255,1],0),
      ("native_linux_wrapping_arithmetic_value_v1",[2,4,0,5,128,255],M-32639),
      ("native_linux_wrapping_arithmetic_value_v1",[0,0,3,0,255,1],0),
      ("native_linux_wrapping_assign_value_linked_v1",[0,0,3,255,1],0),
      ("native_linux_wrapping_assign_value_linked_v1",[2,0,3,255,1],0),
      ("native_linux_ull_round_mixed_kernel_value_v1",[0,4,0,255,1],M),
      ("native_linux_ull_round_mixed_kernel_value_v1",[1,3,2,M,2],0),
      ("native_linux_ull_round_mixed_flags_v1",[2,6,6,2**31-1,2],4),
      ("native_linux_div64_alias_flags_v1",[1,2**63,M],8),
      ("native_linux_div64_alias_kernel_value_v1",[1,2**63,M],2**63),
      ("native_linux_div64_alias_flags_v1",[0,2**63,M],4),
      ("native_linux_div64_alias_kernel_value_v1",[3,9,2**32+1],9),
      ("native_linux_div_s64_round_closest_width_flags_v1",[1,2**63,M],16),
      ("native_linux_div_s64_round_closest_width_kernel_value_v1",[1,2**63,M],2**63),
      ("native_linux_div_s64_round_closest_width_flags_v1",[0,2**63,M],8),
      ("native_linux_div_s64_round_closest_width_flags_v1",[0,2**63-1,2],4),
      ("native_linux_math64_round_mixed_kernel_value_v1",[1,2,2,2**32-1,2],0),
      ("native_linux_math64_round_mixed_kernel_value_v1",[1,3,2,2**32-1,2],2**31),
      ("native_linux_math64_round_mixed_kernel_value_v1",[3,2,2,2**32-1,2],2**31),
      ("native_linux_minmax_proven_pair_flags_v1",[0,6,2,0,17,20],2),
      ("native_linux_minmax_proven_pair_flags_v1",[0,6,2,1,M,20],8),
      ("native_linux_minmax_proven_pair_value_v1",[0,6,2,1,17,20],17),
      ("native_linux_minmax_proven_triple_value_v1",[2,2|(6<<4)|(7<<8),6,7,1,17],7),
      ("native_linux_minmax_proven_triple_flags_v1",[2,2|(6<<4)|(7<<8),14,7,9,2],4),
      ("native_linux_minmax_proven_triple_value_v1",[2,2|(6<<4)|(7<<8),6,7,9,2],2),
      ("native_linux_min_not_zero_proven_flags_v1",[6,2,0,M,0],2),
      ("native_linux_min_not_zero_proven_value_v1",[6,2,8,M,0],2**32-1),
      ("native_linux_minmax_explicit_type_value_v1",[0,4|(7<<12),0,255,3,0],M),
      ("native_linux_minmax_explicit_type_flags_v1",[2,3|(6<<4)|(6<<8),1,7,M,2],4),
      ("native_linux_minmax_explicit_type_value_v1",[2,3|(6<<4)|(6<<8),0,7,M,2],2),
      ("native_linux_reciprocal_scale_typed_v1",[2**32-1,7],6),
      ("native_linux_reciprocal_scale_typed_v1",[2**32-1,0],0),
      ("native_linux_int_sqrt_u32_typed_v1",[2**32-1],65535),
      ("native_linux_int_sqrt64_typed_v1",[M],2**32-1),
      ("native_linux_gcd_u32_typed_v1",[48,18],6),
      ("native_linux_lcm_u32_typed_v1",[2**32-1,2],2**32-2),
      ("native_linux_lcm_not_zero_u32_typed_v1",[0,18],18),
      ("native_linux_ilog2_typed_projection_v1",[0,4,255],31),
      ("native_linux_ilog2_typed_projection_v1",[1,4,255],0),
      ("native_linux_ilog2_typed_projection_v1",[0,7,M],63),
      ("native_linux_ilog2_typed_projection_v1",[3,0,4],-1),
      ("native_linux_log2_order_bits_typed_kernel_value_v1",[0,1,1,3,2**32],32),
      ("native_linux_log2_order_bits_typed_kernel_value_v1",[0,1,0,3,2**32],0),
      ("native_linux_log2_order_bits_typed_flags_v1",[0,1,0,3,2**32],4),
      ("native_linux_log2_order_bits_typed_flags_v1",[0,0,1,6,2**31],2),
      ("native_linux_log2_order_bits_typed_kernel_value_v1",[0,0,1,6,2**31],31),
      ("native_linux_log2_order_bits_typed_kernel_value_v1",[1,0,1,4,255],1),
      ("native_linux_log2_round_power_typed_kernel_value_v1",[0,0,1,6,0],2),
      ("native_linux_log2_round_power_typed_kernel_value_v1",[0,0,1,2,0],2**32),
      ("native_linux_log2_round_power_typed_flags_v1",[0,1,1,2,0],12),
      ("native_linux_log2_round_power_typed_kernel_value_v1",[1,0,1,2,0],1),
      ("native_linux_log2_round_power_typed_flags_v1",[0,0,0,2,0],12),
      ("native_linux_log2_round_power_typed_flags_v1",[0,0,1,6,2**31],34),
      ("native_linux_u128_less_value_v1",[0,M,1,0],True),
      ("native_linux_u128_minmax_low_v1",[0,1,0,0,M],M),
      ("native_linux_u128_minmax_high_v1",[2,0,0,2,17],2),
      ("native_linux_u128_min3_low_v1",[1,0,0,M,2,1],M),
      ("native_linux_u128_max3_high_v1",[1,0,0,M,2,1],2),
      ("native_linux_u128_clamp_high_v1",[1,7,2,0,1,0],1),
      ("native_linux_u128_clamp_low_v1",[1,7,2,0,1,0],0),
      ("native_linux_u128_addsub_low_v1",[True,M,1],0),
      ("native_linux_u128_addsub_high_v1",[True,1,M,2,1],4),
      ("native_linux_u128_addsub_flag_v1",[True,M,M,0,1],True),
      ("native_linux_u128_shl_check_flags_v1",[0,64,0,1],2),
      ("native_linux_u128_shl_check_flags_v1",[1,M,1,2],12),
      ("native_linux_u128_shl_check_low_v1",[0,128,0,7],7),
      ("native_linux_u128_shl_check_flags_v1",[0,1,1,3],8),
      ("native_linux_u128_shl_check_low_v1",[0,1,1,3],6),
      ("native_linux_u128_overflows_type_v1",[0,3,1,0],1),
      ("native_linux_u128_castable_type_v1",[1,10,2**63,0],0),
      ("native_linux_u128_castable_type_v1",[0,9,1,0],1),
      ("native_linux_i128_overflows_type_v1",[0,7,M,2**63],0),
      ("native_linux_i128_overflows_type_v1",[0,7,M,2**63-1],1),
      ("native_linux_i128_castable_type_v1",[1,9,M,M],0),
      ("native_linux_i128_castable_type_v1",[0,10,0,0],1),
      ("native_linux_i128_less_value_v1",[M,0,0,0],True),
      ("native_linux_i128_minmax_high_v1",[0,M,0,0,1],M),
      ("native_linux_i128_minmax_low_v1",[2,0,0,0,7],7),
      ("native_linux_sector_round_alias_flags_v1",[0,3,5,2**32+1],0),
      ("native_linux_sector_round_alias_flags_v1",[1,3,5,2**32+1],8),
      ("native_linux_sector_round_alias_value_v1",[0,3,5,2**32+1],1),
      ("native_linux_sector_round_alias_value_v1",[1,3,5,2**32+1],2**32+5),
      ("native_linux_sector_div_alias_quotient_v1",[3,5,2],2),
      ("native_linux_sector_div_alias_remainder_v1",[3,5,2],1),
      ("native_linux_sector_div_alias_flags_v1",[3,5,2**32],10),
      ("native_linux_xprod64_scalar_v1",[M,1,True],1),
      ("native_linux_xprod64_scalar_v1",[M,1,False],0),
      ("native_linux_align_mixed_projection_v1",[0,0,0,2,5,2],6),
      ("native_linux_align_mixed_projection_v1",[1,0,0,2,5,256],4),
      ("native_linux_align_mixed_projection_v1",[0,1,0,2,5,2],4),
      ("native_linux_align_mixed_projection_v1",[0,2,3,2,2**32,3],0),
      ("native_linux_align_mixed_projection_v1",[0,3,3,3,8,4],1),
    ]
    libs=[]
    for label,order in [("forward",objects),("reverse",objects[::-1])]:
        libpath=d/(label+".so")
        subprocess.check_call(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(libpath),*order])
        assert "NEEDED" not in run("readelf","-Wd",str(libpath))
        defined={line.split()[-1] for line in run("nm","-D","--defined-only",str(libpath)).splitlines()}
        assert defined==set(exports),(defined-set(exports),set(exports)-defined)
        lib=C.CDLL(str(libpath))
        for name,args,expected in cases:
            f=getattr(lib,name); ts,res,_=exports[name][1]
            f.argtypes=[typ[t] for t in ts.split(",") if t]; f.restype=typ[res]
            result=f(*args); assert result==expected,(name,result,expected)
            if label=="forward": smoke.append({"symbol":name,"args":args,"expected":expected,"actual":result})
        # One ordinary bounded copied numerical descriptor in each joint link;
        # no system state or device data.
        p=struct.pack("<2iI3iI3i",3,1,2,1,2,1,0,0,0,1)
        input_buffer=C.create_string_buffer(p)
        output_buffer=C.create_string_buffer(b"x"*12)
        poly=lib.native_linux_polynomial_calc32_linked_v1
        poly.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];poly.restype=C.c_uint64
        assert poly(input_buffer,len(p),C.addressof(output_buffer)+4,4)==0
        assert output_buffer.raw==b"xxxx"+struct.pack("<i",1)+b"xxxx\0"
        assert input_buffer.raw==p+b"\0"
        before=output_buffer.raw
        assert poly(input_buffer,len(p),C.addressof(output_buffer)+4,3)==2**64-22 and output_buffer.raw==before
        if label=="forward": smoke.extend([{"symbol":"native_linux_polynomial_calc32_linked_v1","case":"ordinary degree-two copied value","expected":1,"actual":1,"status":0},{"symbol":"native_linux_polynomial_calc32_linked_v1","case":"output shape refusal","expected":2**64-22,"actual":2**64-22,"no_write":True}])
        libs.append({"link_order":label,"sha256":sha(libpath.read_bytes()),"dynamic_exports":len(defined),"smoke_rows":len(cases)+2})
print(json.dumps({"checkout":HEAD,"external_provider_commit":"9f21a045f7edf197d29d37674004d01aa7546d84","compiler_sha256":PIN,"sources":sources,"typed_edges":edges,"typed_edge_count":len(edges),"actual_plt32_sites":sum(sum(x["plt32_import_counts"].values()) for x in sources.values()),"exports":len(exports),"links":libs,"smoke":smoke,"not_claimed":["full per-entry semantic regression in combined object","kernel build","production substitution"]},indent=2,sort_keys=True))
