/* SPDX-License-Identifier: GPL-2.0-only */
/* Generated from the frozen ordinary scalar pack v5 typed lock. */
/* lock SHA-256: 8e62df80914bea6d4c1e1f1ef167c49fc6250675ca670653390bcfbba24ff5fc */
#ifndef HEPTAKERNEL_ORDINARY_SCALAR_PACK_V5_H
#define HEPTAKERNEL_ORDINARY_SCALAR_PACK_V5_H
#include <stdint.h>
#include <stdbool.h>
#ifdef __cplusplus
extern "C" {
#endif
uint64_t native_linux_bitrev16_value_v1(uint64_t a0);
uint64_t native_linux_bitrev32_value_v1(uint64_t a0);
uint64_t native_linux_bitrev8_value_v1(uint64_t a0);
uint64_t native_linux_bitrev8x4_value_v1(uint64_t a0);
int32_t native_linux_bits_per_v1(uint64_t a0);
bool native_linux_check_add_i64_flag_v1(int64_t a0, int64_t a1);
bool native_linux_check_add_u64_flag_v1(uint64_t a0, uint64_t a1);
bool native_linux_check_mul_i64_flag_v1(int64_t a0, int64_t a1);
bool native_linux_check_mul_u64_flag_v1(uint64_t a0, uint64_t a1);
bool native_linux_check_shl_i64_flag_v1(int64_t a0, int64_t a1);
uint64_t native_linux_check_shl_result_u64_v1(uint64_t a0, int64_t a1);
bool native_linux_check_shl_u64_flag_v1(uint64_t a0, int64_t a1);
bool native_linux_check_sub_i64_flag_v1(int64_t a0, int64_t a1);
bool native_linux_check_sub_u64_flag_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_closest_asc1_value_v1(int64_t a0, int64_t a1);
uint64_t native_linux_closest_asc2_value_v1(int64_t a0, int64_t a1, int64_t a2);
uint64_t native_linux_closest_asc3_value_v1(int64_t a0, int64_t a1, int64_t a2, int64_t a3);
uint64_t native_linux_closest_asc4_value_v1(int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4);
uint64_t native_linux_closest_desc1_value_v1(int64_t a0, int64_t a1);
uint64_t native_linux_closest_desc2_value_v1(int64_t a0, int64_t a1, int64_t a2);
uint64_t native_linux_closest_desc3_value_v1(int64_t a0, int64_t a1, int64_t a2, int64_t a3);
uint64_t native_linux_closest_desc4_value_v1(int64_t a0, int64_t a1, int64_t a2, int64_t a3, int64_t a4);
uint64_t native_linux_copied_bitmap_weight4_value_v1(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
uint64_t native_linux_copied_byteorder16_value_v1(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t native_linux_copied_byteorder32_value_v1(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t native_linux_copied_byteorder64_value_v1(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t native_linux_copied_pair_and_weight2_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
uint64_t native_linux_copied_pair_andnot_weight2_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);
uint64_t native_linux_count_order32_value_v1(uint64_t a0);
uint64_t native_linux_count_order64_value_v1(uint64_t a0);
int64_t native_linux_div64_s64_remainder_scalar_v1(int64_t a0, int64_t a1);
int64_t native_linux_div64_s64_scalar_v1(int64_t a0, int64_t a1);
uint64_t native_linux_div64_u64_remainder_scalar_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_div64_u64_scalar_v1(uint64_t a0, uint64_t a1);
int32_t native_linux_div_s64_remainder_scalar_v1(int64_t a0, int32_t a1);
int64_t native_linux_div_s64_scalar_v1(int64_t a0, int32_t a1);
uint32_t native_linux_div_u64_remainder_scalar_v1(uint64_t a0, uint32_t a1);
uint64_t native_linux_div_u64_scalar_v1(uint64_t a0, uint32_t a1);
uint64_t native_linux_dynamic_field_get_value_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_dynamic_field_prep_value_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_ewma_add_copied_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t native_linux_ewma_add_copied_v1(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
uint64_t native_linux_ewma_profile_valid_ilp32_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_ewma_profile_valid_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_ewma_read_copied_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_ewma_read_copied_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_ffs32_v1(uint64_t a0);
uint64_t native_linux_ffs64_nonzero_v1(uint64_t a0);
uint64_t native_linux_field_shape_value_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_fixp_linear_interpolate_value_v1(int32_t a0, int32_t a1, int32_t a2, int32_t a3, int32_t a4);
uint64_t native_linux_fls32_v1(uint64_t a0);
uint64_t native_linux_fls64_nonzero_v1(uint64_t a0);
uint64_t native_linux_fls64_v1(uint64_t a0);
uint64_t native_linux_fns32_value_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_fns64_value_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_hweight16_value_v1(uint64_t a0);
uint64_t native_linux_hweight32_value_v1(uint64_t a0);
uint64_t native_linux_hweight64_value_v1(uint64_t a0);
uint64_t native_linux_hweight8_value_v1(uint64_t a0);
int32_t native_linux_ilog2_literal_value_v1(uint64_t a0);
int32_t native_linux_ilog2_u32_fallback_v1(uint32_t a0);
int32_t native_linux_ilog2_u64_fallback_v1(uint64_t a0);
bool native_linux_is_power_of_2_v1(uint64_t a0);
uint64_t native_linux_linear_range_count_array2_value_v1(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint64_t a4);
uint64_t native_linux_linear_range_count_v1(uint32_t a0, uint32_t a1, uint64_t a2);
uint64_t native_linux_linear_range_get_v1(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4);
uint64_t native_linux_linear_range_high_v1(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4);
uint64_t native_linux_linear_range_low_v1(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4);
uint64_t native_linux_linear_range_max_v1(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3);
uint64_t native_linux_linear_range_within_v1(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t a4);
uint64_t native_linux_lower16_value_v1(uint64_t a0);
uint64_t native_linux_lower32_value_v1(uint64_t a0);
uint64_t native_linux_mask_interval128_value_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_mask_interval_value_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_mask_shape_composed_value_v1(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);
uint32_t native_linux_max_pow2_factor_u32_v1(uint32_t a0);
int32_t native_linux_order_base_2_v1(uint64_t a0);
uint64_t native_linux_parity8_value_v1(uint64_t a0);
uint64_t native_linux_repeat_byte_ilp32_value_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_repeat_byte_u32_value_v1(uint64_t a0);
uint64_t native_linux_repeat_byte_value_v1(uint64_t a0);
uint64_t native_linux_rol16_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_rol32_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_rol64_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_rol8_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_ror16_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_ror32_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_ror64_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_ror8_v1(uint64_t a0, uint64_t a1);
uint64_t native_linux_rounddown_pow2_value_v1(uint64_t a0);
uint64_t native_linux_roundup_pow2_value_v1(uint64_t a0);
uint64_t native_linux_sign_extend32_value_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_sign_extend64_value_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_swab16_value_v1(uint64_t a0);
uint64_t native_linux_swab32_value_v1(uint64_t a0);
uint64_t native_linux_swab64_value_v1(uint64_t a0);
uint64_t native_linux_swahb32_value_v1(uint64_t a0);
uint64_t native_linux_swahw32_value_v1(uint64_t a0);
uint64_t native_linux_temp_c_to_dk_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_c_to_dk_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_c_to_k_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_c_to_k_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_dk_to_c_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_dk_to_c_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_dk_to_mc_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_dk_to_mc_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_dk_to_mc_offset_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_dk_to_mc_offset_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_k_to_c_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_k_to_c_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_k_to_mc_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_k_to_mc_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_mc_to_dk_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_mc_to_dk_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_mc_to_k_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_mc_to_k_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_mc_to_mk_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_mc_to_mk_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_mk_to_mc_direct_v2(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_temp_mk_to_mc_ilp32_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_upper16_value_v1(uint64_t a0);
uint64_t native_linux_upper32_value_v1(uint64_t a0);
uint64_t native_linux_wide_product_high_v1(uint64_t a0, uint64_t a1, uint64_t a2);
uint64_t native_linux_wide_product_low_v1(uint64_t a0, uint64_t a1, uint64_t a2);
#ifdef __cplusplus
}
#endif
#endif
