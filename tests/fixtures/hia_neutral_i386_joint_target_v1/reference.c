// SPDX-License-Identifier: GPL-2.0-only
#include "model.h"
u32 native_hia_neutral_i386_value_v1(u32 x){return model_scalar(x);}
u32 native_hia_neutral_i386_binary_v1(u32 x,u32 y){return model_binary(x,y);}
u32 native_hia_neutral_i386_chain_v1(u32 x){return model_chain(x);}
u32 native_hia_neutral_i386_branch_v1(u32 x){return model_branch(x);}
u64 native_hia_neutral_i386_loop_v1(u32 x,u32 n){return model_loop(x,n);}
u32 native_hia_neutral_i386_call_v1(u32 x){return model_call(x);}
u32 native_hia_neutral_i386_dataref_v1(u32 x){return model_data(x);}
