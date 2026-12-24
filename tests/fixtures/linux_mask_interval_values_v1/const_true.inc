#define const_true(x) __builtin_choose_expr(__is_constexpr(x), x, false)
