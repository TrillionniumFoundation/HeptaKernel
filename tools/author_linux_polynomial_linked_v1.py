#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mechanically project verified polynomial arithmetic onto canonical typed providers."""
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def source():
    original=(ROOT/'src/linux_polynomial_calc_v1.hepta').read_text()
    a=original.index('\nfn poly_mul_ok(')
    b=original.index('\nfn poly_read(')
    result=original[:a]+original[b:]
    result=result.replace('native_linux_polynomial_calc_v1','native_linux_polynomial_calc_linked_v1')
    exports='exports(native_linux_polynomial_calc_linked_v1)\n'
    imports='''import native_linux_mult_frac_i64_strict_ok_v1(i64,i64,i64) -> (bool) effects(trap)
import native_linux_mult_frac_i64_wrap_scalar_v1(i64,i64,i64) -> (i64) effects(trap)
import native_linux_div64_s64_scalar_v1(i64,i64) -> (i64) effects(trap)
'''
    result=result.replace(exports,exports+imports)
    result=result.replace('"function":"poly_frac_ok"','"function":"native_linux_mult_frac_i64_strict_ok_v1"')
    result=result.replace('"function":"poly_frac_value"','"function":"native_linux_mult_frac_i64_wrap_scalar_v1"')
    assert result.count('int.div.checked(av,al)')==1 and result.count('int.div.checked(ws,wt)')==1
    result=result.replace('int.div.checked(av,al)','call(av,al) {"function":"native_linux_div64_s64_scalar_v1"}')
    result=result.replace('int.div.checked(ws,wt)','call(ws,wt) {"function":"native_linux_div64_s64_scalar_v1"}')
    assert 'poly_frac_' not in result and 'poly_mul_ok' not in result
    return result
if __name__=='__main__':print(source(),end='')
