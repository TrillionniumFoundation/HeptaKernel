#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Additional pinned Greek/Baltic/Central European stateless byte profiles."""
import linux_nls_singlebyte_native_v1 as base
from linux_nls_singlebyte_native_v2 import EXTRA as second
from linux_nls_singlebyte_native_v3 import EXTRA as third
from linux_nls_singlebyte_native_v4 import EXTRA as fourth
EXTRA={
 'cp737':('nls_cp737.c','d02b2899ca7a3e41d4d422be6c1fe0aa5fa3e4ae99cb7b31df52d4424966bb16','5c37618296e9e848fb36e2dded4b94f633b8e073',5),
 'cp775':('nls_cp775.c','2d69cfb947a85ecfee9ffa3a1496a32d19961d45486ea45f03125474aa247c48','51ccc908901ff1b9c57aadc6a4773b0bf3d1347c',5),
 'cp852':('nls_cp852.c','4b893cfafd21f89e807e0739dc4e7c8091d04e00ac7d7836433cee153455f54b','fc513a5e835893ba6750ae39fcf7e9a79ed0c1e0',4),
}
if __name__=='__main__':
 assert not set(EXTRA)&(set(second)|set(third)|set(fourth)|set(base.PROFILES));base.PROFILES={**base.PROFILES,**second,**third,**fourth,**EXTRA};base.main()
