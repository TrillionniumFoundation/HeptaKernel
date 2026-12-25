#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Additional exact stateless Hebrew/Thai/Arabic byte tables, historical runner intact."""
import linux_nls_singlebyte_native_v1 as base
from linux_nls_singlebyte_native_v2 import EXTRA as second
from linux_nls_singlebyte_native_v3 import EXTRA as third
EXTRA={
 'cp1255':('nls_cp1255.c','b9ccc4dbe1796344c46e7c9e658b9e68f573f738e3265dec70fd080b90f5a2f4','299e089d4301a776a29eee725eb95ee3002df2fe',6),
 'cp874':('nls_cp874.c','cfd540f2ce7728ca195434245c9283a45cc3e90069474ff829bb6fcd9e3b523f','4fcfbf8ca72c9db05611c2693781bca71f1cc085',3),
 'iso8859_6':('nls_iso8859-6.c','cb94040901d1e62670d1544d7975f265b18e4d0adf9aa15efb0325651a173cd7','c18183469d2a36b19d886c8fb503a0d6320b5e24',2),
}
if __name__=='__main__':
 assert not set(EXTRA)&(set(second)|set(third)|set(base.PROFILES));base.PROFILES={**base.PROFILES,**second,**third,**EXTRA};base.main()
