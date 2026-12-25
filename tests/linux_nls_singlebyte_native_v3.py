#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Third locked stateless codepage roster; old generators and receipts unchanged."""
import linux_nls_singlebyte_native_v1 as base
from linux_nls_singlebyte_native_v2 import EXTRA as previous
EXTRA={
 'cp850':('nls_cp850.c','eb60fcaeae4a720a3ac0fcffea1158473535785e789eec89aae1f292550b8e36','5f9b9507a8b6bfc892264d481153f2db6d546d01',4),
 'cp866':('nls_cp866.c','b75c9d5096064740ae31a60211bc33329b73c7669cf49556c1e2ef11526f5e3d','7e93d0a3802a215aa9bcb38459e7e856413c38d3',5),
 'iso8859_7':('nls_iso8859-7.c','df1c7148e29bb1452ef97e78bcf19c5a68a6445188ad2bdf25d0c6f79fd0916f','3652d68328645ddfc96352c3797ef015b34751e5',4),
}
if __name__=='__main__':
 assert not set(EXTRA)&(set(previous)|set(base.PROFILES));base.PROFILES={**base.PROFILES,**previous,**EXTRA};base.main()
