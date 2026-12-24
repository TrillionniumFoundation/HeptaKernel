#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extend the frozen v1 stateless mapping corpus without altering historical profiles."""
import linux_nls_singlebyte_native_v1 as base
EXTRA={
    'cp1250':('nls_cp1250.c','1019295ae303288addcdb64fe4fa898c702462201c92474261f6af47ca77b389','e22a57a4b828c70161660d4244e6b1b0370803a3',5),
    'iso8859_15':('nls_iso8859-15.c','3f7cebbf99aa14c75dae04beafd230febb89638f78d7eb902b20b63424eaafdd','ffec649176fb9a9b1ce05c3acb65e01461eb9d57',3),
}
if __name__=='__main__':
    assert not set(EXTRA)&set(base.PROFILES);base.PROFILES={**base.PROFILES,**EXTRA};base.main()
