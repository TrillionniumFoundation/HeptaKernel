#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Specialize same ustat value projection author to verified SPARC64 BE shapes."""
import author_linux_ustat_values_v1 as original
PROFILES=(("sparc64_native",32,False,True),("sparc64_compat",20,False,True))
def author():
 prior=original.PROFILES;original.PROFILES=PROFILES
 try:return original.author()
 finally:original.PROFILES=prior
if __name__=='__main__':print(author(),end='')
