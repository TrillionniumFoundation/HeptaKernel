# Exact Xtensa FSF core source recovery audit

Official QEMU v10.1.0 fixed peeled commit includes an independently generated
FSF core configuration with the same 140/140 numeric XCHAL macros as the
pinned Linux FSF header, zero conflicts. This establishes an authentic
matching source for the CPU description, but not a complete GNU toolchain
overlay. The matching QEMU module table is a QEMU-adapted derivative: the
actual upstream import script removes functions and makes xtensa_modules
static, and the original maintainer dynamic configuration generator expects
additional GNU/GDB overlay inputs. Its field list and GNU GCC/binutils
configuration headers contain configuration entries not present in QEMU's
core-isa header. Guessed ABI or literal policy values are not substitutes
for the original configuration. No plugin or compiler was built from
those incomplete inputs.

The earlier original Xtensa FSF Kconfig cold outputs and incompatible actual
GNU target compiler probes remain intact; core qualification stays HOLD.
All public source pins, exact content hashes, comparable fields and missing
generator fields are recorded. To close: recover a legitimate original
FSF xtensa-config-overlay archive or toolchain with matching complete core
configuration, then rerun genuine compile/link and original Kbuild profiles.
