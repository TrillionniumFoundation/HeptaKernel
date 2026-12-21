# Shared kernel configuration table plan

The ordinary HIA component constructs one 4 KiB page table for the physical
4–6 MiB interval. Its 512 leaves preserve identity addresses. The configuration
page is supervisor read-only and non-executable; the other 511 pages are
supervisor read/write and non-executable. Both address spaces can point their
directory entry 2, covering 4–6 MiB, at this same table.

The current two-domain layout has the configuration page at 0x5dc000 and room
for the shared table at 0x5dd000. Ending the resident image at 0x5de000 preserves
the existing activation ceiling. The ordinary planner also accepts other
distinct, page-aligned configuration/table placements within the same resident
interval; the caller remains responsible for assigning those pages to the
configuration and page-table owners.

## Borrowed-view interface

| Entry | Borrowed views | Result |
| --- | --- | --- |
| native_default_task_kernel_config_plan | request: read-only 64 B; table: mutable 4096 B; receipt: mutable 128 B | Full-width status |
| native_default_task_kernel_config_plan_check | request: read-only 64 B; table: read-only 4096 B; receipt: read-only 128 B | Full-width status |

The request contains eight little-endian u64 words: HKCTQ001, version 1,
mapping base 0x400000, mapping size 0x200000, configuration physical address,
table physical address, resident end, and zero. Addresses and resident end are
4 KiB aligned. Both distinct pages must be fully within the resident image;
the image end is at most 0x5de000.

Preparation requires zero output buffers. Invalid shapes/requests return -22;
occupied outputs return -16. Every refusal preserves all supplied bytes.
The receipt's HKCTP001 magic is written after the complete table and all other
receipt fields. The checker compares all 512 leaf entries and all 16 receipt
words exactly, returning -5 for a different plan. Accessed/dirty changes belong
to the later live-page-table verifier, not this immutable preinstallation plan.

## Hardware integration

This component operates on ordinary borrowed buffers. Installing the table
requires a separate native transition that validates both complete existing
root graphs, physical ownership, all aliases and the current execution mode,
publishes both directory pointers, and refreshes the active translation state.
The resulting mappings must then be observed under both actual CR3 values,
with CR0.WP and IA32_EFER.NXE checked. The plan alone grants no guest or
hardware-permission qualification.

Page-level permissions follow Intel's system programming manual, sections
4.6 and 4.10:
https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-system-programming-manual-325384.pdf
