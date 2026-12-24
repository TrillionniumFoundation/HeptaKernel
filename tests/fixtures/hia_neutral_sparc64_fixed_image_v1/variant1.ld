ENTRY(_start)
PHDRS { text PT_LOAD FILEHDR PHDRS FLAGS(5); stack PT_GNU_STACK FLAGS(6); }
SECTIONS {
 . = 0x100100;
 .text : {
   start.o(.text)
   . = 0x20;
   provider.o(.text)
   . = 0x40;
   consumer.o(.text)
 } :text
 /DISCARD/ : { *(.note.GNU-stack) *(.comment) }
}
