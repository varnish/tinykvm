#!/bin/sh
set -e
nasm -f bin -l interrupts.lst -o interrupts interrupts.asm
{
	xxd -i interrupts
	printf 'static const unsigned short interrupts_smap_sites[] = {\n'
	awk '{
		line = $0; sub(/;.*/, "", line)
		n = split(line, f)
		if (n >= 4 && (f[3] == "0F01CA" || f[3] == "0F01CB") &&
		    (f[n] == "clac" || f[n] == "stac")) {
			sub(/^0+/, "", f[2])
			if (f[2] == "") f[2] = "0"
			printf "  0x%s,\n", tolower(f[2])
		}
	}' interrupts.lst
	printf '};\n'
} > kernel_assembly.h
rm -f interrupts.lst
