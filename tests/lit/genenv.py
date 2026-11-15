#!/usr/bin/env python3
"""Write a shell script that runs `cold load` with one huge --env value.

lit quotes every RUN-line token, so a 200 KiB argument cannot be passed inline
(and xargs refuses to assemble a command line that long).

    genenv.py <bytes> <out.sh> <cold> <elf>
"""
import sys

size, out, cold, elf = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
with open(out, "w") as f:
    f.write("#!/bin/sh\n")
    f.write(f'exec "{cold}" load --arch aarch64 --run --verbose 1 --clear-env --env "BIG={"x" * int(size)}" "{elf}"\n')
