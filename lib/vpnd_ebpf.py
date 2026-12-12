#!/usr/bin/env python3
"""Pure-Python cgroup v2 eBPF outbound connection & packet monitor.

Attaches observe-only cgroup eBPF programs (always returning 1 / allow) to the
root cgroup v2 hierarchy so vpnd can dynamically discover systemd services
attempting outbound connections (both allowed and firewall-blocked) without
requiring bcc, clang, or bpftool at runtime.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import mmap
import os
import platform
import select
import socket
import struct
import sys
import threading
from dataclasses import dataclass
from typing import Callable

# --- Linux UAPI bpf.h constants ---
BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_PROG_LOAD = 5
BPF_PROG_ATTACH = 8
BPF_PROG_DETACH = 9
BPF_LINK_CREATE = 28

BPF_MAP_TYPE_HASH = 1
BPF_MAP_TYPE_RINGBUF = 27

BPF_PROG_TYPE_CGROUP_SKB = 8
BPF_PROG_TYPE_CGROUP_SOCK_ADDR = 18

BPF_CGROUP_INET_EGRESS = 1
BPF_CGROUP_INET4_CONNECT = 10
BPF_CGROUP_INET6_CONNECT = 11
BPF_CGROUP_UDP4_SENDMSG = 14
BPF_CGROUP_UDP6_SENDMSG = 15

BPF_F_ALLOW_MULTI = 1 << 1
BPF_ANY = 0
BPF_PSEUDO_MAP_FD = 1

BPF_RINGBUF_BUSY_BIT = 1 << 31
BPF_RINGBUF_DISCARD_BIT = 1 << 30
BPF_RINGBUF_HDR_SZ = 8

# BPF helper IDs (include/uapi/linux/bpf.h)
FUNC_MAP_LOOKUP_ELEM = 1
FUNC_MAP_UPDATE_ELEM = 2
FUNC_KTIME_GET_NS = 5
FUNC_GET_CURRENT_PID_TGID = 14
FUNC_GET_CURRENT_UID_GID = 15
FUNC_GET_CURRENT_COMM = 16
FUNC_SKB_LOAD_BYTES = 26
FUNC_SKB_CGROUP_ID = 79
FUNC_GET_CURRENT_CGROUP_ID = 80
FUNC_SKB_ANCESTOR_CGROUP_ID = 83
FUNC_GET_CURRENT_ANCESTOR_CGROUP_ID = 123
FUNC_RINGBUF_RESERVE = 131
FUNC_RINGBUF_SUBMIT = 132

# BPF instruction classes/modes/sizes/ops
BPF_LD = 0x00
BPF_LDX = 0x01
BPF_ST = 0x02
BPF_STX = 0x03
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_JMP32 = 0x06
BPF_ALU64 = 0x07

BPF_W = 0x00
BPF_H = 0x08
BPF_B = 0x10
BPF_DW = 0x18

BPF_IMM = 0x00
BPF_MEM = 0x60
BPF_ATOMIC = 0xC0

BPF_K = 0x00
BPF_X = 0x08

BPF_ADD = 0x00
BPF_SUB = 0x10
BPF_AND = 0x50
BPF_LSH = 0x60
BPF_RSH = 0x70
BPF_MOV = 0xB0

BPF_JA = 0x00
BPF_JEQ = 0x10
BPF_JGT = 0x20
BPF_JGE = 0x30
BPF_JNE = 0x50
BPF_JLT = 0xA0
BPF_JLE = 0xB0
BPF_CALL = 0x80
BPF_EXIT = 0x90

R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10 = range(11)

HOOK_CONNECT4 = 1
HOOK_CONNECT6 = 2
HOOK_UDP4_SENDMSG = 3
HOOK_UDP6_SENDMSG = 4
HOOK_INET_EGRESS = 5

EVENT_STRUCT_FMT = "=QQQIIHBBBBH16s16s"
EVENT_STRUCT_SIZE = struct.calcsize(EVENT_STRUCT_FMT)  # 72 bytes
STATS_STRUCT_FMT = "=QQQQ"
STATS_STRUCT_SIZE = struct.calcsize(STATS_STRUCT_FMT)  # 32 bytes

# struct bpf_sock_addr offsets
SA_USER_IP4 = 4
SA_USER_IP6 = 8
SA_USER_PORT = 24
SA_PROTOCOL = 36

# struct __sk_buff offsets
SKB_PROTOCOL = 16

_HTONS_53 = socket.htons(53)
_HTONS_ETH_P_IP = socket.htons(0x0800)
_HTONS_ETH_P_IPV6 = socket.htons(0x86DD)
_HTONL_1 = socket.htonl(1)

DEFAULT_NOTIFY_INTERVAL_NS = 100_000_000  # 100ms debounce per cgroup in kernel


def _sys_bpf_nr() -> int:
    arch = platform.machine().lower()
    table = {
        "x86_64": 321,
        "amd64": 321,
        "aarch64": 280,
        "arm64": 280,
        "riscv64": 280,
        "loongarch64": 280,
    }
    if arch in table:
        return table[arch]
    if arch in ("i386", "i686"):
        return 357
    raise OSError(f"Unsupported architecture for raw SYS_bpf: {arch}")


def _encode_regs(dst: int, src: int) -> int:
    if sys.byteorder == "little":
        return (dst & 0x0F) | ((src & 0x0F) << 4)
    return ((dst & 0x0F) << 4) | (src & 0x0F)


def _pack_insn(code: int, dst: int, src: int, off: int, imm: int) -> bytes:
    # Wrap signed 32-bit immediate cleanly
    if imm > 0x7FFFFFFF:
        imm -= 0x100000000
    return struct.pack("=BBhi", code, _encode_regs(dst, src), off, imm)


class BpfAsm:
    """Minimal eBPF assembler with symbolic forward/backward jump labels."""

    def __init__(self):
        self.insns: list[tuple[int, int, int, int | str, int]] = []
        self.labels: dict[str, int] = {}

    def label(self, name: str) -> None:
        self.labels[name] = len(self.insns)

    def emit(self, code: int, dst: int, src: int, off: int | str, imm: int) -> None:
        self.insns.append((code, dst, src, off, imm))

    def mov64_imm(self, dst: int, imm: int) -> None:
        self.emit(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm)

    def mov64_reg(self, dst: int, src: int) -> None:
        self.emit(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0)

    def mov32_imm(self, dst: int, imm: int) -> None:
        self.emit(BPF_ALU | BPF_MOV | BPF_K, dst, 0, 0, imm)

    def mov32_reg(self, dst: int, src: int) -> None:
        self.emit(BPF_ALU | BPF_MOV | BPF_X, dst, src, 0, 0)

    def alu64_imm(self, op: int, dst: int, imm: int) -> None:
        self.emit(BPF_ALU64 | op | BPF_K, dst, 0, 0, imm)

    def alu64_reg(self, op: int, dst: int, src: int) -> None:
        self.emit(BPF_ALU64 | op | BPF_X, dst, src, 0, 0)

    def alu32_imm(self, op: int, dst: int, imm: int) -> None:
        self.emit(BPF_ALU | op | BPF_K, dst, 0, 0, imm)

    def alu32_reg(self, op: int, dst: int, src: int) -> None:
        self.emit(BPF_ALU | op | BPF_X, dst, src, 0, 0)

    def ldx(self, size: int, dst: int, src: int, off: int) -> None:
        self.emit(BPF_LDX | size | BPF_MEM, dst, src, off, 0)

    def stx(self, size: int, dst: int, off: int, src: int) -> None:
        self.emit(BPF_STX | size | BPF_MEM, dst, src, off, 0)

    def st_imm(self, size: int, dst: int, off: int, imm: int) -> None:
        self.emit(BPF_ST | size | BPF_MEM, dst, 0, off, imm)

    def atomic_add64(self, dst: int, off: int, src: int) -> None:
        self.emit(BPF_STX | BPF_DW | BPF_ATOMIC, dst, src, off, BPF_ADD)

    def ld_map_fd(self, dst: int, map_fd: int) -> None:
        self.emit(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, map_fd)
        self.emit(0, 0, 0, 0, 0)

    def jmp(self, label_name: str) -> None:
        self.emit(BPF_JMP | BPF_JA, 0, 0, label_name, 0)

    def jcc_imm(self, op: int, dst: int, imm: int, label_name: str) -> None:
        self.emit(BPF_JMP | op | BPF_K, dst, 0, label_name, imm)

    def jcc_reg(self, op: int, dst: int, src: int, label_name: str) -> None:
        self.emit(BPF_JMP | op | BPF_X, dst, src, label_name, 0)

    def jcc32_imm(self, op: int, dst: int, imm: int, label_name: str) -> None:
        self.emit(BPF_JMP32 | op | BPF_K, dst, 0, label_name, imm)

    def call(self, func_id: int) -> None:
        self.emit(BPF_JMP | BPF_CALL, 0, 0, 0, func_id)

    def exit(self) -> None:
        self.emit(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

    def assemble(self) -> bytes:
        chunks = []
        for idx, (code, dst, src, off, imm) in enumerate(self.insns):
            if isinstance(off, str):
                if off not in self.labels:
                    raise KeyError(f"Undefined BPF label: {off}")
                rel = self.labels[off] - (idx + 1)
                if rel < -32768 or rel > 32767:
                    raise ValueError(f"BPF jump offset out of s16 range: {rel}")
                off_val = rel
            else:
                off_val = off
            chunks.append(_pack_insn(code, dst, src, off_val, imm))
        return b"".join(chunks)


def _emit_stats_and_ringbuf_tail(
    asm: BpfAsm,
    *,
    stats_fd: int,
    ringbuf_fd: int,
    use_skb_helpers: bool,
    hook_id: int,
    ctx_reg: int,
    notify_interval_ns: int,
) -> None:
    """Emit shared stats-map update and debounced ringbuf event submission.

    Expected pre-populated registers / stack before entering:
      - Stack [FP-8]:  u64 cgroup_id (already stored; also in R7)
      - Stack [FP-56]: u16 dport (host byte order stored in lower 2 bytes? No, we pass explicit regs/stack):
        Wait: to keep stack clean:
          [FP-104..FP-88]: 16-byte dst_ip
          [FP-88..FP-84]: u16 dport (net order) at FP-88, u8 family at FP-86, u8 proto at FP-85
    """
    # R8 = bpf_ktime_get_ns()
    asm.call(FUNC_KTIME_GET_NS)
    asm.mov64_reg(R8, R0)

    # R0 = bpf_map_lookup_elem(stats_fd, FP-8)
    asm.ld_map_fd(R1, stats_fd)
    asm.mov64_reg(R2, R10)
    asm.alu64_imm(BPF_ADD, R2, -8)
    asm.call(FUNC_MAP_LOOKUP_ELEM)

    asm.jcc_imm(BPF_JEQ, R0, 0, "stats_init")

    # Existing stats entry at R9 = R0
    asm.mov64_reg(R9, R0)
    asm.mov64_imm(R1, 1)
    if hook_id == HOOK_INET_EGRESS:
        asm.atomic_add64(R9, 8, R1)   # egress_packets += 1
    else:
        asm.atomic_add64(R9, 0, R1)   # connect_attempts += 1
    asm.stx(BPF_DW, R9, 24, R8)       # last_seen_ns = now

    # Check if (now - last_notify_ns) < notify_interval_ns
    asm.ldx(BPF_DW, R2, R9, 16)
    asm.mov64_reg(R3, R8)
    asm.alu64_reg(BPF_SUB, R3, R2)
    asm.mov64_imm(R4, notify_interval_ns)
    asm.jcc_reg(BPF_JLT, R3, R4, "allow_exit")
    asm.stx(BPF_DW, R9, 16, R8)
    asm.jmp("emit_ringbuf")

    # Initialize stats entry on stack [FP-40..FP-8]
    asm.label("stats_init")
    if hook_id == HOOK_INET_EGRESS:
        asm.st_imm(BPF_DW, R10, -40, 0)
        asm.st_imm(BPF_DW, R10, -32, 1)
    else:
        asm.st_imm(BPF_DW, R10, -40, 1)
        asm.st_imm(BPF_DW, R10, -32, 0)
    asm.stx(BPF_DW, R10, -24, R8)
    asm.stx(BPF_DW, R10, -16, R8)

    asm.ld_map_fd(R1, stats_fd)
    asm.mov64_reg(R2, R10)
    asm.alu64_imm(BPF_ADD, R2, -8)
    asm.mov64_reg(R3, R10)
    asm.alu64_imm(BPF_ADD, R3, -40)
    asm.mov64_imm(R4, BPF_ANY)
    asm.call(FUNC_MAP_UPDATE_ELEM)

    asm.label("emit_ringbuf")
    asm.ld_map_fd(R1, ringbuf_fd)
    asm.mov64_imm(R2, EVENT_STRUCT_SIZE)
    asm.mov64_imm(R3, 0)
    asm.call(FUNC_RINGBUF_RESERVE)
    asm.jcc_imm(BPF_JEQ, R0, 0, "allow_exit")
    asm.mov64_reg(R9, R0)

    # 0..8: cgroup_id
    asm.stx(BPF_DW, R9, 0, R7)

    # 8..16: ancestor_l2, 16..24: ancestor_l3
    if use_skb_helpers:
        asm.mov64_reg(R1, ctx_reg)
        asm.mov32_imm(R2, 2)
        asm.call(FUNC_SKB_ANCESTOR_CGROUP_ID)
        asm.stx(BPF_DW, R9, 8, R0)

        asm.mov64_reg(R1, ctx_reg)
        asm.mov32_imm(R2, 3)
        asm.call(FUNC_SKB_ANCESTOR_CGROUP_ID)
        asm.stx(BPF_DW, R9, 16, R0)

        # pid=0, uid=0 in skb context
        asm.st_imm(BPF_W, R9, 24, 0)
        asm.st_imm(BPF_W, R9, 28, 0)
    else:
        asm.mov32_imm(R1, 2)
        asm.call(FUNC_GET_CURRENT_ANCESTOR_CGROUP_ID)
        asm.stx(BPF_DW, R9, 8, R0)

        asm.mov32_imm(R1, 3)
        asm.call(FUNC_GET_CURRENT_ANCESTOR_CGROUP_ID)
        asm.stx(BPF_DW, R9, 16, R0)

        asm.call(FUNC_GET_CURRENT_PID_TGID)
        asm.alu64_imm(BPF_RSH, R0, 32)
        asm.stx(BPF_W, R9, 24, R0)

        asm.call(FUNC_GET_CURRENT_UID_GID)
        asm.stx(BPF_W, R9, 28, R0)

    # 32..34: dport, 34: family, 35: proto, 36: hook, 37..40: pad
    asm.ldx(BPF_H, R1, R10, -88)
    asm.stx(BPF_H, R9, 32, R1)
    asm.ldx(BPF_B, R1, R10, -86)
    asm.stx(BPF_B, R9, 34, R1)
    asm.ldx(BPF_B, R1, R10, -85)
    asm.stx(BPF_B, R9, 35, R1)
    asm.st_imm(BPF_B, R9, 36, hook_id)
    asm.st_imm(BPF_B, R9, 37, 0)
    asm.st_imm(BPF_H, R9, 38, 0)

    # 40..56: dst_ip[16] from [FP-104..FP-88]
    asm.ldx(BPF_DW, R1, R10, -104)
    asm.stx(BPF_DW, R9, 40, R1)
    asm.ldx(BPF_DW, R1, R10, -96)
    asm.stx(BPF_DW, R9, 48, R1)

    # 56..72: comm[16]
    if use_skb_helpers:
        asm.st_imm(BPF_DW, R9, 56, 0)
        asm.st_imm(BPF_DW, R9, 64, 0)
    else:
        asm.st_imm(BPF_DW, R10, -80, 0)
        asm.st_imm(BPF_DW, R10, -72, 0)
        asm.mov64_reg(R1, R10)
        asm.alu64_imm(BPF_ADD, R1, -80)
        asm.mov32_imm(R2, 16)
        asm.call(FUNC_GET_CURRENT_COMM)
        asm.ldx(BPF_DW, R1, R10, -80)
        asm.stx(BPF_DW, R9, 56, R1)
        asm.ldx(BPF_DW, R1, R10, -72)
        asm.stx(BPF_DW, R9, 64, R1)

    asm.mov64_reg(R1, R9)
    asm.mov64_imm(R2, 0)
    asm.call(FUNC_RINGBUF_SUBMIT)

    asm.label("allow_exit")
    asm.mov64_imm(R0, 1)
    asm.exit()


def build_sock_addr_v4_prog(
    stats_fd: int,
    ringbuf_fd: int,
    *,
    hook_id: int,
    default_proto: int | None = None,
    notify_interval_ns: int = DEFAULT_NOTIFY_INTERVAL_NS,
) -> bytes:
    """Build BPF_PROG_TYPE_CGROUP_SOCK_ADDR IPv4 monitor bytecode."""
    asm = BpfAsm()
    asm.mov64_reg(R6, R1)

    # R2 = ctx->user_ip4 (u32, network byte order)
    asm.ldx(BPF_W, R2, R6, SA_USER_IP4)
    asm.jcc32_imm(BPF_JEQ, R2, 0, "allow_exit")

    # R3 = ctx->user_port & 0xffff (network byte order)
    asm.ldx(BPF_W, R3, R6, SA_USER_PORT)
    asm.alu32_imm(BPF_AND, R3, 0xFFFF)

    # Skip 127.0.0.0/8 EXCEPT port 53 (stub DNS 127.0.0.53:53)
    if sys.byteorder == "little":
        asm.mov32_reg(R4, R2)
        asm.alu32_imm(BPF_AND, R4, 0xFF)
    else:
        asm.mov32_reg(R4, R2)
        asm.alu32_imm(BPF_RSH, R4, 24)
    asm.jcc32_imm(BPF_JNE, R4, 127, "not_loopback")
    asm.jcc32_imm(BPF_JNE, R3, _HTONS_53, "allow_exit")

    asm.label("not_loopback")
    # Zero dst_ip[16] and write IPv4 in first 4 bytes
    asm.st_imm(BPF_DW, R10, -104, 0)
    asm.st_imm(BPF_DW, R10, -96, 0)
    asm.stx(BPF_W, R10, -104, R2)
    asm.stx(BPF_H, R10, -88, R3)
    asm.st_imm(BPF_B, R10, -86, socket.AF_INET)
    if default_proto is not None:
        asm.st_imm(BPF_B, R10, -85, default_proto)
    else:
        asm.ldx(BPF_W, R4, R6, SA_PROTOCOL)
        asm.stx(BPF_B, R10, -85, R4)

    asm.call(FUNC_GET_CURRENT_CGROUP_ID)
    asm.mov64_reg(R7, R0)
    asm.stx(BPF_DW, R10, -8, R7)

    _emit_stats_and_ringbuf_tail(
        asm,
        stats_fd=stats_fd,
        ringbuf_fd=ringbuf_fd,
        use_skb_helpers=False,
        hook_id=hook_id,
        ctx_reg=R6,
        notify_interval_ns=notify_interval_ns,
    )
    return asm.assemble()


def build_sock_addr_v6_prog(
    stats_fd: int,
    ringbuf_fd: int,
    *,
    hook_id: int,
    default_proto: int | None = None,
    notify_interval_ns: int = DEFAULT_NOTIFY_INTERVAL_NS,
) -> bytes:
    """Build BPF_PROG_TYPE_CGROUP_SOCK_ADDR IPv6 monitor bytecode."""
    asm = BpfAsm()
    asm.mov64_reg(R6, R1)

    asm.ldx(BPF_W, R2, R6, SA_USER_IP6)
    asm.ldx(BPF_W, R3, R6, SA_USER_IP6 + 4)
    asm.ldx(BPF_W, R4, R6, SA_USER_IP6 + 8)
    asm.ldx(BPF_W, R5, R6, SA_USER_IP6 + 12)

    asm.stx(BPF_W, R10, -104, R2)
    asm.stx(BPF_W, R10, -100, R3)
    asm.stx(BPF_W, R10, -96, R4)
    asm.stx(BPF_W, R10, -92, R5)

    # Load dport (network order u16)
    asm.ldx(BPF_W, R1, R6, SA_USER_PORT)
    asm.alu32_imm(BPF_AND, R1, 0xFFFF)
    asm.stx(BPF_H, R10, -88, R1)
    asm.st_imm(BPF_B, R10, -86, socket.AF_INET6)
    if default_proto is not None:
        asm.st_imm(BPF_B, R10, -85, default_proto)
    else:
        asm.ldx(BPF_W, R1, R6, SA_PROTOCOL)
        asm.stx(BPF_B, R10, -85, R1)

    # Check unspecified (::) and loopback (::1, except port 53)
    asm.jcc32_imm(BPF_JNE, R2, 0, "check_done")
    asm.jcc32_imm(BPF_JNE, R3, 0, "check_done")
    asm.jcc32_imm(BPF_JNE, R4, 0, "check_done")
    asm.jcc32_imm(BPF_JEQ, R5, 0, "allow_exit")
    asm.jcc32_imm(BPF_JNE, R5, _HTONL_1, "check_done")
    asm.ldx(BPF_H, R1, R10, -88)
    asm.jcc32_imm(BPF_JNE, R1, _HTONS_53, "allow_exit")

    asm.label("check_done")
    asm.call(FUNC_GET_CURRENT_CGROUP_ID)
    asm.mov64_reg(R7, R0)
    asm.stx(BPF_DW, R10, -8, R7)

    _emit_stats_and_ringbuf_tail(
        asm,
        stats_fd=stats_fd,
        ringbuf_fd=ringbuf_fd,
        use_skb_helpers=False,
        hook_id=hook_id,
        ctx_reg=R6,
        notify_interval_ns=notify_interval_ns,
    )
    return asm.assemble()


def build_inet_egress_prog(
    stats_fd: int,
    ringbuf_fd: int,
    *,
    notify_interval_ns: int = 1_000_000_000,
) -> bytes:
    """Build BPF_PROG_TYPE_CGROUP_SKB INET_EGRESS packet monitor bytecode.

    Captures non-loopback IPv4/IPv6 outbound packets (catching ICMP, raw sockets,
    and pre-existing sockets) via bpf_skb_load_bytes + bpf_skb_cgroup_id.
    """
    asm = BpfAsm()
    asm.mov64_reg(R6, R1)

    # Initialize IP stack fields cleanly
    asm.st_imm(BPF_DW, R10, -104, 0)
    asm.st_imm(BPF_DW, R10, -96, 0)
    asm.st_imm(BPF_W, R10, -88, 0)

    # Zero 40-byte L3 scratch buffer [FP-144..FP-104]
    for off in (-144, -136, -128, -120, -112):
        asm.st_imm(BPF_DW, R10, off, 0)

    asm.ldx(BPF_W, R2, R6, SKB_PROTOCOL)
    asm.jcc32_imm(BPF_JEQ, R2, _HTONS_ETH_P_IP, "is_v4")
    asm.jcc32_imm(BPF_JEQ, R2, _HTONS_ETH_P_IPV6, "is_v6")
    asm.jmp("allow_exit")

    # --- IPv4 packet ---
    asm.label("is_v4")
    asm.mov64_reg(R1, R6)
    asm.mov32_imm(R2, 0)
    asm.mov64_reg(R3, R10)
    asm.alu64_imm(BPF_ADD, R3, -144)
    asm.mov32_imm(R4, 20)
    asm.call(FUNC_SKB_LOAD_BYTES)
    asm.jcc_imm(BPF_JNE, R0, 0, "allow_exit")

    # daddr = *(u32*)(FP - 144 + 16) = *(FP - 128)
    asm.ldx(BPF_W, R2, R10, -128)
    asm.jcc32_imm(BPF_JEQ, R2, 0, "allow_exit")
    if sys.byteorder == "little":
        asm.mov32_reg(R4, R2)
        asm.alu32_imm(BPF_AND, R4, 0xFF)
    else:
        asm.mov32_reg(R4, R2)
        asm.alu32_imm(BPF_RSH, R4, 24)
    asm.jcc32_imm(BPF_JEQ, R4, 127, "allow_exit")

    asm.stx(BPF_W, R10, -104, R2)
    asm.st_imm(BPF_B, R10, -86, socket.AF_INET)
    # proto = *(u8*)(FP - 144 + 9) = *(FP - 135)
    asm.ldx(BPF_B, R3, R10, -135)
    asm.stx(BPF_B, R10, -85, R3)

    # Check if TCP (6) or UDP (17) to extract dport
    asm.jcc32_imm(BPF_JEQ, R3, socket.IPPROTO_TCP, "v4_l4")
    asm.jcc32_imm(BPF_JEQ, R3, socket.IPPROTO_UDP, "v4_l4")
    asm.jmp("have_skb_tuple")

    asm.label("v4_l4")
    asm.ldx(BPF_B, R2, R10, -144)
    asm.alu32_imm(BPF_AND, R2, 0x0F)
    asm.alu32_imm(BPF_LSH, R2, 2)
    asm.jcc32_imm(BPF_JLT, R2, 20, "have_skb_tuple")
    asm.jcc32_imm(BPF_JGT, R2, 60, "have_skb_tuple")
    asm.alu32_imm(BPF_ADD, R2, 2)  # dport offset inside TCP/UDP header
    asm.mov64_reg(R1, R6)
    asm.mov64_reg(R3, R10)
    asm.alu64_imm(BPF_ADD, R3, -88)
    asm.mov32_imm(R4, 2)
    asm.call(FUNC_SKB_LOAD_BYTES)
    asm.jmp("have_skb_tuple")

    # --- IPv6 packet ---
    asm.label("is_v6")
    asm.mov64_reg(R1, R6)
    asm.mov32_imm(R2, 0)
    asm.mov64_reg(R3, R10)
    asm.alu64_imm(BPF_ADD, R3, -144)
    asm.mov32_imm(R4, 40)
    asm.call(FUNC_SKB_LOAD_BYTES)
    asm.jcc_imm(BPF_JNE, R0, 0, "allow_exit")

    # daddr[0..16] at FP - 144 + 24 = FP - 120
    asm.ldx(BPF_W, R2, R10, -120)
    asm.ldx(BPF_W, R3, R10, -116)
    asm.ldx(BPF_W, R4, R10, -112)
    asm.ldx(BPF_W, R5, R10, -108)
    asm.stx(BPF_W, R10, -104, R2)
    asm.stx(BPF_W, R10, -100, R3)
    asm.stx(BPF_W, R10, -96, R4)
    asm.stx(BPF_W, R10, -92, R5)

    asm.jcc32_imm(BPF_JNE, R2, 0, "v6_non_lo")
    asm.jcc32_imm(BPF_JNE, R3, 0, "v6_non_lo")
    asm.jcc32_imm(BPF_JNE, R4, 0, "v6_non_lo")
    asm.jcc32_imm(BPF_JEQ, R5, 0, "allow_exit")
    asm.jcc32_imm(BPF_JEQ, R5, _HTONL_1, "allow_exit")

    asm.label("v6_non_lo")
    asm.st_imm(BPF_B, R10, -86, socket.AF_INET6)
    # nexthdr = *(u8*)(FP - 144 + 6) = *(FP - 138)
    asm.ldx(BPF_B, R3, R10, -138)
    asm.stx(BPF_B, R10, -85, R3)
    asm.jcc32_imm(BPF_JEQ, R3, socket.IPPROTO_TCP, "v6_l4")
    asm.jcc32_imm(BPF_JEQ, R3, socket.IPPROTO_UDP, "v6_l4")
    asm.jmp("have_skb_tuple")

    asm.label("v6_l4")
    asm.mov64_reg(R1, R6)
    asm.mov32_imm(R2, 42)
    asm.mov64_reg(R3, R10)
    asm.alu64_imm(BPF_ADD, R3, -88)
    asm.mov32_imm(R4, 2)
    asm.call(FUNC_SKB_LOAD_BYTES)

    asm.label("have_skb_tuple")
    asm.mov64_reg(R1, R6)
    asm.call(FUNC_SKB_CGROUP_ID)
    asm.jcc_imm(BPF_JEQ, R0, 0, "allow_exit")
    asm.mov64_reg(R7, R0)
    asm.stx(BPF_DW, R10, -8, R7)

    _emit_stats_and_ringbuf_tail(
        asm,
        stats_fd=stats_fd,
        ringbuf_fd=ringbuf_fd,
        use_skb_helpers=True,
        hook_id=HOOK_INET_EGRESS,
        ctx_reg=R6,
        notify_interval_ns=notify_interval_ns,
    )
    return asm.assemble()


@dataclass(frozen=True)
class ServiceNetEvent:
    cgroup_id: int
    ancestor_l2: int
    ancestor_l3: int
    pid: int
    uid: int
    dport: int
    family: int
    proto: int
    hook: int
    dst_ip: str
    comm: str


def decode_ringbuf_event(payload: bytes) -> ServiceNetEvent:
    if len(payload) < EVENT_STRUCT_SIZE:
        raise ValueError(f"Short eBPF event payload: {len(payload)} < {EVENT_STRUCT_SIZE}")
    (
        cgroup_id,
        ancestor_l2,
        ancestor_l3,
        pid,
        uid,
        dport_be,
        family,
        proto,
        hook,
        _pad_b,
        _pad_h,
        dst_raw,
        comm_raw,
    ) = struct.unpack(EVENT_STRUCT_FMT, payload[:EVENT_STRUCT_SIZE])

    dport = socket.ntohs(dport_be) if dport_be else 0
    if family == socket.AF_INET:
        dst_ip = socket.inet_ntop(socket.AF_INET, dst_raw[:4])
    elif family == socket.AF_INET6:
        dst_ip = socket.inet_ntop(socket.AF_INET6, dst_raw[:16])
    else:
        dst_ip = ""
    comm = comm_raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
    return ServiceNetEvent(
        cgroup_id=cgroup_id,
        ancestor_l2=ancestor_l2,
        ancestor_l3=ancestor_l3,
        pid=pid,
        uid=uid,
        dport=dport,
        family=family,
        proto=proto,
        hook=hook,
        dst_ip=dst_ip,
        comm=comm,
    )


def _roundup_8(n: int) -> int:
    return (n + 7) & ~7


class RingBufReader:
    """Userspace consumer for BPF_MAP_TYPE_RINGBUF without libbpf."""

    def __init__(self, map_fd: int, ring_size: int):
        self.map_fd = map_fd
        self.ring_size = ring_size
        self.page_size = mmap.PAGESIZE
        self.mask = ring_size - 1
        self._cons_mm = mmap.mmap(
            map_fd,
            self.page_size,
            mmap.MAP_SHARED,
            mmap.PROT_READ | mmap.PROT_WRITE,
            offset=0,
        )
        self._prod_mm = mmap.mmap(
            map_fd,
            self.page_size + 2 * ring_size,
            mmap.MAP_SHARED,
            mmap.PROT_READ,
            offset=self.page_size,
        )

    def poll_events(self, max_events: int = 256) -> list[bytes]:
        events: list[bytes] = []
        cons_pos = struct.unpack_from("=Q", self._cons_mm, 0)[0]
        start_cons_pos = cons_pos
        prod_pos = struct.unpack_from("=Q", self._prod_mm, 0)[0]
        data_base = self.page_size

        while cons_pos < prod_pos and len(events) < max_events:
            off = data_base + (cons_pos & self.mask)
            hdr_len, _pg_off = struct.unpack_from("=II", self._prod_mm, off)
            if hdr_len & BPF_RINGBUF_BUSY_BIT:
                break
            rec_len = hdr_len & 0x3FFFFFFF
            cons_pos += _roundup_8(BPF_RINGBUF_HDR_SZ + rec_len)
            if not (hdr_len & BPF_RINGBUF_DISCARD_BIT):
                payload = bytes(self._prod_mm[off + BPF_RINGBUF_HDR_SZ : off + BPF_RINGBUF_HDR_SZ + rec_len])
                events.append(payload)

        if cons_pos != start_cons_pos:
            struct.pack_into("=Q", self._cons_mm, 0, cons_pos)
        return events

    def close(self) -> None:
        for mm in (self._prod_mm, self._cons_mm):
            try:
                mm.close()
            except Exception:
                pass


class _BpfSyscall:
    """Thin raw SYS_bpf wrapper over libc.syscall."""

    def __init__(self):
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        self.libc = ctypes.CDLL(libc_name, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long
        self.sys_nr = _sys_bpf_nr()

    def call(self, cmd: int, attr_buf: ctypes.Array, size: int | None = None) -> int:
        sz = len(attr_buf) if size is None else size
        res = self.libc.syscall(
            ctypes.c_long(self.sys_nr),
            ctypes.c_int(cmd),
            ctypes.byref(attr_buf),
            ctypes.c_uint(sz),
        )
        if res < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        return int(res)

    def create_map(
        self,
        map_type: int,
        key_size: int,
        value_size: int,
        max_entries: int,
        name: str,
        flags: int = 0,
    ) -> int:
        buf = (ctypes.c_ubyte * 168)()
        struct.pack_into("=IIIII", buf, 0, map_type, key_size, value_size, max_entries, flags)
        raw_name = name.encode("ascii", errors="ignore")[:15]
        ctypes.memmove(ctypes.addressof(buf) + 28, raw_name, len(raw_name))
        return self.call(BPF_MAP_CREATE, buf)

    def load_prog(
        self,
        prog_type: int,
        expected_attach_type: int,
        insns: bytes,
        name: str,
        license_str: str = "GPL",
    ) -> int:
        if len(insns) % 8 != 0:
            raise ValueError("BPF instructions must be 8-byte aligned")
        insn_cnt = len(insns) // 8
        insn_arr = (ctypes.c_ubyte * len(insns)).from_buffer_copy(insns)
        lic_buf = ctypes.create_string_buffer(license_str.encode("ascii"))
        log_buf = (ctypes.c_ubyte * 32768)()

        buf = (ctypes.c_ubyte * 168)()
        struct.pack_into(
            "=IIQQIIQ",
            buf,
            0,
            prog_type,
            insn_cnt,
            ctypes.addressof(insn_arr),
            ctypes.addressof(lic_buf),
            1,
            len(log_buf),
            ctypes.addressof(log_buf),
        )
        raw_name = name.encode("ascii", errors="ignore")[:15]
        ctypes.memmove(ctypes.addressof(buf) + 48, raw_name, len(raw_name))
        struct.pack_into("=I", buf, 68, expected_attach_type)
        try:
            return self.call(BPF_PROG_LOAD, buf)
        except OSError as exc:
            log_txt = bytes(log_buf).split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
            if log_txt:
                tail = "\n".join(log_txt.splitlines()[-40:])
                raise OSError(exc.errno, f"{exc.strerror}: {tail}") from exc
            raise

    def link_create(self, prog_fd: int, target_fd: int, attach_type: int) -> int:
        buf = (ctypes.c_ubyte * 168)()
        struct.pack_into("=IIII", buf, 0, prog_fd, target_fd, attach_type, 0)
        return self.call(BPF_LINK_CREATE, buf)

    def prog_attach(self, target_fd: int, prog_fd: int, attach_type: int) -> None:
        buf = (ctypes.c_ubyte * 168)()
        struct.pack_into("=IIII", buf, 0, target_fd, prog_fd, attach_type, BPF_F_ALLOW_MULTI)
        self.call(BPF_PROG_ATTACH, buf)

    def prog_detach(self, target_fd: int, prog_fd: int, attach_type: int) -> None:
        buf = (ctypes.c_ubyte * 168)()
        struct.pack_into("=III", buf, 0, target_fd, prog_fd, attach_type)
        self.call(BPF_PROG_DETACH, buf)

    def map_lookup_all(self, map_fd: int) -> dict[int, tuple[int, int, int, int]]:
        out: dict[int, tuple[int, int, int, int]] = {}
        key_buf = (ctypes.c_ubyte * 8)()
        next_key_buf = (ctypes.c_ubyte * 8)()
        val_buf = (ctypes.c_ubyte * STATS_STRUCT_SIZE)()
        attr = (ctypes.c_ubyte * 168)()

        cur_key_ptr = 0
        while True:
            ctypes.memset(attr, 0, 168)
            struct.pack_into("=I", attr, 0, map_fd)
            struct.pack_into("=QQ", attr, 8, cur_key_ptr, ctypes.addressof(next_key_buf))
            try:
                self.call(BPF_MAP_GET_NEXT_KEY, attr)
            except OSError:
                break
            ctypes.memmove(key_buf, next_key_buf, 8)
            cur_key_ptr = ctypes.addressof(key_buf)

            ctypes.memset(attr, 0, 168)
            struct.pack_into("=I", attr, 0, map_fd)
            struct.pack_into("=QQ", attr, 8, ctypes.addressof(key_buf), ctypes.addressof(val_buf))
            try:
                self.call(BPF_MAP_LOOKUP_ELEM, attr)
            except OSError:
                continue
            cg_id = struct.unpack_from("=Q", key_buf, 0)[0]
            stats = struct.unpack_from(STATS_STRUCT_FMT, val_buf, 0)
            out[cg_id] = stats
        return out


class ServiceEBPFMonitor:
    """Manages cgroup v2 eBPF attachments and streams ServiceNetEvent callbacks."""

    def __init__(
        self,
        cgroup_root: str = "/sys/fs/cgroup",
        on_event: Callable[[ServiceNetEvent], None] | None = None,
        ring_bytes: int = 256 * 1024,
        max_cgroups: int = 8192,
    ):
        self.cgroup_root = cgroup_root
        self.on_event = on_event
        self.ring_bytes = ring_bytes
        self.max_cgroups = max_cgroups
        self._bpf: _BpfSyscall | None = None
        self._cg_fd: int | None = None
        self._stats_fd: int | None = None
        self._ring_fd: int | None = None
        self._ring_reader: RingBufReader | None = None
        self._prog_fds: list[tuple[int, int]] = []
        self._link_fds: list[int] = []
        self._attached_progs: list[tuple[int, int]] = []
        self._wake_r: int | None = None
        self._wake_w: int | None = None
        self._thread: threading.Thread | None = None
        self._running = False
        self.active = False
        self.error: str | None = None

    def start(self) -> bool:
        try:
            bpf = _BpfSyscall()
            cg_fd = os.open(self.cgroup_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            stats_fd = bpf.create_map(BPF_MAP_TYPE_HASH, 8, STATS_STRUCT_SIZE, self.max_cgroups, "vpnd_svc_stat")
            ring_fd = bpf.create_map(BPF_MAP_TYPE_RINGBUF, 0, 0, self.ring_bytes, "vpnd_svc_rb")
            ring_reader = RingBufReader(ring_fd, self.ring_bytes)

            specs = [
                (
                    BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
                    BPF_CGROUP_INET4_CONNECT,
                    "vpnd_conn4",
                    build_sock_addr_v4_prog(stats_fd, ring_fd, hook_id=HOOK_CONNECT4),
                ),
                (
                    BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
                    BPF_CGROUP_INET6_CONNECT,
                    "vpnd_conn6",
                    build_sock_addr_v6_prog(stats_fd, ring_fd, hook_id=HOOK_CONNECT6),
                ),
                (
                    BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
                    BPF_CGROUP_UDP4_SENDMSG,
                    "vpnd_udp4",
                    build_sock_addr_v4_prog(
                        stats_fd, ring_fd, hook_id=HOOK_UDP4_SENDMSG, default_proto=socket.IPPROTO_UDP
                    ),
                ),
                (
                    BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
                    BPF_CGROUP_UDP6_SENDMSG,
                    "vpnd_udp6",
                    build_sock_addr_v6_prog(
                        stats_fd, ring_fd, hook_id=HOOK_UDP6_SENDMSG, default_proto=socket.IPPROTO_UDP
                    ),
                ),
                (
                    BPF_PROG_TYPE_CGROUP_SKB,
                    BPF_CGROUP_INET_EGRESS,
                    "vpnd_egress",
                    build_inet_egress_prog(stats_fd, ring_fd),
                ),
            ]

            self._bpf = bpf
            self._cg_fd = cg_fd
            self._stats_fd = stats_fd
            self._ring_fd = ring_fd
            self._ring_reader = ring_reader

            for ptype, atype, pname, code in specs:
                pfd = bpf.load_prog(ptype, atype, code, pname)
                self._prog_fds.append((pfd, atype))
                try:
                    lfd = bpf.link_create(pfd, cg_fd, atype)
                    self._link_fds.append(lfd)
                except OSError:
                    bpf.prog_attach(cg_fd, pfd, atype)
                    self._attached_progs.append((pfd, atype))

            self._wake_r, self._wake_w = os.pipe()
            os.set_blocking(self._wake_r, False)
            self._running = True
            self._thread = threading.Thread(target=self._poll_loop, daemon=True)
            self._thread.start()
            self.active = True
            self.error = None
            return True
        except Exception as exc:
            self.error = str(exc)
            self.active = False
            self.stop()
            return False

    def _poll_loop(self) -> None:
        if self._ring_fd is None or self._wake_r is None or self._ring_reader is None:
            return
        ep = select.epoll()
        ep.register(self._ring_fd, select.EPOLLIN)
        ep.register(self._wake_r, select.EPOLLIN)
        try:
            while self._running:
                try:
                    ready = ep.poll(timeout=1.0)
                except InterruptedError:
                    continue
                if any(fd == self._wake_r for fd, _ in ready):
                    break
                if any(fd == self._ring_fd for fd, _ in ready) or not ready:
                    self.drain_once()
        finally:
            ep.close()

    def drain_once(self) -> int:
        if self._ring_reader is None:
            return 0
        count = 0
        for raw in self._ring_reader.poll_events():
            try:
                ev = decode_ringbuf_event(raw)
                count += 1
                if self.on_event is not None:
                    self.on_event(ev)
            except Exception:
                continue
        return count

    def read_stats(self) -> dict[int, tuple[int, int, int, int]]:
        if self._bpf is None or self._stats_fd is None:
            return {}
        try:
            return self._bpf.map_lookup_all(self._stats_fd)
        except Exception:
            return {}

    def stop(self) -> None:
        self._running = False
        if self._wake_w is not None:
            try:
                os.write(self._wake_w, b"x")
            except OSError:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

        for fd_attr in ("_wake_r", "_wake_w"):
            fd = getattr(self, fd_attr)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, fd_attr, None)

        if self._ring_reader is not None:
            self._ring_reader.close()
            self._ring_reader = None

        # Close bpf_link fds first (auto-detaches)
        for lfd in self._link_fds:
            try:
                os.close(lfd)
            except OSError:
                pass
        self._link_fds.clear()

        if self._bpf is not None and self._cg_fd is not None:
            for pfd, atype in self._attached_progs:
                try:
                    self._bpf.prog_detach(self._cg_fd, pfd, atype)
                except OSError:
                    pass
        self._attached_progs.clear()

        for pfd, _ in self._prog_fds:
            try:
                os.close(pfd)
            except OSError:
                pass
        self._prog_fds.clear()

        for fd_attr in ("_ring_fd", "_stats_fd", "_cg_fd"):
            fd = getattr(self, fd_attr)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, fd_attr, None)
        self.active = False
