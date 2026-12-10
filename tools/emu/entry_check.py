#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
entry_check.py -- 候选入口"起飞前检查单"静态工具

对给定的入口地址:
  A) ARM / Thumb 双向反汇编, 用"可解码比例 + 终止符 + 序言 + 非法指令"四项判模式
  B) 列出前 N 字节内所有 b/bl/blx/bx 目标, 标注镜像内/外
  C) 扫 movw/movt 组合与 ldr pc 字面量, 得到将被访问的绝对地址, 与已知桩页比对
  D) 按 bl 目标做两层调用链追踪, 判断指定"目标函数"是否可达
只读, 不进 unicorn, 不改镜像。
"""
import argparse
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from capstone import CS_OP_IMM, CS_OP_REG, CS_OP_MEM
from capstone.arm import ARM_REG_PC

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_IMG = os.path.normpath(os.path.join(HERE, "..", "mod", "a7cr_cpappb.bin"))
BASE = 0x00108000

# 已知桩页 (来自 static_triage.json)
KNOWN_STUB_PAGES = {
    0x03E42000: "轮询握手页 4KB (fill 0, 假设级)",
    0x01B88000: "MMU 根页表+L2 32KB (fill 0, 确定级)",
}

BAD_MNEMONICS = {"udf", "svc", "cdp", "ldc", "stc", "mcrr", "mrrc", "bkpt"}


def line_end(words):
    """粗略判断字面量池边界: 返回 4 字节对齐的"看起来像指令"的字数比例."""
    return words


class Image(object):
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        self.base = BASE
        self.end = BASE + len(self.data)

    def slice(self, va, n):
        if va < self.base or va + n > self.end:
            return b""
        return self.data[va - self.base: va - self.base + n]

    def outside(self, a):
        return a < self.base or a >= self.end

    def word(self, va):
        b = self.slice(va, 4)
        return struct.unpack("<I", b)[0] if len(b) == 4 else None


def decode(img, va, size, mode):
    md = Cs(CS_ARCH_ARM, mode)
    md.detail = True
    insns = list(md.disasm(img.slice(va, size), va))
    covered = sum(i.size for i in insns)
    return insns, covered


def judge_mode(img, va, size=64):
    """用可解码覆盖率 + 非法指令 + 序言/终止符判模式. 返回 dict."""
    out = {}
    for mode, name in ((CS_MODE_ARM, "ARM"), (CS_MODE_THUMB, "THUMB")):
        insns, covered = decode(img, va, size, mode)
        bad = [i for i in insns if i.mnemonic in BAD_MNEMONICS]
        first = insns[0] if insns else None
        prologue = bool(first and (first.mnemonic.startswith("push")
                                   or first.mnemonic in ("stmdb", "stp")
                                   or first.mnemonic == "sub"))
        term = [i for i in insns if i.mnemonic in ("bx", "b", "pop")
                and ("lr" in i.op_str or "pc" in i.op_str or i.mnemonic == "b")]
        out[name] = {
            "n_insn": len(insns),
            "covered": covered,
            "cover_ratio": covered / float(size),
            "bad": [(i.address, i.mnemonic, i.op_str) for i in bad][:6],
            "first": (first.mnemonic + " " + first.op_str) if first else None,
            "prologue": prologue,
            "terminators": [(i.address, i.mnemonic, i.op_str) for i in term][:4],
        }
    return out


def branch_targets(img, va, size, lo=None, hi=None):
    insns, _ = decode(img, va, size, CS_MODE_ARM)
    res = []
    for i in insns:
        m = i.mnemonic
        if m not in ("b", "bl", "blx", "bx", "bne", "beq", "bgt", "blt",
                     "bge", "ble", "bhi", "bls", "bcs", "bcc", "bmi", "bpl"):
            continue
        tgt = None
        tmode = None
        for op in i.operands:
            if op.type == CS_OP_IMM:
                tgt = op.imm & 0xFFFFFFFF
            elif op.type == CS_OP_REG:
                tmode = i.reg_name(op.reg)
        if tgt is None and tmode:
            continue                      # 寄存器间接, 静态不可知
        inner = None if tgt is None else (not img.outside(tgt))
        res.append({
            "pc": i.address, "insn": "%s %s" % (m, i.op_str),
            "target": tgt, "inside": inner,
            "thumb": (bool(tgt & 1) if tgt is not None else None),
        })
    return res


def imm_targets(img, va, size):
    """movw/movt 合成 + ldr pc 字面量 -> 绝对地址清单."""
    insns, _ = decode(img, va, size, CS_MODE_ARM)
    out = []
    pend = {}
    for i in insns:
        ops = i.operands
        if i.mnemonic == "movw" and ops and ops[0].type == CS_OP_REG:
            rd = i.reg_name(ops[0].reg)
            pend[rd] = (ops[1].imm & 0xFFFF, i.address)
        elif i.mnemonic == "movt" and ops and ops[0].type == CS_OP_REG:
            rd = i.reg_name(ops[0].reg)
            if rd in pend:
                lo, at = pend.pop(rd)
                a = ((ops[1].imm & 0xFFFF) << 16) | lo
                out.append({"at": at, "reg": rd, "addr": a,
                            "how": "movw/movt", "inside": not img.outside(a)})
        elif i.mnemonic in ("ldr", "ldrb") and len(ops) >= 2 and \
                ops[1].type == CS_OP_MEM and ops[1].mem.base == ARM_REG_PC:
            lit = i.address + 8 + ops[1].mem.disp
            v = img.word(lit)
            if v is not None:
                out.append({"at": i.address, "reg": i.reg_name(ops[0].reg),
                            "addr": v, "how": "pc-literal@%#x" % lit,
                            "inside": not img.outside(v)})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", default=DEFAULT_IMG)
    ap.add_argument("--entry", action="append", default=None)
    ap.add_argument("--size", type=lambda x: int(x, 0), default=0x200)
    ap.add_argument("--probe64", action="store_true")
    ap.add_argument("--callchain", default=None,
                    help="检查该地址是否在两层调用链上, 例如 0x499438")
    a = ap.parse_args()

    img = Image(a.img)
    entries = [int(x, 0) for x in (a.entry or ["0x61a0b8", "0x60d53c"])]

    for e in entries:
        print("=" * 70)
        print("ENTRY %#x   (镜像内: %s)" % (e, not img.outside(e)))
        j = judge_mode(img, e, 64)
        for k in ("ARM", "THUMB"):
            v = j[k]
            print("  [%s] insn=%d cover=%.2f first=%s prologue=%s bad=%d" % (
                k, v["n_insn"], v["cover_ratio"], v["first"], v["prologue"], len(v["bad"])))
            if v["bad"]:
                print("        illegal:", v["bad"][:3])
        print("  -- branches in first %#x bytes --" % a.size)
        for b in branch_targets(img, e, a.size):
            print("     %08x %-22s -> %s %s%s" % (
                b["pc"], b["insn"],
                ("%#010x" % b["target"]) if b["target"] is not None else "?",
                "(in)" if b["inside"] else "(OUT)",
                (" THUMB" if b["thumb"] else " ARM") if b["thumb"] is not None else ""))
        print("  -- movw/movt + pc-literal in first %#x bytes --" % a.size)
        for t in imm_targets(img, e, a.size):
            pg = t["addr"] & ~0xFFF
            mark = ""
            if pg in KNOWN_STUB_PAGES:
                mark = "  <= 已知桩页: " + KNOWN_STUB_PAGES[pg]
            elif not t["inside"]:
                mark = "  <= 外部, 未布桩!"
            print("     @%08x %-11s r%-3s %#010x %s%s" % (
                t["at"], t["how"], t["reg"], t["addr"],
                "(in)" if t["inside"] else "(OUT)", mark))

    if a.callchain:
        want = int(a.callchain, 0)
        seen = set()
        frontier = list(entries)
        depth = 0
        hit = None
        while frontier and depth < 2:
            nxt = []
            for e in frontier:
                for b in branch_targets(img, e, 0x200):
                    t = b["target"]
                    if t is None or img.outside(t):
                        continue
                    t &= ~1
                    if t == want:
                        hit = (e, b["pc"], b["insn"])
                    if t in seen:
                        continue
                    seen.add(t)
                    if b["insn"].startswith("bl"):
                        nxt.append(t)
            frontier = nxt
            depth += 1
        print("=" * 70)
        print("CALLCHAIN %#x reachable(=2 layers): %s" % (
            want, ("YES via %#x at %#x (%s)" % hit) if hit else "NO"))
        print("visited (%d, non-exhaustive):" % len(seen))
        for t in sorted(seen)[:60]:
            print("   %#010x" % t)


if __name__ == "__main__":
    sys.exit(main())
