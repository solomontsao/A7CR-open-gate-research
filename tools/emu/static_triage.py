#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
static_triage.py -- A7CR cpapp 镜像入口段静态分诊 / 外设桩清单生成器

用途
----
只读分析 work/fw/mod/a7cr_cpappb.bin 的复位向量与初始化段, 输出三张表:
  1) CP15 / 协处理器访问点
  2) MMIO 候选 (ldr/str 目标地址经常量传播解析后落在镜像之外)
  3) 模式切换点 (bx/blx 的 bit0, msr cpsr 的 T 位)
另外自动识别 "读-比较-回跳" 型握手轮询 (poll loop), 这是仿真最先卡住的一类点。

设计原则
--------
* 不修改镜像, 不写内存, 不启动 unicorn. 纯 capstone.
* 地址常量来自寄存器常量传播: mov/movw/movt/add/sub/orr/mvn/ldr(literal).
  规则很保守: bl 视为 clobber r0-r3/ip/lr; 其余任何非上述指令写寄存器即失效.
* 判断 "镜像之外" 用 [LOAD_BASE, LOAD_BASE+len(file)).
* 每条 stub 都带 reason 字段, 说明数值依据与对后续分支的影响.

用法
----
  python static_triage.py                      # 默认入口窗口 0x108000..0x108A10
  python static_triage.py --lo 0x108000 --hi 0x109000
  python static_triage.py --json triage.json
"""

import argparse
import json
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone import CS_OP_MEM, CS_OP_IMM, CS_OP_REG
from capstone.arm import ARM_REG_PC, ARM_REG_SP, ARM_REG_LR

# ---------------------------------------------------------------- 基本常量
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_IMG = os.path.normpath(os.path.join(HERE, "..", "mod", "a7cr_cpappb.bin"))
LOAD_BASE = 0x00108000          # 已确认: 镜像载入基址 = 文件偏移 0
ENTRY = 0x00108000              # 复位向量
TRAMPOLINE_TARGET = 0x00108010  # 跳板落点 (CP15 初始化)

REGS = {
    "r0": 0, "r1": 1, "r2": 2, "r3": 3, "r4": 4, "r5": 5, "r6": 6, "r7": 7,
    "r8": 8, "sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14, "pc": 15,
}
REG_NAMES = {v: k for k, v in REGS.items()}


class Image(object):
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = f.read()
        self.base = LOAD_BASE
        self.end = LOAD_BASE + len(self.data)
        self.path = path

    def outside(self, addr):
        return addr < self.base or addr >= self.end

    def contains(self, addr, size=1):
        return self.base <= addr and addr + size <= self.end

    def word(self, addr):
        if not self.contains(addr, 4):
            return None
        return struct.unpack_from("<I", self.data, addr - self.base)[0]

    def slice(self, addr, size):
        if not self.contains(addr, size):
            return b""
        return self.data[addr - self.base: addr - self.base + size]


# ---------------------------------------------------------------- 常量传播
CLOBBER_ON_BL = {"r0", "r1", "r2", "r3", "ip", "lr"}


def _reg_name(insn, rid):
    return insn.reg_name(rid) or ("r%d" % rid)


def _imm_of(op):
    if op.type == CS_OP_IMM:
        return op.imm
    return None


def step_consts(insn, consts):
    """执行一条指令的保守常量传播. 返回 dict 的增量变更(就地修改)."""
    m = insn.mnemonic
    ops = insn.operands

    def kill(*names):
        for n in names:
            consts.pop(n, None)

    # ---- 会破坏 r0-r3/ip/lr 的
    if m in ("bl", "blx") and not (m == "blx" and ops and ops[0].type == CS_OP_REG):
        kill(*CLOBBER_ON_BL)
        if m == "bl":
            return
    if m.startswith("ldm") or m.startswith("pop"):
        for op in ops:
            if op.type == CS_OP_REG:
                kill(_reg_name(insn, op.reg))
            elif op.type == CS_OP_MEM and op.mem.base:
                kill(_reg_name(insn, op.mem.base))
        return
    if m in ("bx", "blx", "b", "bne", "beq", "blt", "bge", "bgt", "ble",
             "bhi", "bls", "bcs", "bcc", "bmi", "bpl", "bvs", "bvc"):
        return

    # ---- 目标寄存器写入
    if not ops:
        return

    # mov / movw / movt / mvn
    if m in ("mov", "movw", "movt", "mvn") and ops[0].type == CS_OP_REG:
        dst = _reg_name(insn, ops[0].reg)
        src = ops[1] if len(ops) > 1 else None
        if src is None:
            kill(dst)
            return
        if src.type == CS_OP_IMM:
            v = src.imm & 0xFFFFFFFF
            if dst == "pc":
                return
            if m in ("movw",):
                consts.pop(dst, None)
                # movw 只置低半字, 高半字保留 -> 无法确定; 除非前值已知
                consts[dst] = ("movw", v & 0xFFFF)
                return
            if m in ("movt",):
                prev = consts.get(dst)
                if isinstance(prev, tuple) and prev[0] == "movw":
                    consts[dst] = ("const", ((v & 0xFFFF) << 16) | prev[1], "addr")
                else:
                    consts.pop(dst, None)
                return
            if m == "mvn":
                consts[dst] = ("const", (~v) & 0xFFFFFFFF, "val")
                return
            consts[dst] = ("const", v, "addr" if v >= 0x10000 else "val")
            return
        if src.type == CS_OP_REG:
            s = src.reg
            if dst == "pc":
                return
            if m == "mov":
                pv = consts.get(_reg_name(insn, s))
                if isinstance(pv, tuple) and pv[0] == "const":
                    consts[dst] = pv
                else:
                    consts.pop(dst, None)
                return
            kill(dst)
            return
        kill(dst)
        return

    # add / sub / orr / and / bic / eor  (reg 或 imm 第二操作数)
    if m in ("add", "sub", "orr", "and", "bic", "eor", "adc", "sbc", "rsb") \
            and ops[0].type == CS_OP_REG and len(ops) >= 3:
        dst = _reg_name(insn, ops[0].reg)
        if dst == "pc":
            return
        a, b = ops[1], ops[2]
        va = None
        tag = "val"
        if a.type == CS_OP_REG:
            pv = consts.get(_reg_name(insn, a.reg))
            if isinstance(pv, tuple) and pv[0] == "const":
                va, tag = pv[1], pv[2]
        elif a.type == CS_OP_IMM:
            va = a.imm & 0xFFFFFFFF
            tag = "addr" if va >= 0x10000 else "val"
        vb = None
        if b.type == CS_OP_REG:
            pv = consts.get(_reg_name(insn, b.reg))
            if isinstance(pv, tuple) and pv[0] == "const":
                vb = pv[1]
        elif b.type == CS_OP_IMM:
            vb = b.imm & 0xFFFFFFFF
        if va is None or vb is None:
            consts.pop(dst, None)
            return
        if m == "add":
            r = (va + vb) & 0xFFFFFFFF
        elif m == "sub":
            r = (va - vb) & 0xFFFFFFFF
        elif m == "orr":
            r = va | vb
        elif m == "and":
            r = va & vb
        elif m == "bic":
            r = va & (~vb & 0xFFFFFFFF)
        elif m == "eor":
            r = va ^ vb
        elif m == "adc":
            r = (va + vb) & 0xFFFFFFFF
        elif m == "sbc":
            r = (va - vb) & 0xFFFFFFFF
        else:  # rsb
            r = (vb - va) & 0xFFFFFFFF
        consts[dst] = ("const", r, tag)
        return

    # ldr literal: 若字面量落在镜像内, 直接读出其值当作常量 (初始化段常见手法)
    if m in ("ldr", "ldrb") and ops[0].type == CS_OP_REG and len(ops) >= 2:
        dst = _reg_name(insn, ops[0].reg)
        mem = ops[1]
        consts.pop(dst, None)
        if mem.type == CS_OP_MEM and mem.mem.base == ARM_REG_PC and step_consts.img is not None:
            lit = insn.address + 8 + mem.mem.disp
            if m == "ldr":
                v = step_consts.img.word(lit)
            else:
                b = step_consts.img.slice(lit, 1)
                v = b[0] if b else None
            if v is not None:
                consts[dst] = ("const", v & 0xFFFFFFFF,
                               "addr" if v >= 0x10000 else "val")
        return

    # ---- 其他一切: 破坏首个寄存器操作数
    if ops[0].type == CS_OP_REG:
        kill(_reg_name(insn, ops[0].reg))
        if ops[0].reg == ARM_REG_PC:
            pass
    elif ops[0].type == CS_OP_MEM and ops[0].mem.base:
        kill(_reg_name(insn, ops[0].mem.base))


step_consts.img = None


def mem_target(insn, consts, img, op):
    """解析 mem 操作数的绝对地址. 返回 (addr, how) 或 (None, why)."""
    if op.type != CS_OP_MEM:
        return None, "not-mem"
    base = op.mem.base
    disp = op.mem.disp
    index = op.mem.index
    if base == ARM_REG_PC:
        # ARM 状态: pc = 当前指令 + 8
        addr = insn.address + 8 + disp
        return addr & 0xFFFFFFFF, "pc-literal"
    if index != 0:
        return None, "indexed"
    if base == 0:
        return disp & 0xFFFFFFFF, "absolute"
    name = _reg_name(insn, base)
    pv = consts.get(name)
    if isinstance(pv, tuple) and pv[0] == "const":
        return (pv[1] + disp) & 0xFFFFFFFF, "reg-const(%s)" % name
    return None, "reg-unknown(%s)" % name


# ---------------------------------------------------------------- 解析一步
def analyse(insn, consts, img):
    m = insn.mnemonic
    out = {}
    ops = insn.operands

    # --- 协处理器 (CP15 / CP14)
    if m in ("mrc", "mcr", "mrrc", "mcrr", "ldc", "stc", "cdp") or m.startswith("mrc"):
        out["kind"] = "cp"
        out["cp"] = ops[0].cpid if ops and ops[0].type == CS_OP_REG else None
        out["text"] = "%s %s" % (m, insn.op_str)
        # mrc/mrrc 的目标寄存器内容由协处理器决定 -> 常量失效
        if m in ("mrc", "mrrc"):
            for op in ops[2:]:
                if op.type == CS_OP_REG:
                    consts.pop(_reg_name(insn, op.reg), None)
        return out, consts

    # --- msr cpsr -> 模式/Thumb 位切换
    if m == "msr" and ops and "cpsr" in (insn.op_str or ""):
        src = ops[1] if len(ops) > 1 else None
        v = None
        if src is not None and src.type == CS_OP_REG:
            pv = consts.get(_reg_name(insn, src.reg))
            if isinstance(pv, tuple) and pv[0] == "const":
                v = pv[1]
        elif src is not None and src.type == CS_OP_IMM:
            v = src.imm & 0xFFFFFFFF
        out["kind"] = "msr-cpsr"
        out["value"] = v
        if v is not None:
            out["mode"] = v & 0x1F
            out["thumb"] = bool(v & 0x20)
            out["irq_mask"] = bool(v & 0x80)
            out["fiq_mask"] = bool(v & 0x40)
            out["abort_mask"] = bool(v & 0x100)
        step_consts(insn, consts)
        return out, consts

    # --- 间接跳转 / 模式切换
    if m in ("bx", "blx", "mov") and ops and ops[0].type == CS_OP_REG \
            and (_reg_name(insn, ops[0].reg) == "pc"):
        src = ops[1] if len(ops) > 1 else None
        v = None
        if src is not None and src.type == CS_OP_REG:
            pv = consts.get(_reg_name(insn, src.reg))
            if isinstance(pv, tuple) and pv[0] == "const":
                v = pv[1]
        out["kind"] = "branch-reg"
        out["target_reg"] = _reg_name(insn, src.reg) if src is not None and src.type == CS_OP_REG else None
        out["value"] = v
        if v is not None:
            out["target"] = v & ~1
            out["to_thumb"] = bool(v & 1)
        step_consts(insn, consts)
        return out, consts

    # --- 调用: 参数寄存器里若持有镜像外地址, 说明被调者会做批量外部读写
    if m == "bl" and len(ops) == 1 and ops[0].type == CS_OP_IMM:
        ext = {}
        for rn in ("r0", "r1", "r2", "r3"):
            pv = consts.get(rn)
            # 只认 "已确认是地址" 的常量: 由 movw/movt 合成或 pc 字面量载入
            if isinstance(pv, tuple) and pv[0] == "const" and pv[2] == "addr" \
                    and img.outside(pv[1]):
                ext[rn] = pv[1]
        if ext:
            n = {}
            pv = consts.get("r2")
            if isinstance(pv, tuple) and pv[0] == "const":
                n["r2_len"] = pv[1]
            out["kind"] = "ext-arg"
            out["callee"] = ops[0].imm
            out["args"] = ext
            out.update(n)
            step_consts(insn, consts)
            return out, consts

    # --- 内存访问
    if m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "str", "strb", "strh",
             "ldrd", "strd") and ops and ops[-1].type == CS_OP_MEM:
        addr, how = mem_target(insn, consts, img, ops[-1])
        out["kind"] = "mem"
        out["rw"] = "read" if m.startswith("ldr") else "write"
        out["target"] = addr
        out["how"] = how
        if addr is not None and img.outside(addr):
            out["kind"] = "mmio"
            out["note"] = "外部地址(镜像 %#x..%#x 之外)" % (img.base, img.end)
        step_consts(insn, consts)
        return out, consts

    step_consts(insn, consts)
    return out, consts


# ---------------------------------------------------------------- 主扫描
def sweep(img, lo, hi):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    step_consts.img = img
    consts = {}
    rows = []
    code = img.slice(lo, hi - lo)
    for insn in md.disasm(code, lo):
        info, consts = analyse(insn, dict(consts), img)
        row = {
            "addr": insn.address,
            "size": insn.size,
            "bytes": insn.bytes.hex(),
            "text": ("%s %s" % (insn.mnemonic, insn.op_str)).strip(),
            "mnemonic": insn.mnemonic,
        }
        row.update(info)
        rows.append(row)
    return rows


def find_polls(rows):
    """识别 ldr/ldrb -> cmp #imm -> bne 回跳到 ldr 的握手轮询."""
    polls = []
    by_addr = {r["addr"]: i for i, r in enumerate(rows)}
    for i, r in enumerate(rows):
        if r.get("kind") != "mmio" or r.get("rw") != "read":
            continue
        for j in range(i + 1, min(i + 4, len(rows))):
            c = rows[j]
            if c["mnemonic"] != "cmp":
                continue
            for k in range(j + 1, min(j + 4, len(rows))):
                b = rows[k]
                if b["mnemonic"] not in ("bne", "b", "blt", "bge", "beq"):
                    continue
                tgt = _branch_target(b)
                if tgt is not None and tgt <= r["addr"] + 4 and tgt >= r["addr"] - 16:
                    polls.append({
                        "load_addr": r["addr"],
                        "load_text": r["text"],
                        "target": r.get("target"),
                        "cmp_addr": c["addr"],
                        "cmp_text": c["text"],
                        "branch_addr": b["addr"],
                        "branch_text": b["text"],
                        "branch_target": tgt,
                    })
                break
    return polls


def _branch_target(row):
    text = row["text"]
    for tok in text.replace(",", " ").split():
        if tok.startswith("#"):
            try:
                return int(tok[1:], 0)
            except ValueError:
                pass
        if tok.startswith("0x"):
            try:
                return int(tok, 16)
            except ValueError:
                pass
    return None


# ---------------------------------------------------------------- 桩表设计
STUB_PLAN = {
    0x03E42001: {
        "map_size": 0x1000,
        "fill": 0x00,
        "why": "0x108980 `cmp r1,#0` + `bne 0x10897c` 自旋, 只有读到 0 才 bx lr 返回;"
               "若给非 0 则永不退出. 语义为 '该外设块就绪' 握手位, 复位态按未就绪=0 处理,"
               "使流程立刻返回调用者继续初始化.",
        "effect": "0x108980 cmp 结果 Z=1 -> 0x108984 bne 不跳 -> 0x108988 bx lr",
    },
    0x03E42000: {
        "map_size": 0x1000,
        "fill": 0x00,
        "why": "0x1089ec `ldrb` 后 `cmp r1,#0`, 只有 Z=1 才跳过 `movw/movt`+`strne`;"
               "给 0 保持 '不写回' 的最小路径, 避免把 0xD0220000 塞进调用者的栈槽 (sp+0x10)."
               "该槽后续被 0x10842c 当输出指针使用, 写脏值可能污染后续逻辑.",
        "effect": "0x1089f0 cmp Z=1 -> 0x1089f4 movwne/0x1089f8 movtne/0x1089fc strne 全部不执行 -> 0x108a00 bx lr",
    },
    0x01B88000: {
        "map_size": 0x8000,
        "fill": 0x00,
        "level": "确定(终点)",
        "why": "【主证据·确定】终点 0x01B88000 有两路独立印证: "
               "(a) 镜像内描述符表 desc[+0x15c] (VA 0x12815C) 本身就存着 0x01B88000; "
               "(b) 实跑首写地址就是 0x1B88000/0x1B8C000。"
               "【推导链·已复核】0x1083bc memcpy(0x108da0, 0x00128000, 0x17c) 之后, 逐寄存器: "
               "0x1083dc ldm r7 -> r0=desc[+0x148]=0x010E1000, r1=desc[+0x14c]=0x0097BB5C, "
               "r7=desc[+0x150]=0x01209000; 0x1083e4 r6=r0+sl=0x01209000 (注意 r6 是 r0+sl, 与 r2 无关); "
               "0x1083e8 r0=r0+r1=0x01A5CB5C; 0x1083f0 r2=r0+0x3FFF=0x01A60B5B; "
               "0x1083f4 cmp r7,r6 相等 -> 0x1083f8 addeq r2=r0+0x4FFF=0x01A61B5B; "
               "0x108400 bfc r2,#0,#0xe 清 bit[13:0] -> 0x01A60000 (中间量); "
               "0x108404 add r0,r2,sl -> 0x01A60000+0x00128000=0x01B88000。"
               "【易错点】bfc 的输入是 r2=0x01A61B5B, 不是 r6=0x01209000; 若误用 r6 会算成 "
               "0x01208000+0x00128000=0x01330000, 那是错的。"
               "【容量·确定】L1 表 4096x4B=16KB -> [0x01B88000,0x01B8C000); 其后 0x1088a8 "
               "`add r7,r5,r6,lsl#10` (r5=[0x108d98]=0x01B8C000, r6=[0x108d9c] 逐段自增) 为每个 "
               "1MB 区段分配 1KB L2 表 (内层 0x1088b4..0x1088c8 写 256x4B), 第 K 段占 "
               "[0x01B8C000+(K-1)*0x400,+0x400)。实测 K=5, 最高写 0x01B8D3FC, 跨度 0x5400; "
               "故取 0x8000 (32KB) 覆盖 K<=16。若后续区段数变大, 按 0x4000+K*0x400 放大。",
        "effect": "0x108450..0x108460 写 4096 个 0x0010C12+i*0x100000 到 [0x01B88000,0x01B8C000);"
                  " 0x1088b4..0x1088c8 再按区段往 [0x01B8C000+...) 写 L2 表;"
                  " 0x10840c 已把 0x01B88000 存到 [0x108f1c] (稍后作 TTBR0)。"
                  " 一整片连续, 用一次 map(0x01B88000, 0x8000, RW, fill 0) 即可, 别拆两块。",
    },
    0x00128000: {
        "map_size": 0x0,
        "fill": None,
        "why": "不是 MMIO: 这是镜像内部的描述符表 (镜像偏移 0x20000), 无需桩, "
               "只需要保证镜像按 0x108000 基址整段载入。",
        "effect": "0x1083bc `bl 0x108a04` = memcpy(0x108da0, 0x128000, 0x17c), 纯镜像内拷贝",
    },
}


def build_report(rows, polls, img):
    cp = []
    mmio = []
    mode = []
    ext = []
    for r in rows:
        if r.get("kind") == "cp":
            cp.append({
                "addr": r["addr"], "text": r["text"],
                "cp": r.get("cp"),
                "note": _cp_note(r["text"]),
            })
        elif r.get("kind") in ("mmio",):
            mmio.append({
                "addr": r["addr"], "text": r["text"],
                "target": r.get("target"), "how": r.get("how"),
                "rw": r.get("rw"),
                "stub": dict(STUB_PLAN[r["target"]], page=r["target"] & ~0xFFF)
                        if r.get("target") in STUB_PLAN else None,
            })
        elif r.get("kind") == "ext-arg":
            ext.append({
                "addr": r["addr"], "text": r["text"],
                "callee": r.get("callee"), "args": r.get("args"),
                "r2_len": r.get("r2_len"),
            })
        elif r.get("kind") == "msr-cpsr":
            mode.append({
                "addr": r["addr"], "text": r["text"],
                "value": r.get("value"), "mode": r.get("mode"),
                "thumb": r.get("thumb"),
            })
        elif r.get("kind") == "branch-reg":
            mode.append({
                "addr": r["addr"], "text": r["text"],
                "value": r.get("value"), "target": r.get("target"),
                "to_thumb": r.get("to_thumb"),
            })
    return cp, mmio, mode, ext


def mmu_root_forecast(desc):
    """复算 0x1083c0..0x108450 的算术, 预测根页表基址.
    desc = 0x12008000 处 0x17c 字节桩内容 (表基 0x108da0).
    相关字段: +0x148 -> r0, +0x14c -> r1, +0x150 -> r7, +0x164 -> r5, +0x16c -> sl
    """
    def f(off):
        return struct.unpack_from("<I", desc, off)[0] if len(desc) >= off + 4 else 0
    d0, d1, d7, d5, sl = f(0x148), f(0x14c), f(0x150), f(0x164), f(0x16c)
    r0 = (d0 + d1) & 0xFFFFFFFF
    r6 = (d0 + sl) & 0xFFFFFFFF
    r2 = (r0 + 0x3fff) & 0xFFFFFFFF
    if d7 == r6:                       # 0x1083f8 addeq r2, r0, #0x4fff
        r2 = (r0 + 0x4fff) & 0xFFFFFFFF
    root = r2 & ~0x3FFF               # 0x108400 bfc r2,#0,#0xe
    # 0x108404 add r0, r2, sl ; 0x10840c str r0,[r8]  -> 表基 = root + sl
    ttbr0 = (root + sl) & 0xFFFFFFFF
    # 0x1083fc: ldr r1,[r4,#0x158] ; 0x108410 add r1,r1,#0x3ff ; 0x108414 bfc #0,#0xa
    r1b = (f(0x158) + 0x3ff) & 0xFFFFFFFF
    sb = (ttbr0 + (r1b & ~0x3FF & 0xFFFFFFFF)) & 0xFFFFFFFF
    return {
        "desc_fields": {"+0x148": d0, "+0x14c": d1, "+0x150": d7,
                        "+0x158": f(0x158), "+0x164": d5, "+0x16c": sl},
        "root_before_sl": root,
        "ttbr0_table": ttbr0,
        "root_table": ttbr0,
        "sb_stored_0x108d98": sb,
        "table_extent": (ttbr0, ttbr0 + 0x1000 * 4),
        "l2_area_base": (ttbr0 + 0x4000) & 0xFFFFFFFF,
        "recommended_map": (ttbr0, 0x8000),
        "capacity_note": "L1=16KB; L2 每 1MB 区段 1KB, 自 l2_area_base 起; "
                         "map 0x8000 可覆盖 K<=16 个区段 (实测 K=5 -> 0x5400)",
    }


def _cp_note(text):
    t = text.replace(" ", "").replace(",", "").lower()
    tbl = [
        ("mrcp15#0r1c1c0#0", "SCTLR 读"),
        ("mcrp15#0r1c1c0#0", "SCTLR 写"),
        ("mrcp15#1r0c0c0#1", "CCSIDR 读"),
        ("mrcp15#1r1c0c0#0", "CLIDR 读"),
        ("mrcp15#0r3c0c0#5", "MPIDR 读"),
        ("mcrp15#2", "CSSELR 写"),
        ("c7c10#2", "DCCSW 按 set/way 清"),
        ("c7c6#2", "DCISW 按 set/way 失效"),
        ("c7c5#0", "ICIALLU"),
        ("c7c5#6", "BPIALL"),
        ("c8c7#0", "TLBIALL"),
        ("c8c3#0", "TLBIASID"),
        ("c2c0#0", "TTBR0 写"),
        ("c2c0#2", "TTBCR 写"),
        ("c3c0#0", "DACR 写"),
        ("mrrcp15", "IMPDEF 64bit 寄存器读 (c15) — QEMU 无此寄存器, 可能 UNDEF"),
        ("mcrrp15", "IMPDEF 64bit 寄存器写 (c15) — QEMU 无此寄存器, 可能 UNDEF"),
    ]
    for pat, note in tbl:
        if pat in t:
            return note
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", default=DEFAULT_IMG)
    ap.add_argument("--lo", default="0x108000")
    ap.add_argument("--hi", default="0x108A10")
    ap.add_argument("--json", default=os.path.join(HERE, "static_triage.json"))
    args = ap.parse_args()

    lo, hi = int(args.lo, 0), int(args.hi, 0)
    img = Image(args.img)
    rows = sweep(img, lo, hi)
    polls = find_polls(rows)
    cp, mmio, mode, ext = build_report(rows, polls, img)

    print("image   : %s" % img.path)
    print("len     : %d (0x%X)  VA %#x..%#x" % (len(img.data), len(img.data), img.base, img.end))
    print("window  : %#x..%#x   %d insns" % (lo, hi, len(rows)))
    print()

    print("### 1) CP15 / 协处理器  (%d)" % len(cp))
    for r in cp:
        print("  %08x  %-34s %s" % (r["addr"], r["text"], r["note"]))
    print()

    print("### 2) MMIO 候选  (%d)" % len(mmio))
    for r in mmio:
        print("  %08x  %-34s -> %s  [%s %s]" % (
            r["addr"], r["text"],
            ("%#010x" % r["target"]) if r["target"] is not None else "?",
            r["rw"], r["how"]))
        st = r["stub"]
        if st:
            print("            桩: map page %#x (%d 页) fill %#x" % (
                st["page"], max(1, st["map_size"] // 0x1000), st["fill"]))
            print("            由: %s" % st["why"])
    print()

    print("### 3) 外部地址经参数传入 (批量读写)  (%d)" % len(ext))
    for r in ext:
        print("  %08x  %-28s -> callee %#x  args %s%s" % (
            r["addr"], r["text"], r["callee"],
            ", ".join("%s=%#010x" % (k, v) for k, v in sorted(r["args"].items())),
            ("  len(r2)=%#x" % r["r2_len"]) if r.get("r2_len") else ""))
    print()

    print("### 4) 模式切换点  (%d)" % len(mode))
    for r in mode:
        print("  %08x  %-34s mode=%s thumb=%s target=%s" % (
            r["addr"], r["text"], r.get("mode"), r.get("thumb"),
            ("%#x" % r["target"]) if r.get("target") is not None else None))
    print()

    print("### 5) 握手轮询 (poll loops)  (%d)" % len(polls))
    for p in polls:
        print("  %08x  %-30s poll %#010x  via %s @%08x -> %s" % (
            p["load_addr"], p["load_text"], p["target"],
            p["branch_text"], p["branch_addr"], hex(p["branch_target"])))

    print("### 6) 桩内容 -> 后续地址预测 (0x1083c0..0x108450 复算)")
    for label, desc in (
            ("镜像内真实描述符 @0x128000 (无需桩)", img.slice(0x00128000, 0x17C)),
            ("假设全 0 (仅用于对照)", bytes(0x17C))):
        if len(desc) < 0x17C:
            print("  [%s] 取不到 0x17c 字节, 跳过" % label)
            continue
        fc = mmu_root_forecast(desc)
        print("  [%s]" % label)
        print("      desc 字段: %s" % ", ".join(
            "%s=%#010x" % (k, v) for k, v in sorted(fc["desc_fields"].items())))
        print("      根页表 root_table=%#010x  写入区间=[%#010x,%#010x)  [0x108d98]=%#010x" % (
            fc["root_table"], fc["table_extent"][0], fc["table_extent"][1],
            fc["sb_stored_0x108d98"]))
        lo_m, sz = fc["recommended_map"]
        print("      -> 建议映射: %#010x..%#010x (%d KB, RW, fill 0)" % (
            lo_m, lo_m + sz, sz // 1024))
        print("         L1=[%#010x,%#010x)  L2 起于 %#010x ; %s" % (
            fc["table_extent"][0], fc["table_extent"][1],
            fc["l2_area_base"], fc["capacity_note"]))
    print()

    doc = {
        "image": {"path": img.path, "len": len(img.data),
                  "base": img.base, "end": img.end},
        "window": [lo, hi],
        "cp15": cp,
        "mmio": mmio,
        "ext_arg": ext,
        "mode_switch": mode,
        "polls": polls,
        "stub_plan": {("0x%08x" % k): v for k, v in STUB_PLAN.items()},
        "confidence_levels": [
            {"claim": "镜像载入基址 0x00108000, 覆盖 0x00108000..0x012474A0",
             "level": "确定", "evidence": "文件长度 0x113F4A0 + 跳板/字面量地址自洽 + 实跑一致"},
            {"claim": "入口为 ARM, 落地 0x108010, SVC 模式",
             "level": "确定", "evidence": "字节 04109fe5/041081e2/01f0a0e1 = ldr/add/mov pc; "
                                          "msr cpsr_fsxc,#0xd3 -> 模式 19, T=0"},
            {"claim": "页 0x03E42000 读 0 = 外设就绪",
             "level": "假设", "evidence": "仅由 cmp#0/bne 的控制流反推(唯一出口); 无寄存器手册"},
            {"claim": "0x01B88000 起需 32KB RW 映射",
             "level": "确定(终点)/确定(容量下界)", "evidence": "desc[+0x15c] 直接存 0x01B88000 + "
             "实跑首写 0x1B88000; 容量由 4096x4B + Kx1KB 推出, 实测 K=5"},
            {"claim": "mrrc/mcrr p15,1,c15 需 CP15 桩",
             "level": "确定", "evidence": "Unicorn 2.1.4 对 0xec510f1f/0xec410f1f 抛 UC_ERR_INSN_INVALID; "
                                        "实跑 #249894 命中 0x10836c"},
            {"claim": "mcrr 桩导致 IMP_CTRL 的 bit6 置位未生效",
             "level": "确定(已知偏差, 非无风险)", "evidence": "0x10836c mrrc 读 -> 0x108370 "
             "`orr r0,r0,#0x40` (ORR=置位, 不是清位) -> 0x108374 mcrr 写回; 桩丢弃写 => bit6 置位未生效。"
             "另: mrrc 桩返回 r0=r1=0, 若后续有代码只读 r0 判能力(不经 orr), 会把能力读成 0; "
             "当前该函数 0x108378 isb -> 0x10837c bx lr 直接返回, 宏单元只当置/清位用, 暂不影响"},
            {"claim": "交棒点 0x108750 blx -> 0x0061A0B8",
             "level": "确定", "evidence": "0x0061A0B8 == desc[0] (VA 0x128000 首字); 实跑 r0 一致"},
        ],
        "cp15_stub_required": [
            {"addr": 0x0010836C, "insn": "mrrc p15,#1,r0,r1,c15",
             "action": "UC_HOOK_INSN: 置 r0=r1=0, 跳过 (PC+=4)",
             "why": "c15 属 IMPDEF, QEMU/Unicorn 的实现无此寄存器 -> UNDEF. 该指令实际会被执行到"
                    " (runtime 证据: 长跑轨迹 #249894 命中 0x10836c)"},
            {"addr": 0x00108374, "insn": "mcrr p15,#1,r0,r1,c15",
             "action": "UC_HOOK_INSN: 丢弃写, 跳过 (PC+=4)",
             "why": "同上, 语义为 vendor 64bit 配置寄存器, 静态不可知。"
                    "注意 0x108370 `orr r0,r0,#0x40` 是把 bit6 置 1 (ORR=置位, 不是清位), 因 mcrr 被丢弃, "
                    "该位不会真正生效 -> 属于已知行为偏差, 记录在案"},
        ],
        "mmu_root_forecast_real_desc": mmu_root_forecast(img.slice(0x00128000, 0x17C)),
        "mmu_root_forecast_zero_fill": mmu_root_forecast(bytes(0x17C)),
    }
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
    print("\nJSON -> %s" % args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
