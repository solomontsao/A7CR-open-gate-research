#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
emu_core.py -- A7CR/A7RV/A7C2 cpappb 裸镜像的最小可跑 Unicorn 仿真核。

设计原则
--------
1. 不做任何"静默吞异常"。停机必须给出 (原因, PC, 指令计数, 轨迹)。
2. 指令集模式以 CPSR.T 为准，不预设立场；每次模式切换都打印。
3. 未映射访问 / 非法指令默认 = 记录并停机。只有显式 --stub 才补桩，
   且补桩行为单独写进日志事件流，不会被当成"跑通"。

用法
----
    python emu_core.py                        # 默认 a7cr，裸跑，写 run1.log
    python emu_core.py --tag a7rv --limit 2000000
    python emu_core.py --stub pages --log run2_stubscan.log
    python emu_core.py --mmio                 # 预置 0x03E40000 页(就绪)后重跑

内存布局（关键，勿随意改）
--------------------------
    0x00108000  镜像 RX   (page-align 到 0x00108000..0x01250000)
                ^ 载入基址 = 0x00108000，不是 0。文件 off 0 = VA 0x00108000。
    0x01248000  RAM  RW   0xDB8000 B  -> 0x02000000
                注：任务书给的是 0x01200000 起，但 0x01200000..0x012474A0
                已被镜像占用（镜像末端 VA 0x012474A0），Unicorn 不允许重叠映射，
                故 RAM 从镜像末端向上页对齐处 0x01248000 起（镜像末端 0x12474A0 + align_up，含 .bss 首屏）。堆地址 0x01915B30
                仍落在 RAM 内，满足需求。
    SP = 0x01FF0000（在 RAM 内，向下生长），LR = 0 用于捕捉返回。
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import struct
import sys

from unicorn import (
    Uc, UcError,
    UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_THUMB,
    UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
    UC_MEM_READ, UC_MEM_WRITE, UC_MEM_FETCH,
    UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED,
    UC_MEM_WRITE_PROT, UC_MEM_READ_PROT, UC_MEM_FETCH_PROT,
    UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_WRITE, UC_HOOK_INSN_INVALID,
    UC_HOOK_MEM_WRITE_PROT, UC_HOOK_MEM_READ_PROT, UC_HOOK_MEM_FETCH_PROT,
)
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
)
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

# ---------------------------------------------------------------- 常量

HERE = os.path.dirname(os.path.abspath(__file__))
FW_MOD = os.path.abspath(os.path.join(HERE, "..", "mod"))

IMAGES = {
    "a7cr": ("a7cr_cpappb.bin", 0x00108000),
    "a7rv": ("a7rv_cpappb.bin", 0x00108000),
    "a7c2": ("a7c2_cpappb.bin", 0x00108000),
}

PAGE = 0x1000
ENTRY = 0x00108000                 # 入口（ARM 模式）
RAM_END = 0x02000000
SP_INIT = 0x01FF0000
CPSR_INIT = 0xD3                   # 0b1101_0011: SVC, I=1, F=1, T=0 (ARM)

# MMIO 桩区域（只在 --mmio 时映射）
MMIO_BASE = 0x03E40000          # 按 team-lead 指定：0x03E40000 + 0x3000
MMIO_END = 0x03E43000

MEM_NAMES = {
    UC_MEM_READ: "READ", UC_MEM_WRITE: "WRITE", UC_MEM_FETCH: "FETCH",
    UC_MEM_READ_UNMAPPED: "READ_UNMAPPED", UC_MEM_WRITE_UNMAPPED: "WRITE_UNMAPPED",
    UC_MEM_FETCH_UNMAPPED: "FETCH_UNMAPPED", UC_MEM_WRITE_PROT: "WRITE_PROT",
    UC_MEM_READ_PROT: "READ_PROT", UC_MEM_FETCH_PROT: "FETCH_PROT",
}

ERR_NAMES = {
    getattr(__import__("unicorn"), n): n
    for n in dir(__import__("unicorn"))
    if n.startswith("UC_ERR_")
}


def align_down(x, a=PAGE):
    return x & ~(a - 1)


def align_up(x, a=PAGE):
    return (x + a - 1) & ~(a - 1)


def errname(code):
    return ERR_NAMES.get(code, f"UC_ERR_{code}")


# ---------------------------------------------------------------- 主体

class EmuCore:
    def __init__(self, tag="a7cr", base=None, stub=None, mmio=False,
                 image_rw=False, entry=None, sp=None, reach=(), verbose=True):
        fname, default_base = IMAGES[tag]
        path = os.path.join(FW_MOD, fname)
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        with open(path, "rb") as f:
            self.image = f.read()
        self.tag = tag
        self.path = path
        self.base = default_base if base is None else base
        self.entry = self.base if entry is None else entry
        # stub 可为逗号分隔集合: pages / cp15pair / skip
        self.stubs = set(t for t in (stub or "").replace(" ", "").split(",") if t)
        for t in self.stubs:
            if t not in ("pages", "cp15pair", "mrrc", "plan", "skip",
                         "decode-gap", "wfe", "mp"):
                raise ValueError(f"未知 stub: {t}")
        self.stub = ",".join(sorted(self.stubs)) or None
        self.sp_init = SP_INIT if sp is None else sp
        self.fetch_watch = []        # [(lo,hi,name)] 落窗即抓上下文
        self.mode_guard = []         # [(lo,hi,'arm'|'thumb')] 取指模式不符即停
        self.dump_ranges = []        # [(addr,len)] 跑完转储
        self._mp_done = set()        # 每个 barrier(r6) 各做一次
        self.fetch_hits = []
        self.reach_targets = list(reach)
        self.reach_hits = {}
        self.mmio = mmio
        self.image_rw = image_rw
        self.verbose = verbose

        self.plan_notes = []
        self._skip_map = []
        self.stub_pages = set()      # 桩自建的页：取指进入即判"假跑"
        self.page_origin = {}        # page -> image|ram|mmio|stub
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self._setup_mem()

        # 运行状态
        self.n_insns = 0
        self.trace = []             # 前 N 条 (pc, mode, bytes, text)
        self.tail = collections.deque(maxlen=20)
        self.mode = None            # 当前（上一条）指令入口处的模式
        self.absw = None            # 上一条指令入口 pc
        self.prev_bytes = b""
        self.prev_cpsr = 0
        self.mode_switches = []     # (pc_of_switch_insn, from, to)
        self.events = []            # 桩 / 保护 / 计数事件
        self.stop_reason = None
        self.fault = None           # dict: access/addr/size/pc
        self.stopping = False
        self.writes = []            # MEM_WRITE 记录（上限 write_cap）
        self.write_cap = 50
        self.unmapped_hits = []     # 所有未映射访问（按发生顺序）
        # 写观察窗: (lo, hi, tag)
        # 实测（审计 v2）：尺寸表堆地址 0x01915B30 所在页 = 0x01915000
        # 页表实测写到 0x01B88000..0x01B8D3FC（6580x4 B，跨度 0x5400）-> 32KB 窗
        # A7CR 真实表基址 0x01A51EE0（页 0x01A51000）；R5 的 0x1915B30 不适用
        # 顺序即优先级：越具体越靠前（首个匹配即取）
        self.watch = [(0x01AC42A8, 0x01AC42A9, "mode_byte_0x1AC42A8"),
                      (0x01A51EE0, 0x01A52004, "sizetab_body"),
                      (0x01A51000, 0x01A52000, "sizetab_page_4K"),
                      (0x01A00000, 0x01B00000, "sizetab_wide_1M"),
                      (0x01B88000, 0x01B90000, "mmu_root_0x01B88000_32K")]
        self.watch_hits = []        # 命中窗的写（每窗最多 50 条明细）
        self.watch_counts = {}      # 每窗命中总计数（不截断）
        self.writes_other = 0       # 窗外写计数
        self.max_seq_write = {"start": None, "end": None, "len": 0,
                              "pc": None, "tag": None}
        self.cur_seq = {"start": None, "end": None, "len": 0, "pc": None}
        self.big_writes = []        # 全局连续写 >=256B（memset/清堆候选）
        self._seqcap = 256
        self.write_cb = None        # 外部可注册
        self.plan_notes = []
        self._skip_map = []
        self.stub_pages = set()      # 桩自建的页：取指进入即判"假跑"
        self.page_origin = {}        # page -> image|ram|mmio|stub
        self._ev_count = {}
        self.events_dropped = 0
        self.stop_at = {}            # pc -> 标签；命中即停机
        self.stop_on_pc_out = True   # PC 离开镜像即停机（防止在空洞里假跑）
        self.zero_fill_guard = True  # 远跳后若取指字节全 0，判定跑进数据区
        self.skip_at = set()         # 指定 PC 上的指令当空操作跳过（实验用）
        self.limit_hit = False

        self.md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        self.md_thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        self._install_hooks()

    # ------------------------------------------------------------ 内存
    def _setup_mem(self):
        img_lo = align_down(self.base)
        img_hi = align_up(self.base + len(self.image))
        self.img_range = (img_lo, img_hi)
        perm = UC_PROT_READ | UC_PROT_EXEC
        if self.image_rw:
            perm |= UC_PROT_WRITE     # 原始 .bin 的 .data/.bss 落在镜像页内
        self.uc.mem_map(img_lo, img_hi - img_lo, perm)
        for pg in range(img_lo, img_hi, PAGE):
            self.page_origin[pg] = "image"
        self.uc.mem_write(self.base, self.image)

        self.ram_lo = img_hi
        self.ram_hi = RAM_END
        self.uc.mem_map(self.ram_lo, self.ram_hi - self.ram_lo,
                        UC_PROT_READ | UC_PROT_WRITE)
        for pg in range(self.ram_lo, self.ram_hi, PAGE):
            self.page_origin[pg] = "ram"

        if self.mmio:
            self.uc.mem_map(MMIO_BASE, MMIO_END - MMIO_BASE,
                            UC_PROT_READ | UC_PROT_WRITE)
            for pg in range(MMIO_BASE, MMIO_END, PAGE):
                self.page_origin[pg] = "mmio"

        # fault-triage stub_plan：0x03E42000 页 4KB RW 全 0（复位态"未就绪"）
        # 页表区 0x01B88000..0x01B90000（32KB，实测跨度 0x5400）已在 RAM 平铺内，
        # RAM 全 0 语义等价 fill=0，无需单独映射；此处只做记录。
        if "plan" in self.stubs or "pages" in self.stubs:
            lo, hi = 0x03E42000, 0x03E42000 + PAGE
            if self.mmio and MMIO_BASE <= lo and hi <= MMIO_END:
                self._skip_map.append({"lo": hex(lo), "hi": hex(hi),
                                       "why": "已被 --mmio 覆盖"})
            else:
                self.uc.mem_map(lo, PAGE, UC_PROT_READ | UC_PROT_WRITE)
                self.uc.mem_write(lo, b"\x00" * PAGE)
            self.plan_notes = ["map 0x03E42000 +0x1000 RW fill=0 (0x10897c/0x1089ec 握手)",
                               "page table 0x01B88000..0x01B90000 由 RAM 平铺提供(全 0)",
                               "mrrc/mcrr p15 桩: r0=r1=0, 写忽略"]

        self.uc.reg_write(UC_ARM_REG_CPSR, CPSR_INIT)   # T=0 -> ARM
        self.uc.reg_write(UC_ARM_REG_SP, self.sp_init)
        self.uc.reg_write(UC_ARM_REG_LR, 0)

    def _install_hooks(self):
        self.uc.hook_add(UC_HOOK_CODE, self._h_code)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._h_unmapped)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._h_write)
        self.uc.hook_add(UC_HOOK_INSN_INVALID, self._h_insn_invalid)
        # 额外：保护错误单独记录（镜像 RX 页被写 = .data 段需要单独映射）
        self.uc.hook_add(UC_HOOK_MEM_WRITE_PROT, self._h_prot_write)
        self.uc.hook_add(UC_HOOK_MEM_READ_PROT, self._h_prot_other)
        self.uc.hook_add(UC_HOOK_MEM_FETCH_PROT, self._h_prot_other)

    # ------------------------------------------------------------ 工具
    def _cpsr(self):
        return self.uc.reg_read(UC_ARM_REG_CPSR)

    def _pc(self):
        return self.uc.reg_read(UC_ARM_REG_PC)

    def _disasm(self, pc, mode_thumb):
        try:
            buf = bytes(self.uc.mem_read(pc, 4))
        except UcError as e:
            return f"<mem_read 失败: {errname(e.errno)}>"
        md = self.md_thumb if mode_thumb else self.md_arm
        for ins in md.disasm(buf, pc):
            op = f"{ins.mnemonic:<7} {ins.op_str}".rstrip()
            return op
        return f"<capstone 无法解码 {buf.hex()}>"

    def _note(self, kind, **kw):
        key = (kind, kw.get("pc"), kw.get("after_insn_pc"))
        self._ev_count[key] = self._ev_count.get(key, 0) + 1
        n = self._ev_count[key]
        if n > 3 or len(self.events) >= 400:
            self.events_dropped += 1
            return
        rec = {"insn": self.n_insns, "kind": kind, **kw}
        if n > 1:
            rec["repeat"] = n
        self.events.append(rec)
        if self.verbose:
            print(f"    [事件] #{self.n_insns:<7} {kind} {kw}")

    def _stop(self, reason, fault=None):
        self.stop_reason = reason
        if fault:
            self.fault = fault
        self.stopping = True
        self.uc.emu_stop()

    # ------------------------------------------------------------ hooks
    def _h_code(self, uc, address, size, user_data):
        if self.stop_on_pc_out and self.n_insns > 1 \
                and not (self.img_range[0] <= address < self.img_range[1]):
            lr = uc.reg_read(UC_ARM_REG_LR)
            self._note("pc_outside_image", pc=hex(address),
                       prev_pc=hex(self.absw or 0), lr=hex(lr),
                       hint="取指跑到镜像外：多为桩返回 0 后被当作函数指针/返回地址")
            self._stop(f"PC 离开镜像: 0x{address:08X}（上一条 0x{self.absw:08X}, "
                       f"lr=0x{lr:08X}）", {"kind": "pc_outside_image",
                                          "access": "FETCH", "addr": address,
                                          "size": 4, "pc": address,
                                          "insn_no": self.n_insns})
            return
        org = self.page_origin.get(address & ~(PAGE - 1))
        if org in ("stub", "mmio"):
            try:
                raw8 = bytes(uc.mem_read(address & ~(PAGE - 1), 8))
            except UcError:
                raw8 = b"\x00" * 8
            if not any(raw8):
                cpsr = uc.reg_read(UC_ARM_REG_CPSR)
                self.n_insns += 1
                self._note("ZERO_PAGE_FETCH", pc=hex(address),
                           page=hex(address & ~(PAGE - 1)), origin=org,
                           cpsr=f"0x{cpsr:08x}", T=(cpsr >> 5) & 1)
                self._stop(f"ZERO_PAGE_FETCH: 取指落进 {org} 页 0x{address & ~(PAGE-1):08X}"
                           f" 的全零区（pc=0x{address:08X}, T={(cpsr>>5)&1}）",
                           {"kind": "ZERO_PAGE_FETCH", "access": "FETCH",
                            "addr": address, "size": 4, "pc": address,
                            "insn_no": self.n_insns})
                return
        for t in self.reach_targets:
            if address == t and t in self.reach_hits:
                self.reach_hits[t]["count"] += 1
            if address == t and t not in self.reach_hits:
                cpsr = uc.reg_read(UC_ARM_REG_CPSR)
                t_bit = (cpsr >> 5) & 1
                # 0x499438 一带是 Thumb2：T=0 命中 = 假到达
                ok = (t != 0x499438) or bool(t_bit)
                self.reach_hits[t] = {"insn": self.n_insns, "T": t_bit,
                                      "reached": ok, "count": 1}
                self._note("reach_target", pc=hex(address), insn_no=self.n_insns,
                           T=t_bit, reached=ok,
                           note="" if ok else "锚点段是 Thumb，T=0 命中判假到达")
        if "wfe" in self.stubs:
            try:
                _w = int.from_bytes(bytes(uc.mem_read(address, 4)), "little")
            except UcError:
                _w = 0
            # A32: WFE=0xE320F002 ; T32: 0xBF20 (hint)
            if _w == 0xE320F002 or (_w & 0xFFFF) == 0xBF20:
                self.n_insns += 1
                self._note("wfe_nop", pc=hex(address), word="0x%08x" % _w)
                self.tail.append((self.n_insns, address,
                                  4 if _w == 0xE320F002 else 2, False))
                self.absw = address
                uc.reg_write(UC_ARM_REG_PC, address + (4 if _w == 0xE320F002 else 2))
                return
        for (lo, hi, want) in self.mode_guard:
            if lo <= address < hi:
                cpsr = uc.reg_read(UC_ARM_REG_CPSR)
                tbit = (cpsr >> 5) & 1
                if (want == "thumb") != bool(tbit):
                    self.n_insns += 1
                    self._note("MODE_MISMATCH_FETCH", pc=hex(address),
                               window=hex(lo) + "-" + hex(hi), want=want,
                               T=tbit, cpsr="0x%08x" % cpsr,
                               prev_pc=hex(self.absw or 0))
                    self._stop("MODE_MISMATCH_FETCH: 0x%08X 落在 %s-%s 段, 期望 %s 实际 T=%d"
                               % (address, hex(lo), hex(hi), want, tbit),
                               {"kind": "MODE_MISMATCH_FETCH", "access": "FETCH",
                                "addr": address, "size": 4, "pc": address,
                                "insn_no": self.n_insns})
                    return
        for (lo, hi, nm) in self.fetch_watch:
            if lo <= address < hi and not any(h["name"] == nm for h in self.fetch_hits):
                cpsr = uc.reg_read(UC_ARM_REG_CPSR)
                regs = {k: uc.reg_read(v) for k, v in
                        (("r0", UC_ARM_REG_R0), ("r1", UC_ARM_REG_R1),
                         ("r2", UC_ARM_REG_R2), ("r3", UC_ARM_REG_R3),
                         ("r9", UC_ARM_REG_R9), ("r12", UC_ARM_REG_R12),
                         ("sp", UC_ARM_REG_SP), ("lr", UC_ARM_REG_LR))}
                self.fetch_hits.append({
                    "name": nm, "insn": self.n_insns, "pc": address,
                    "T": (cpsr >> 5) & 1, "cpsr": cpsr,
                    "prev_pc": self.absw, "prev_bytes": self.prev_bytes.hex()
                    if self.prev_bytes else "",
                    "prev_text": self._disasm(self.absw, bool(cpsr & 0x20) is False)
                    if self.absw else "",
                    "prev_T": (self.prev_cpsr >> 5) & 1 if self.prev_cpsr else None,
                    "regs": {k: f"0x{v:08X}" for k, v in regs.items()},
                    "regs_bit0": {k: v & 1 for k, v in regs.items()},
                })
                self._note("fetch_window_hit", name=nm, pc=hex(address), T=(cpsr >> 5) & 1)
        if "mp" in self.stubs and address == 0x613FD8:
            _r6p = uc.reg_read(UC_ARM_REG_R6)
            _ipv = uc.reg_read(UC_ARM_REG_R12)
            if (_r6p, _ipv) not in self._mp_done:
                self._mp_done.add((_r6p, _ipv))
                r6 = uc.reg_read(UC_ARM_REG_R6)
                ip = uc.reg_read(UC_ARM_REG_R12)
                fixed = []
                for off in (0, 0xC, 0x18, 0x24):
                    try:
                        cur = int.from_bytes(bytes(uc.mem_read(r6 + off, 4)), "little")
                    except UcError:
                        continue
                    if cur < ip:
                        uc.mem_write(r6 + off, ip.to_bytes(4, "little"))
                        fixed.append((r6 + off, cur, ip))
                if fixed:
                    self._note("mp_rendezvous_stub", pc=hex(address),
                               r6=hex(r6), ip=hex(ip),
                               writes=[{"addr": hex(a), "from": v, "to": ip2}
                                       for a, v, ip2 in fixed],
                               hint="单核无法满足多核到达计数：按期望值 ip 一次性补齐，非循环灌值")
        if address in self.stub_pages:
            self.n_insns += 1
            self._note("pc_into_stub_page", pc=hex(address),
                       hint="PC 落进桩自建页：0 字节被当指令执行，不是真跑通")
            self._stop(f"PC 进入桩页 0x{address:08X}（假跑，非固件行为）",
                       {"kind": "pc_into_stub_page", "access": "FETCH",
                        "addr": address, "size": 4, "pc": address,
                        "insn_no": self.n_insns})
            return
        if address in self.stop_at:
            self.n_insns += 1
            self._note("milestone", pc=hex(address), tag=self.stop_at[address])
            self._stop(f"到达里程碑 0x{address:08X}（{self.stop_at[address]}）",
                       {"kind": "milestone", "access": "HIT", "addr": address,
                        "size": 0, "pc": address, "insn_no": self.n_insns})
            return
        if address in self.skip_at:
            self.n_insns += 1
            self._note("skip_at", pc=hex(address),
                       text=self._disasm(address, bool(uc.reg_read(UC_ARM_REG_CPSR) & 0x20)))
            uc.reg_write(UC_ARM_REG_PC, address + 4)
            self.tail.append((self.n_insns, address, 4, False))
            self.absw = address
            return
        self.n_insns += 1
        if self.zero_fill_guard and self.absw is not None \
                and abs(address - self.absw) > 0x4000:
            try:
                raw = bytes(uc.mem_read(address, 8))
            except UcError:
                raw = b""
            if raw and not any(raw):
                lr = uc.reg_read(UC_ARM_REG_LR)
                self._note("into_zero_fill", pc=hex(address),
                           prev_pc=hex(self.absw), lr=hex(lr), bytes=raw.hex(),
                           hint="远跳目标是全 0 字节：间接跳转取到了 0/数据区")
                self._stop(f"跳入全零数据区 0x{address:08X}"
                           f"（来自 0x{self.absw:08X}, lr=0x{lr:08X}）",
                           {"kind": "into_zero_fill", "access": "FETCH",
                            "addr": address, "size": 8, "pc": address,
                            "insn_no": self.n_insns, "bytes": raw.hex()})
                return
        cpsr = uc.reg_read(UC_ARM_REG_CPSR)
        thumb = bool(cpsr & 0x20)
        # 模式切换发生在"上一条"指令执行期间
        if self.mode is None:
            self.mode = thumb
            self._note("mode_at_entry", pc=address, mode="Thumb" if thumb else "ARM")
        elif thumb != self.mode:
            self.mode_switches.append((self.absw, self.mode, thumb))
            self._note("mode_switch",
                       after_insn_pc=self.absw,
                       frm="Thumb" if self.mode else "ARM",
                       to="Thumb" if thumb else "ARM",
                       at_pc=address, cpsr=f"0x{cpsr:08x}")
            self.mode = thumb
        self.absw = address
        self.prev_cpsr = cpsr
        try:
            self.prev_bytes = bytes(uc.mem_read(address, 4))
        except UcError:
            self.prev_bytes = b"\x00\x00\x00\x00" 

        if len(self.trace) < 20:
            self.trace.append({
                "i": self.n_insns, "pc": address, "size": size,
                "mode": "Thumb" if thumb else "ARM",
                "text": self._disasm(address, thumb),
            })
        self.tail.append((self.n_insns, address, size, thumb))

    def _h_unmapped(self, uc, access, address, size, value, user_data):
        aname = MEM_NAMES.get(access, str(access))
        pc = uc.reg_read(UC_ARM_REG_PC)
        fault = {"kind": "unmapped", "access": aname, "addr": address,
                 "size": size, "pc": pc, "insn_no": self.n_insns}
        self.unmapped_hits.append(dict(fault))
        if "pages" in self.stubs:
            lo = align_down(address, 0x10000)
            try:
                uc.mem_map(lo, 0x10000,
                           UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
                self.stub_pages.add(lo)
                for pg in range(lo, lo + 0x10000, PAGE):
                    self.page_origin[pg] = "stub"
                self._note("stub_map", lo=hex(lo), size=hex(0x10000),
                           why=f"{aname} @ 0x{address:08x}", pc=hex(pc),
                           perm="RWX", init=0)
                return True        # 让 Unicorn 继续（读得 0）
            except UcError as e:
                self._note("stub_map_fail", lo=hex(lo), err=errname(e.errno))
        self._stop(f"UC_ERR_{aname} (访问 0x{address:08x} @ pc=0x{pc:08x})", fault)
        return False

    def _h_insn_invalid(self, uc, user_data):
        pc = uc.reg_read(UC_ARM_REG_PC)
        cpsr = uc.reg_read(UC_ARM_REG_CPSR)
        thumb = bool(cpsr & 0x20)
        buf = b""
        try:
            buf = bytes(uc.mem_read(pc, 4))
        except UcError:
            pass
        fault = {"kind": "invalid_insn", "access": "INSN_INVALID", "addr": pc,
                 "size": 4 if not thumb else 2, "pc": pc,
                 "insn_no": self.n_insns, "bytes": buf.hex()}
        word = int.from_bytes(buf[:4], "little") if len(buf) == 4 else 0
        is_pair = (not thumb) and (word & 0x0E000000) == 0x0C000000 \
            and ((word >> 20) & 0xFF) in (0xC4, 0xC5)
        if ("cp15pair" in self.stubs or "plan" in self.stubs) and is_pair:
            op = "MRRC" if ((word >> 20) & 0xFF) == 0xC5 else "MCRR"
            # ARM ARM: Rt = [15:12], Rt2 = [19:16], coproc = [11:8](=15), CRm = [3:0]
            rt = (word >> 12) & 0xF
            rt2 = (word >> 16) & 0xF
            coproc = (word >> 8) & 0xF
            crm = word & 0xF
            self._note("stub_cp15pair", pc=hex(pc), op=op, word=f"0x{word:08x}",
                       rt=rt, rt2=rt2, coproc=coproc, crm=crm,
                       ret=("r%d=r%d=0" % (rt, rt2)) if op == "MRRC" else "忽略写")
            if op == "MRRC":
                regs = {0: UC_ARM_REG_R0, 1: UC_ARM_REG_R1, 2: UC_ARM_REG_R2,
                        3: UC_ARM_REG_R3, 4: UC_ARM_REG_R4, 5: UC_ARM_REG_R5,
                        6: UC_ARM_REG_R6, 7: UC_ARM_REG_R7, 8: UC_ARM_REG_R8,
                        9: UC_ARM_REG_R9, 10: UC_ARM_REG_R10, 11: UC_ARM_REG_R11,
                        12: UC_ARM_REG_R12}
                if rt in regs:
                    uc.reg_write(regs[rt], 0)
                if rt2 in regs:
                    uc.reg_write(regs[rt2], 0)
            uc.reg_write(UC_ARM_REG_PC, pc + 4)
            return True

        if "skip" in self.stubs:
            step = 2 if thumb else 4
            self._note("stub_skip_insn", pc=hex(pc), bytes=buf.hex(),
                       step=step, mode="Thumb" if thumb else "ARM")
            uc.reg_write(UC_ARM_REG_PC, pc + step)
            return True
        if ("decode-gap" in self.stubs or "plan" in self.stubs) and len(buf) >= 4:
            md = self.md_thumb if thumb else self.md_arm
            if any(True for _ in md.disasm(buf, pc)):
                self._note("unicorn_decode_gap", pc=hex(pc), bytes=buf.hex(),
                           mnemonic=next(iter(md.disasm(buf, pc))).mnemonic,
                           step=4, hint="Unicorn 报非法但 A32/T32 解码合法（WFE 后常见）")
                uc.reg_write(UC_ARM_REG_PC, pc + (2 if thumb else 4))
                return True

        self._stop(f"UC_ERR_INSN_INVALID (0x{buf.hex()} @ pc=0x{pc:08x})", fault)
        return False

    def _h_write(self, uc, access, address, size, value, user_data):
        if self.write_cb and self.write_cb(self, address, size, value):
            return True
        tag = None
        for (lo, hi, t) in self.watch:
            if lo <= address < hi:
                tag = t
                break
        if tag:
            pc = uc.reg_read(UC_ARM_REG_PC)
            self.watch_counts[tag] = self.watch_counts.get(tag, 0) + 1
            if tag == "sizetab_body" and (value & 0xFFFFFFFF):
                self.watch_nz = getattr(self, "watch_nz", 0) + 1
            if sum(1 for h in self.watch_hits if h["tag"] == tag) < 50:
                self.watch_hits.append({"tag": tag, "pc": pc, "addr": address,
                                        "size": size, "value": value & 0xFFFFFFFF,
                                        "insn": self.n_insns})
            # 连续大块写检测
            ms = self.max_seq_write
            if ms["start"] is not None and address == ms["end"]:
                ms["len"] += size
                ms["end"] = address + size
            else:
                ms = {"start": address, "end": address + size, "len": size,
                      "pc": pc, "tag": tag}
                self.max_seq_write = ms
        else:
            self.writes_other += 1
        # 全局连续写追踪（不看窗）
        cs = self.cur_seq
        if cs["end"] is not None and address == cs["end"]:
            cs["len"] += size
            cs["end"] = address + size
        else:
            if cs["len"] >= self._seqcap:
                self.big_writes.append(dict(cs))
                if len(self.big_writes) > 40:
                    self.big_writes.sort(key=lambda r: -r["len"])
                    del self.big_writes[20:]
            cs = {"start": address, "end": address + size, "len": size,
                  "pc": uc.reg_read(UC_ARM_REG_PC)}
            self.cur_seq = cs
        if len(self.writes) < self.write_cap:
            self.writes.append({"insn": self.n_insns, "pc": uc.reg_read(UC_ARM_REG_PC),
                               "addr": address, "size": size, "value": value})
        return True

    def _h_prot_write(self, uc, access, address, size, value, user_data):
        pc = uc.reg_read(UC_ARM_REG_PC)
        page = align_down(address)
        if "pages" in self.stubs:
            self._note("stub_page_rw", page=hex(page),
                       why="写镜像只读页(疑似 .data)", pc=hex(pc),
                       addr=hex(address), value=hex(value & 0xFFFFFFFF))
            try:
                uc.mem_unmap(page, PAGE)
                uc.mem_map(page, PAGE,
                           UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
                return True
            except UcError as e:
                self._note("stub_page_rw_fail", page=hex(page), err=errname(e.errno))
        fault = {"kind": "write_prot", "access": "WRITE_PROT", "addr": address,
                 "size": size, "pc": pc, "insn_no": self.n_insns}
        self._note("write_to_ro", addr=hex(address), page=hex(page),
                   pc=hex(pc), hint="写镜像 RX 页（原始 .bin 的 .data/.bss 需可写）")
        self._stop(f"UC_ERR_WRITE_PROT (写 0x{address:08x} @ pc=0x{pc:08x})", fault)
        return False

    def _h_prot_other(self, uc, access, address, size, value, user_data):
        aname = MEM_NAMES.get(access, str(access))
        pc = uc.reg_read(UC_ARM_REG_PC)
        fault = {"kind": "prot", "access": aname, "addr": address,
                 "size": size, "pc": pc, "insn_no": self.n_insns}
        self._stop(f"UC_ERR_{aname} (0x{address:08x} @ pc=0x{pc:08x})", fault)
        return False

    # ------------------------------------------------------------ 运行
    def run(self, limit=1_000_000):
        err = None
        try:
            self.uc.emu_start(self.entry, 0, 0, limit)
        except UcError as e:
            err = e
            if self.stop_reason is None:
                self.stop_reason = f"{errname(e.errno)} (UcError raised by emu_start)"
            else:
                self.stop_reason += f"  [随后 emu_start 抛出 {errname(e.errno)}]"
            if self.fault is None:
                self.fault = {"kind": "uc_error", "access": errname(e.errno),
                              "addr": None, "size": None,
                              "pc": self._pc(), "insn_no": self.n_insns}
        if err is None and not self.stopping:
            if self.n_insns >= limit:
                self.limit_hit = True
                self.stop_reason = f"达到指令上限 limit={limit}（不是故障，是未收敛）"
            else:
                self.stop_reason = "emu_start 正常返回（未触发任何 hook 停机条件）"
        return self.result()

    def result(self):
        pc = self._pc()
        tail = []
        for (i, a, s, t) in self.tail:
            tail.append({"i": i, "pc": a, "size": s,
                         "mode": "Thumb" if t else "ARM",
                         "text": self._disasm(a, t)})
        return {
            "tag": self.tag,
            "image": self.path,
            "image_bytes": len(self.image),
            "base": self.base,
            "image_va": [self.base, self.base + len(self.image)],
            "image_map": [self.img_range[0], self.img_range[1]],
            "ram_map": [self.ram_lo, self.ram_hi],
            "mmio": [MMIO_BASE, MMIO_END] if self.mmio else None,
            "sp": self.sp_init,
            "stub_mode": self.stub,
            "image_rw": self.image_rw,
            "entry": self.entry,
            "insn_count": self.n_insns,
            "stop_pc": pc,
            "stop_reason": self.stop_reason,
            "fault": self.fault,
            "first_unmapped": self.unmapped_hits[0] if self.unmapped_hits else None,
            "unmapped_count": len(self.unmapped_hits),
            "mode_switches": [{"after_pc": p, "from": "Thumb" if f else "ARM",
                               "to": "Thumb" if t else "ARM"}
                              for (p, f, t) in self.mode_switches],
            "trace_head": self.trace,
            "trace_tail": tail,
            "events": self.events,
            "writes": self.writes,
            "watch_hits": self.watch_hits,
            "watch_counts": self.watch_counts,
            "writes_other": self.writes_other,
            "max_seq_write": self.max_seq_write,
            "big_writes": sorted(self.big_writes + (
                [self.cur_seq] if self.cur_seq["len"] >= self._seqcap else []),
                key=lambda r: -r["len"])[:12],
            "plan_notes": self.plan_notes,
            "skip_map": self._skip_map,
            "events_dropped": self.events_dropped,
            "heap_init_observed": bool(self.watch_counts.get("heap_page_4K")
                                       or self.watch_counts.get("heap_wide_1M")),
            "stop_at": {hex(k): v for k, v in self.stop_at.items()},
            "entry_used": self.entry,
            "reach_targets": [hex(t) for t in self.reach_targets],
            "reach_hits": {hex(k): v for k, v in self.reach_hits.items()},
            "fetch_hits": self.fetch_hits,
            "dumps": self._dump(),
            "mode_guard": [(hex(a), hex(b), w) for a, b, w in self.mode_guard],
            "regs": self._regs(),
        }

    def _dump(self):
        out = {}
        for (addr, ln) in self.dump_ranges:
            try:
                raw = bytes(self.uc.mem_read(addr + (addr - self._pageof(addr)) * 0, ln))
            except UcError:
                try:
                    raw = bytes(self.uc.mem_read(addr, ln))
                except UcError:
                    out[hex(addr)] = {"error": "unmapped"}
                    continue
            words = [int.from_bytes(raw[i:i + 4], "little")
                     for i in range(0, len(raw) - 3, 4)]
            out[hex(addr)] = {"len": ln, "words": words,
                              "hex": raw.hex()}
        return out

    @staticmethod
    def _pageof(a):
        return a & ~(PAGE - 1)

    def _regs(self):
        out = {}
        for n, r in (("r0", UC_ARM_REG_R0), ("r1", UC_ARM_REG_R1), ("r2", UC_ARM_REG_R2),
                     ("r3", UC_ARM_REG_R3), ("r4", UC_ARM_REG_R4), ("r5", UC_ARM_REG_R5),
                     ("r6", UC_ARM_REG_R6), ("r7", UC_ARM_REG_R7), ("r8", UC_ARM_REG_R8),
                     ("r9", UC_ARM_REG_R9), ("r10", UC_ARM_REG_R10), ("r11", UC_ARM_REG_R11),
                     ("r12", UC_ARM_REG_R12), ("sp", UC_ARM_REG_SP), ("lr", UC_ARM_REG_LR),
                     ("pc", UC_ARM_REG_PC), ("cpsr", UC_ARM_REG_CPSR)):
            out[n] = f"0x{self.uc.reg_read(r):08x}"
        try:
            lr = self.uc.reg_read(UC_ARM_REG_LR)
        except UcError:
            lr = 0
        out["lr_ok"] = bool(self.base <= lr < self.base + len(self.image))
        return out


# ---------------------------------------------------------------- 报告

def format_report(r):
    L = []
    A = L.append
    A("=" * 78)
    A(f"emu_core 运行报告   tag={r['tag']}   stub={r['stub_mode']}")
    A("=" * 78)
    A(f"镜像        : {r['image']}")
    A(f"镜像大小    : {r['image_bytes']:,} B (0x{r['image_bytes']:X})")
    A(f"载入基址    : 0x{r['base']:06X}")
    A(f"镜像 VA     : 0x{r['image_va'][0]:08X}..0x{r['image_va'][1]:08X}")
    A(f"镜像映射    : 0x{r['image_map'][0]:08X}..0x{r['image_map'][1]:08X} "
      f"({'RWX' if r['image_rw'] else 'R-X'})")
    A(f"RAM 映射    : 0x{r['ram_map'][0]:08X}..0x{r['ram_map'][1]:08X} (RW-), "
      f"SP=0x{r['sp']:08X}")
    if r["mmio"]:
        A(f"MMIO 桩     : 0x{r['mmio'][0]:08X}..0x{r['mmio'][1]:08X} (RW-, 初值 0)")
    else:
        A("MMIO 桩     : 未启用（裸跑，未映射访问即停机）")
    A("")
    A("!! 弱化声明(必读): RAM 0x%08X..0x%08X 是平铺 RW, **窗内越界读写不会报 unmapped**，"
      % (r['ram_map'][0], r['ram_map'][1]))
    A("   即'没崩'不等于'访问合法'。镜像区同理为整段映射，取指进数据区不报错。")
    A("")
    A("--- 五数健康摘要 ---")
    A(f"  1) 指令数        : {r['insn_count']:,}")
    A(f"  2) 停机 PC       : 0x{r['stop_pc']:08X}")
    A(f"  3) 停机原因      : {r['stop_reason']}")
    A(f"  4) CPSR.T 切换   : {len(r['mode_switches'])} 次"
      + ("   <== 0 次 = 没进 Thumb 应用层，本次运行不算数" if not r['mode_switches'] else ""))
    rh = r.get('reach_hits') or {}
    A("  5) 目标地址命中  : " + (", ".join(
        f"{k} @ 第{v['insn']:,}条(T={v['T']},{'REACHED' if v['reached'] else '假到达'})"
        for k, v in rh.items())
                                if rh else "无（" + ", ".join(r.get('reach_targets') or []) + "）"))
    A("")
    A(f"指令计数    : {r['insn_count']:,}")
    A(f"停机 PC     : 0x{r['stop_pc']:08X}")
    A(f"停机原因    : {r['stop_reason']}")
    f = r["fault"]
    if f:
        A(f"故障访问    : {f['access']}  addr={('0x%08X' % f['addr']) if f['addr'] is not None else '-'}"
          f"  size={f['size']}  pc=0x{f['pc']:08X}  insn#{f['insn_no']}")
        if f.get("bytes"):
            A(f"故障指令字节: {f['bytes']}")
    A("")
    A("--- 前 20 条执行轨迹 ---")
    for t in r["trace_head"]:
        A(f"  #{t['i']:<3} 0x{t['pc']:08X}  [{t['mode']:<5}]  {t['text']}")
    A("")
    A("--- 尾部 20 条（含故障指令）---")
    for t in r["trace_tail"]:
        A(f"  #{t['i']:<3} 0x{t['pc']:08X}  [{t['mode']:<5}]  {t['text']}")
    A("")
    A("--- 模式切换 ---")
    if r["mode_switches"]:
        for m in r["mode_switches"]:
            A(f"  0x{m['after_pc']:08X} 执行后: {m['from']} -> {m['to']}")
    else:
        A("  （无）—— 全程 ARM 模式，CPSR.T 始终为 0")
    A("")
    A("--- 事件流（桩/保护/模式）---")
    if r["events"]:
        for e in r["events"][:60]:
            d = {k: v for k, v in e.items() if k not in ("insn", "kind")}
            A(f"  #{e['insn']:<3} {e['kind']}: {d}")
    else:
        A("  （无）")
    A("")
    A("--- 停机时寄存器 ---")
    A("  " + "  ".join(f"{k}={v}" for k, v in r["regs"].items() if k.startswith("r")
                        or k in ("sp", "lr", "pc", "cpsr")))
    A(f"  LR 指向镜像内: {r['regs']['lr_ok']}")
    A("=" * 78)
    return "\n".join(L)


# ---------------------------------------------------------------- CLI

def build(tag, base=None, stub=None, mmio=False):
    return EmuCore(tag=tag, base=base, stub=stub, mmio=mmio)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="a7cr", choices=sorted(IMAGES))
    ap.add_argument("--base", default=None, type=lambda x: int(x, 0))
    ap.add_argument("--entry", default=None, type=lambda x: int(x, 0),
                    help="直接从该地址起跑（绕过 boot）")
    ap.add_argument("--sp", default=None, type=lambda x: int(x, 0))
    ap.add_argument("--thumb", action="store_true", help="以 Thumb(T=1) 起跑")
    ap.add_argument("--fetch-watch", default="",
                    help="lo:hi[,lo:hi] 首次落入即抓上一条指令+寄存器+bit0")
    ap.add_argument("--writes", default=50, type=int,
                    help="写台账最多记录条数（0=不限）")
    ap.add_argument("--dump", default="",
                    help="addr:len[,...] 跑完转储该区间（words+hex）")
    ap.add_argument("--mode-guard", default="",
                    help="lo:hi:thumb|arm[,...] 取指模式不符即判假跑并停机")
    ap.add_argument("--reach", default="0x499438",
                    help="逗号分隔的目标地址，报告是否执行到")
    ap.add_argument("--limit", default=1_000_000, type=int)
    ap.add_argument("--stub", default=None,
                    help="逗号分隔: pages / cp15pair / skip（默认无，裸跑）")
    ap.add_argument("--image-rw", action="store_true",
                    help="镜像页映射为 RWX（原始 .bin 的 .data/.bss 需可写）")
    ap.add_argument("--mmio", action="store_true",
                    help="映射 0x03E00000..0x03E80000 RW 全 0（预置外设就绪）")
    ap.add_argument("--stop-at", default="",
                    help="逗号分隔的 PC 列表：到达即停机（里程碑模式）")
    ap.add_argument("--skip-at", default="",
                    help="逗号分隔的 PC 列表：这些指令当空操作跳过（标桩实验）")
    ap.add_argument("--log", default=None)
    ap.add_argument("--json", default=None)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)

    reach = tuple(int(t, 0) for t in a.reach.split(",") if t.strip())
    emu = EmuCore(tag=a.tag, base=a.base, stub=a.stub, mmio=a.mmio,
                  image_rw=a.image_rw, entry=a.entry, sp=a.sp, reach=reach,
                  verbose=not a.quiet)
    if a.thumb:
        # Unicorn 在 emu_start 时会把 CPSR 复位成 ctor 模式（实测 T 位被清零），
        # 所以用真机同款 bx 跳板切到 Thumb：
        #   0x1AFF000 ldr r0,[pc,#0] / bx r0 / .word (target|1)
        tramp = 0x0F000000
        try:
            emu.uc.mem_map(tramp, 0x1000,
                           UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        except UcError:
            pass
        emu.page_origin[tramp] = "ram"
        tgt = (emu.entry | 1) & 0xFFFFFFFF
        emu.uc.mem_write(tramp, struct.pack("<III",
                                          0xE59F0000, 0xE12FFF10, tgt))
        emu.entry = tramp
    emu.write_cap = 10 ** 9 if a.writes == 0 else a.writes
    for tok in a.dump.split(","):
        tok = tok.strip()
        if tok:
            ad, ln = tok.split(":")
            emu.dump_ranges.append((int(ad, 0), int(ln, 0)))
    for tok in a.mode_guard.split(","):
        tok = tok.strip()
        if tok:
            lo, hi, want = tok.split(":")
            emu.mode_guard.append((int(lo, 0), int(hi, 0), want))
    for tok in a.fetch_watch.split(","):
        tok = tok.strip()
        if tok:
            lo, hi = tok.split(":")
            emu.fetch_watch.append((int(lo, 0), int(hi, 0), f"0x{int(lo,0):X}-0x{int(hi,0):X}"))
    for tok in a.stop_at.split(","):
        tok = tok.strip()
        if tok:
            emu.stop_at[int(tok, 0)] = "stop-at"
    for tok in a.skip_at.split(","):
        tok = tok.strip()
        if tok:
            emu.skip_at.add(int(tok, 0))
            emu.stub = ",".join(filter(None, [emu.stub, "skip@%s" % tok]))
    r = emu.run(limit=a.limit)
    txt = format_report(r)
    print(txt)
    if a.log:
        with open(a.log, "w", encoding="utf-8") as f:
            f.write(txt + "\n")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(r, f, ensure_ascii=False, indent=1)

    # 退出码：0=自然停下且无故障；1=有故障/未收敛
    return 0 if (r["fault"] is None and not emu.limit_hit) else 1


if __name__ == "__main__":
    sys.exit(main())
