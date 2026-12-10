#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""watch.py -- 写入监视器（Who writes the size table?）

只读本地镜像、纯离线仿真。目标：抓出**谁写了尺寸表所在区间**，记录
(pc, addr, size, value, cpsr.T)，按 PC 聚合热点，导出 JSON 台账。

两种引擎
  1) --engine emu-core（默认，若 emu_core.py 在同目录）
     复用 emu_core.EmuCore 的加载/映射/模式判定（同一基址、同一 RAM 布局），
     通过它导出的 core.write_cb 收写事件，PC 取 core.absw（该指令绝对地址）。
  2) --engine builtin
     自带极简加载器（镜像 RWX + 0x01250000..0x02000000 RAM + 栈），
     额外支持 --guard：把窗口映射成 PROT_NONE，撞窗记"写意图"。

两层窗口（team-lead / audit4 要求）
  precise  0x01915000..0x01916000   真实 4K 页，覆盖 0x1915b30 / 0x1915b80 /
                                   0x1915bb0 / 0x1915bb8 / 0x1915bbc
  wide     0x01900000..0x01A00000   1 MB 宽窗，抓邻居/派生指针写
  注：0x1915b000..0x1915c000 是 8 位地址（≈420 MB），与 0x1915b30（7 位，
  =0x01915b30≈26.3 MB）差 16 倍；脚本把它记进 config.suspect_layer_from_teamlead
  但**不映射**（在 RAM 之外，会吞 400 MB 空洞）。

台账四态（空台账必须可区分，禁止只输出"空"）
  NOT_STARTED        加载/映射失败，或 instrs == 0（真的没跑起来）
  UNREACHED          跑过但从未到锚点（≠ 没启动，附 instrs + last_pc）
  ABORTED            异常停机且未到锚点（附 stop_pc + stop_reason + instrs + fault）
  REACHED_NO_WRITE   PC 到过 --reach 锚点，或跑够 --min-instrs，窗口 0 写
  WRITES             捕获到写（pc/addr/size/value/thumb/字段命中）

T 位规则（team-lead 强制）：台账记录 `t_switches`（CPSR.T 变化次数）。
  `t_switches == 0` 说明全程 ARM 引导、从未进 Thumb 应用层，此时**最多只能判
  UNREACHED**，不允许判 REACHED_NO_WRITE（否则会把"没跑到"读成"没人写"）。

用法
  python watch.py --engine emu-core --stub pages,cp15pair --mmio --limit 400000
  python watch.py --engine emu-core --reach 0x499438 --out ledger.json
  python watch.py --engine builtin --guard --layer precise
  python watch.py --replay trace.txt --out ledger.json
  python watch.py --selftest
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM,
                     UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_WRITE_UNMAPPED,
                     UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_FETCH_UNMAPPED,
                     UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_PROT_NONE)
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_PC, UC_ARM_REG_SP

BASE = 0x00108000
HERE = os.path.dirname(os.path.abspath(__file__))
MOD_DIR = os.path.abspath(os.path.join(HERE, "..", "mod"))
DEFAULT_BIN = os.path.join(MOD_DIR, "a7cr_cpappb.bin")
DEFAULT_ENTRY = 0x00108000          # ARM 入口（跳板 -> 0x108010）

RAM_LO, RAM_HI = 0x01248000, 0x02000000      # 0x1248000 = 镜像末端对齐（.bss 紧接其后）
LAYER_PRECISE = (0x01915000, 0x01916000)     # 尺寸表 4K 页（真实）
LAYER_WIDE = (0x01900000, 0x01A00000)
LAYER_GLOBAL = (0x01A51000, 0x01A52000)      # 0x01A51EE0 一带（audit4 指出的另一张表，页 0x1A51000）
SUSPECT_TL = (0x1915B000, 0x1915C000)         # team-lead 给的 8 位地址（尺度过大）

# 静态确认过的 Thumb 代码：入口点 + 区域（ARM 模式取到即 MODE_MISMATCH_FETCH）
THUMB_ENTRIES = {0x00499438, 0x0061E002}   # 0x61E002 = 段内第一条成形 Thumb2
THUMB_REGIONS = []          # 别按页判 ISA：同页可混 ISA（0x61E002 Thumb2 / 0x61EF18 ARM memset）
MEMSET_LO, MEMSET_HI = 0x0061EF18, 0x0061F034   # 0x61EF18 的 ARM memset 本体（audit4 实测）
SZ = {"base": 0x01915b30, "guard_lo": 0x01915bb0, "wh": 0x01915bb8,
      "guard_hi": 0x01915bbc, "base+0x50": 0x01915b80}
FIELDS = list(SZ.items())

STATE_NOT_STARTED = "NOT_STARTED"
STATE_UNREACHED = "UNREACHED"      # 跑过但从未到锚点（≠ 没启动）
STATE_FALSE_REACH = "FALSE_REACH"  # PC 命中锚点但 T 位不符（撞错模式）
STATE_ABORTED = "ABORTED"
STATE_REACHED_NO_WRITE = "REACHED_NO_WRITE"
STATE_WRITES = "WRITES"


# ---------------------------------------------------------------- 小工具
def parse_range(s):
    lo, _, hi = s.partition(":")
    lo = int(lo, 0)
    hi = int(hi, 0) if hi else lo + 0x1000
    if hi <= lo:
        raise SystemExit(f"bad range: {s!r}")
    return lo, hi


def align_down(x, a=0x1000):
    return x & ~(a - 1)


def align_up(x, a=0x1000):
    return (x + a - 1) & ~(a - 1)


def subtract(lo, hi, cuts):
    segs = [(lo, hi)]
    for clo, chi in cuts:
        out = []
        for a, b in segs:
            if chi <= a or clo >= b:
                out.append((a, b))
                continue
            if a < clo:
                out.append((a, clo))
            if b > chi:
                out.append((chi, b))
        segs = out
    return [(a, b) for a, b in segs if b > a]


def merge_ranges(rs):
    """合并重叠/相邻区间，避免 wide 与 precise 重叠导致 try_map 跳过、留下空洞"""
    out = []
    for a, b in sorted(rs):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return [(a, b) if isinstance(out[0], tuple) else (a, b) for a, b in out]


def which_fields(addr, size):
    out = []
    end = addr + max(size, 4)
    for name, va in FIELDS:
        if addr < va + 4 and end > va:
            out.append(name)
    return out


def _hits(writes):
    th = {}
    for w in writes:
        for f in w["hits"]:
            g = th.setdefault(f, {"field": f, "count": 0, "zero": 0, "nonzero": 0,
                                  "phantom": 0, "pcs": []})
            g["count"] += 1
            g["zero" if w["zero"] else "nonzero"] += 1
            g["phantom"] += 1 if w["phantom"] else 0
            if len(g["pcs"]) < 4 and w["pc"] not in g["pcs"]:
                g["pcs"].append(w["pc"])
    return list(th.values())


def layer_label(ranges):
    names = []
    if LAYER_PRECISE in ranges:
        names.append("precise")
    if LAYER_WIDE in ranges:
        names.append("wide")
    if LAYER_GLOBAL in ranges:
        names.append("global")
    return names or ["custom"]


# ---------------------------------------------------------------- 台账
class Ledger:
    def __init__(self, cfg, ranges):
        self.cfg = cfg
        self.ranges = list(ranges)
        self.writes = []
        self.unmapped_attempts = []
        self.faults = []
        self.instrs = 0
        self.last_pc = None
        self.reached = []
        self.reach_hit = False
        self.false_reach = []        # [(addr, t, want)] PC 命中但模式不符
        self.exit_pc = None
        self.exit_reason = None
        self.exit_err = None
        self.engine = None
        self.extra = {}
        self.t0 = time.time()
        self.snap_before = None
        self.snap_after = None
        self.min_instrs = 0
        self.allow_arm_only = False  # True 才允许 t_switches==0 下判 REACHED_NO_WRITE
        self.t_switches = 0          # CPSR.T 变化次数（ARM<->Thumb）
        self.t_ever_thumb = False    # 整轮：是否执行过 Thumb（不是"该指令处"的 T）
        self.t_at_stop = None        # 停机/报错那一刻的 T 位（与 t_ever_thumb 分开）
        self.ring = []               # 最近 6 条 (pc, cpsr)，供 INSN_INVALID 回溯
        self.mode_mismatch = []      # MODE_MISMATCH_FETCH: ARM 取指落在已知 Thumb 代码上
        self.thumb_entries = set(THUMB_ENTRIES)
        self.thumb_regions = list(THUMB_REGIONS)
        self.phantom_writes = []
        self.zero_fetch_n = 0        # 取指处 8 字节全 0 的次数（零页/桩页假跑）
        self.zero_fetch_pcs = []     # 前若干个此类 PC
        self._t_prev = None

    def observe_mode(self, addr, thumb):
        """ARM 模式取指落在已知 Thumb 代码上 = MODE_MISMATCH_FETCH（假执行的第一现场）"""
        if thumb:
            return
        hit = addr in self.thumb_entries or any(a <= addr < b for a, b in self.thumb_regions)
        if hit and len(self.mode_mismatch) < 10:
            rec = {"kind": "MODE_MISMATCH_FETCH", "pc": addr}
            if rec not in self.mode_mismatch:
                self.mode_mismatch.append(rec)

    def observe_reach(self, addr, thumb, want_thumb):
        """锚点命中判定：地址相符还要 CPSR.T 相符，否则记假到达"""
        t = 1 if thumb else 0
        if t == (1 if want_thumb else 0):
            self.reach_hit = True
            if addr not in self.reached:
                self.reached.append(addr)
            return True
        rec = (addr, t, 1 if want_thumb else 0)
        if rec not in self.false_reach:
            self.false_reach.append(rec)
        return False

    def observe_fetch(self, uc, addr, stride=64):
        """抽样式零页检测：取指处 8 字节全 0 即记一次（0x00000000 是合法指令，
        不会触发 fault，只靠远跳护栏抓不到——audit4 指出的逐步漂移）。"""
        if self.instrs % stride and self.instrs != 1:
            return
        try:
            raw = bytes(uc.mem_read(addr, 8))
        except Exception:
            return
        if raw and not any(raw):
            self.zero_fetch_n += 1
            if len(self.zero_fetch_pcs) < 5:
                self.zero_fetch_pcs.append(addr)

    def observe_t(self, thumb):
        """喂当前指令的 T 位；用于统计模式切换次数"""
        t = 1 if thumb else 0
        if t:
            self.t_ever_thumb = True
        if self._t_prev is not None and t != self._t_prev:
            self.t_switches += 1
        self._t_prev = t

    # ---------------- 过滤 / 记录
    def in_ranges(self, addr, size):
        for lo, hi in self.ranges:
            if lo <= addr and addr + max(size, 1) <= hi:
                return True
            if lo <= addr < hi:
                return True
        return False

    def add_write(self, pc, addr, size, value, thumb, unmapped=False):
        rec = {"pc": pc, "addr": addr, "size": size & 0xFFFFFFFF,
               "value": value & 0xFFFFFFFF, "t": 1 if thumb else 0,
               "unmapped": bool(unmapped),
               "off_from_base": addr - SZ["base"],
               "hits": which_fields(addr, size),
               "phantom": (not self.t_ever_thumb) or (MEMSET_LO <= pc < MEMSET_HI),
               "zero": (value & 0xFFFFFFFF) == 0}
        if unmapped:
            self.unmapped_attempts.append(rec)
        if rec["phantom"]:
            self.phantom_writes.append(rec)
        self.writes.append(rec)

    @property
    def real_writes(self):
        return [w for w in self.writes if not w["phantom"]]

    @property
    def nonzero_real(self):
        """真正的"被构造"：非 phantom 且写入值非 0"""
        return [w for w in self.real_writes if not w["zero"]]

    # ---------------- 四态判定
    def state(self):
        # 顺序：有写 > 异常 > 未跑/未达锚点 > 到锚点无写。
        # 抓到写就永远报 WRITES（即使随后崩），否则"写后崩"会丢证据。
        if self.nonzero_real:
            tail = f"; stopped: {self.exit_reason}" if self.exit_reason else ""
            return STATE_WRITES, (f"{len(self.nonzero_real)} real NONZERO writes captured"
                                  f" (zero-only writes: {len(self.real_writes) - len(self.nonzero_real)})"
                                  f"{tail}")
        if self.instrs == 0:
            return STATE_NOT_STARTED, ("no instruction executed "
                                       "(load/map failed or entry unreachable)")
        if self.zero_fetch_n:
            z = (f"executed zero-filled page(s) {[hex(x) for x in self.zero_fetch_pcs]} "
                 f"({self.zero_fetch_n} samples): fake progress, "
                 f"0 writes is NOT evidence (instrs={self.instrs})")
            if self.exit_err or self.exit_reason:
                return STATE_ABORTED, f"{z}; stop: {self.exit_reason or self.exit_err}"
            return STATE_UNREACHED, z
        if self.mode_mismatch and not self.reach_hit:
            mm = ", ".join(hex(m["pc"]) for m in self.mode_mismatch[:3])
            return STATE_UNREACHED, (f"MODE_MISMATCH_FETCH: ARM-mode fetch inside known Thumb "
                                     f"code at {mm} -> run is fake; "
                                     f"0 writes is NOT evidence (instrs={self.instrs})")
        if self.false_reach and not self.reach_hit:
            fr = "; ".join(f"pc={hex(a)} T={t} (expected T={w})"
                           for a, t, w in self.false_reach[:3])
            return STATE_FALSE_REACH, (f"hit anchor with wrong instruction-set mode: {fr}"
                                       f"; NOT a real reach (instrs={self.instrs}, "
                                       f"t_switches={self.t_switches})")
        if self.reach_hit or (self.min_instrs and self.instrs >= self.min_instrs):
            why = (f"pc reached {', '.join(hex(a) for a in self.reached)}"
                   if self.reached else
                   f"ran {self.instrs} instrs (>= --min-instrs {self.min_instrs})")
            if not self.t_ever_thumb and not self.allow_arm_only:
                # team-lead 强制规则：从未执行 Thumb 说明没进应用层，"无写"不成立
                return STATE_UNREACHED, (f"{why} but never executed any Thumb insn "
                                         f"(t_switches=0); 0 writes is NOT evidence of "
                                         f"'no writer'")
            return STATE_REACHED_NO_WRITE, f"{why}; 0 writes inside watched ranges"
        if self.exit_err or self.exit_reason:
            f0 = self.faults[0] if self.faults else None
            tail = (f" first fault: {f0['kind']} @ {hex(f0['addr'])} size={f0['size']} "
                    f"pc={hex(f0['pc'])}" if f0 else "")
            return STATE_ABORTED, (f"stopped before any anchor: "
                                   f"{self.exit_reason or self.exit_err} "
                                   f"(instrs={self.instrs}){tail}")
        return STATE_UNREACHED, (f"ran {self.instrs} instrs but never reached "
                                 f"--reach anchor / --min-instrs; "
                                 f"last_pc={hex(self.last_pc) if self.last_pc else '-'}; "
                                 f"cannot claim 'no writer'")

    # ---------------- 热点汇总（按 PC 聚合去重）
    def summary(self):
        by = {}
        for w in self.real_writes:
            g = by.setdefault(w["pc"], {"pc": w["pc"], "count": 0, "addrs": set(),
                                        "sizes": set(), "vals": [], "thumb": set(),
                                        "unmapped": 0, "hits": set()})
            g["count"] += 1
            g["addrs"].add(w["addr"])
            g["sizes"].add(w["size"])
            g["thumb"].add(w["t"])
            g["hits"].update(w["hits"])
            g["unmapped"] += 1 if w["unmapped"] else 0
            if len(g["vals"]) < 4 and w["value"] not in g["vals"]:
                g["vals"].append(w["value"])
        rows = []
        for g in sorted(by.values(), key=lambda g: -g["count"]):
            al = sorted(g["addrs"])
            rows.append({"pc": g["pc"], "count": g["count"],
                         "distinct_addr": len(al), "addr_lo": al[0],
                         "addr_hi": al[-1], "sizes": sorted(g["sizes"]),
                         "thumb": sorted(g["thumb"]), "unmapped": g["unmapped"],
                         "fields": sorted(g["hits"]), "sample_values": g["vals"]})
        alladdr = sorted({w["addr"] for w in self.real_writes})
        ph_by = {}
        for w in self.phantom_writes:
            g = ph_by.setdefault(w["pc"], {"pc": w["pc"], "count": 0, "addrs": set()})
            g["count"] += 1
            g["addrs"].add(w["addr"])
        allz = [w for w in self.real_writes if w["zero"]]
        return {"layers": layer_label(self.ranges),
                "total_writes": len(self.real_writes),
                "zero_writes": len(allz),
                "nonzero_writes": len(self.real_writes) - len(allz),
                "phantom_writes": len(self.phantom_writes),

                "phantom_by_pc": [{"pc": g["pc"], "count": g["count"],
                                   "addr_lo": min(g["addrs"]), "addr_hi": max(g["addrs"])}
                                  for g in sorted(ph_by.values(), key=lambda g: -g["count"])],
                "distinct_pc": len(by),
                "distinct_addr": len(alladdr),
                "addr_lo": alladdr[0] if alladdr else None,
                "addr_hi": alladdr[-1] if alladdr else None,
                "by_pc": rows}

    def to_json(self):
        st, why = self.state()
        return {"tool": "watch.py", "engine": self.engine,
                "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "elapsed_s": round(time.time() - self.t0, 3),
                "config": self.cfg,
                "status": {"state": st, "reason": why, "instrs": self.instrs,
                           "min_instrs": self.min_instrs,
                           "exit_pc": self.exit_pc, "exit_reason": self.exit_reason,
                           "exit_err": self.exit_err, "reach_hit": self.reach_hit,
                           "t_switches": self.t_switches,
                           "t_ever_thumb": self.t_ever_thumb,
                           "t_at_stop": self.t_at_stop,
                           "real_writes": len(self.real_writes),
                           "zero_writes": sum(1 for w in self.real_writes if w["zero"]),
                           "nonzero_writes": len(self.nonzero_real),
                           "phantom_writes": len(self.phantom_writes),

                           "mode_mismatch": self.mode_mismatch,
                           "false_reach": [{"pc": a, "t": t, "want_t": w}
                                           for a, t, w in self.false_reach],
                           "zero_fetch_n": self.zero_fetch_n,
                           "zero_fetch_pcs": self.zero_fetch_pcs,
                           "reached_anchors": self.reached},
                "watched_ranges": [[hex(a), hex(b)] for a, b in self.ranges],
                "size_table": {k: hex(v) for k, v in SZ.items()},
                "writes": self.writes,
                "unmapped_attempts": self.unmapped_attempts,
                "faults": self.faults,
                "snapshot": {"before": self.snap_before, "after": self.snap_after},
                "engine_extra": self.extra,
                "size_table_hits": _hits(self.writes),
                "summary": self.summary()}


def probe_invalid(pc, img):
    """INSN_INVALID 现场勘验：该 PC 是否是指令边界、字节与上报值是否一致"""
    try:
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
    except Exception:
        return None
    o = pc - BASE
    if not (0 <= o < len(img) - 8):
        return {"pc": pc, "in_image": False}
    word = int.from_bytes(img[o:o + 4], "little")
    out = {"pc": pc, "in_image": True, "word_le": word, "bytes": img[o:o + 8].hex()}
    for name, mode in (("thumb", CS_MODE_THUMB), ("arm", CS_MODE_ARM)):
        md = Cs(CS_ARCH_ARM, mode)
        ins = list(md.disasm(img[o:o + 8], pc))
        out[name] = [(i.address, i.size, f"{i.mnemonic} {i.op_str}".strip()) for i in ins[:3]]
    # 边界判定：从 pc-2/pc-4 起正常解码，看是否"跳过"了 pc（= pc 落在某条指令内部）
    for back in (2, 4):
        st = pc - back
        oo = st - BASE
        if oo < 0:
            continue
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        starts = {i.address for i in md.disasm(img[oo:oo + 0x20], st)}
        out[f"start_from_{hex(st)}"] = pc in starts
    return out


# ---------------------------------------------------------------- emu_core 引擎
def run_emu_core(args, ranges, led):
    sys.path.insert(0, HERE)
    import emu_core as ec
    led.engine = "emu_core"
    core = ec.EmuCore(tag=args.tag, stub=args.stub, mmio=args.mmio,
                      image_rw=True, verbose=False)
    uc = core.uc

    if args.entry and args.entry != core.entry:
        led.extra["entry_override"] = {"from": hex(core.entry), "to": hex(args.entry)}
        core.entry = args.entry

    bad = [(a, b) for a, b in ranges if not (RAM_LO <= a and b <= RAM_HI)]
    led.extra["ranges_outside_ram"] = [[hex(a), hex(b)] for a, b in bad]
    if bad:
        print(f"[warn] 窗口越出 RAM {hex(RAM_LO)}..{hex(RAM_HI)}，无法映射: "
              + ", ".join(f"{a:#x}..{b:#x}" for a, b in bad), file=sys.stderr)
    if args.guard:
        print("[warn] --guard 仅 builtin 引擎支持"
              "（emu_core 自带 UNMAPPED 停机逻辑，会把撞窗当故障）", file=sys.stderr)

    try:
        led.snap_before = {"at": hex(SZ["base"]),
                           "hex": bytes(uc.mem_read(SZ["base"], 0x90)).hex()}
    except UcError:
        led.snap_before = {"at": hex(SZ["base"]), "hex": None}

    def on_write(c, addr, size, value):
        """emu_core 的官方扩展口；c.absw 即当前指令绝对地址。"""
        pc = c.absw if c.absw is not None else c.uc.reg_read(UC_ARM_REG_PC)
        if led.in_ranges(addr, size):
            led.add_write(pc, addr, size, value,
                          bool(c.uc.reg_read(UC_ARM_REG_CPSR) & 0x20))
        return False           # False = 仍让 emu_core 自己记录
    core.write_cb = on_write

    def h_code(c_uc, addr, size, _ud):
        _cpsr = c_uc.reg_read(UC_ARM_REG_CPSR)
        led.ring.append((addr, _cpsr))
        del led.ring[:-6]
        th = bool(_cpsr & 0x20)
        led.observe_mode(addr, th)
        if addr in args.reach_set:
            ok = led.observe_reach(addr, th, addr not in args.reach_arm_set)
            if ok and args.reach_stop:
                c_uc.emu_stop()
        if (core.n_insns & 0x3F) == 0:      # 每 64 条抽样一次
            led.instrs = core.n_insns
            led.observe_fetch(c_uc, addr, stride=1)
    uc.hook_add(UC_HOOK_CODE, h_code)

    r = core.run(limit=args.limit)
    led.instrs = core.n_insns
    led.exit_pc = r.get("stop_pc")
    led.exit_reason = r.get("stop_reason")
    led.last_pc = core.absw
    led.t_switches = len(getattr(core, "mode_switches", []) or [])
    _ms = getattr(core, "mode_switches", []) or []
    led.t_ever_thumb = any((m[2] if isinstance(m, tuple) else m.get("to")) in (True, "Thumb")
                           for m in _ms)
    if r.get("fault"):
        f = r["fault"]
        led.faults.append({"kind": f.get("kind"), "addr": f.get("addr") or 0,
                           "size": f.get("size") or 0, "pc": f.get("pc") or 0})
        if str(f.get("kind")) .startswith("invalid_insn") or "INSN_INVALID" in \
                str(led.exit_reason):
            try:
                with open(args.bin, "rb") as fh:
                    fh_bytes = fh.read()
                pr = probe_invalid(f.get("pc") or led.exit_pc, fh_bytes)
                newc = r.get("regs", {}).get("cpsr")
                cpsr_now = int(newc, 16) if isinstance(newc, str) else \
                    uc.reg_read(UC_ARM_REG_CPSR)
                pr["cpsr_at_fault"] = hex(cpsr_now)
                pr["T_at_fault"] = (cpsr_now >> 5) & 1
                led.t_at_stop = (cpsr_now >> 5) & 1
                pr["ring"] = [{"pc": hex(a), "cpsr": hex(c), "T": (c >> 5) & 1}
                              for a, c in led.ring[-4:]]
                pr["regs"] = {k: v for k, v in (r.get("regs") or {}).items()
                              if k not in ("cpsr",)}
                if led.ring:
                    prev_pc, prev_cpsr = led.ring[-1]
                    o = prev_pc - BASE
                    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
                    md = Cs(CS_ARCH_ARM,
                            CS_MODE_THUMB if (prev_cpsr >> 5) & 1 else CS_MODE_ARM)
                    try:
                        ptxt = "; ".join(f"{i.mnemonic} {i.op_str}"
                                         for i in list(md.disasm(fh_bytes[o:o + 8], prev_pc))[:2])
                    except Exception:
                        ptxt = None
                    pr["prev_pc"] = hex(prev_pc)
                    pr["prev_T"] = (prev_cpsr >> 5) & 1
                    pr["prev_text"] = ptxt
                led.extra["insn_invalid_probe"] = pr
            except Exception as e:
                led.extra["insn_invalid_probe"] = {"pc": f.get("pc"), "err": str(e)}
    led.extra.update({"image_map": [hex(x) for x in (r.get("image_map") or [])],
                      "ram_map": [hex(x) for x in (r.get("ram_map") or [])],
                      "mmio": [hex(x) for x in (r.get("mmio") or [])],
                      "stub": r.get("stub_mode"),
                      "stop_reason": r.get("stop_reason"),
                      "mode_switches": r.get("mode_switches"),
                      "trace_tail": r.get("trace_tail")})
    try:
        led.snap_after = {"at": hex(SZ["base"]),
                          "hex": bytes(uc.mem_read(SZ["base"], 0x90)).hex()}
    except UcError:
        led.snap_after = {"at": hex(SZ["base"]), "hex": None}
    return core


# ---------------------------------------------------------------- builtin 引擎
def run_builtin(args, ranges, led):
    led.engine = "builtin"
    with open(args.bin, "rb") as f:
        img = f.read()
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    img_hi = align_up(BASE + len(img))
    uc.mem_map(BASE, img_hi - BASE, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
    uc.mem_write(BASE, img)
    mapped = [(BASE, img_hi - BASE)]

    def try_map(a, b, prot):
        a2, b2 = align_down(a), align_up(b)
        if any(a2 < m + s and b2 > m for m, s in mapped):
            return
        try:
            uc.mem_map(a2, b2 - a2, prot)
            mapped.append((a2, b2 - a2))
        except UcError as e:
            print(f"[map] {a2:#x}: {e}", file=sys.stderr)

    ram_lo = img_hi                                     # 镜像末端对齐处才是 .bss 起点
    mranges = merge_ranges(ranges)                      # 先合并，否则 wide/precise 重叠会留空洞
    for a, b in subtract(ram_lo, RAM_HI, mranges):       # 数据区（剔除监视窗）
        try_map(a, b, UC_PROT_READ | UC_PROT_WRITE)
    for a, b in mranges:
        if not (RAM_LO <= a and b <= RAM_HI):
            led.extra.setdefault("ranges_outside_ram", []).append([hex(a), hex(b)])
            continue
        try_map(a, b, UC_PROT_NONE if args.guard else (UC_PROT_READ | UC_PROT_WRITE))
    sp = args.stack or 0x01FF0000
    try_map(sp - 0x100000, sp + 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_CPSR, 0xD3)          # SVC, I/F 屏蔽, T=0 -> ARM

    for it in args.map:
        p = it.split(":")
        a = int(p[0], 0)
        sz = int(p[1], 0) if len(p) > 1 and p[1] else 0x1000
        perm = p[2].lower() if len(p) > 2 else "rw"
        prot = UC_PROT_NONE if perm == "none" else (
            UC_PROT_READ | UC_PROT_WRITE | (UC_PROT_EXEC if "x" in perm else 0))
        try_map(a, a + sz, prot)

    try:
        led.snap_before = {"at": hex(SZ["base"]),
                           "hex": bytes(uc.mem_read(SZ["base"], 0x90)).hex()}
    except UcError:
        led.snap_before = {"at": hex(SZ["base"]), "hex": None}

    def h_code(uc_, addr, size, _ud):
        led.instrs += 1
        led.last_pc = addr
        th = bool(uc_.reg_read(UC_ARM_REG_CPSR) & 0x20)
        led.observe_t(th)
        led.observe_mode(addr, th)
        led.observe_fetch(uc_, addr)
        if addr in args.reach_set:
            ok = led.observe_reach(addr, bool(uc_.reg_read(UC_ARM_REG_CPSR) & 0x20),
                                   addr not in args.reach_arm_set)
            if ok and args.reach_stop:
                uc_.emu_stop()
        if args.limit and led.instrs >= args.limit:
            uc_.emu_stop()

    def h_write(uc_, access, addr, size, value, _ud):
        if led.in_ranges(addr, size):
            pc = led.last_pc if led.last_pc is not None else uc_.reg_read(UC_ARM_REG_PC) - 4
            led.add_write(pc, addr, size, value,
                          bool(uc_.reg_read(UC_ARM_REG_CPSR) & 0x20))

    def h_unmapped(uc_, access, addr, size, value, _ud):
        if led.in_ranges(addr, size):
            pc = led.last_pc if led.last_pc is not None else uc_.reg_read(UC_ARM_REG_PC) - 4
            led.add_write(pc, addr, size, value,
                          bool(uc_.reg_read(UC_ARM_REG_CPSR) & 0x20), unmapped=True)
            if not args.guard_continue:
                uc_.emu_stop()

    def h_fault(uc_, access, addr, size, value, _ud):
        led.faults.append({"kind": "unmapped", "addr": addr, "size": size,
                           "pc": led.last_pc or 0})

    uc.hook_add(UC_HOOK_CODE, h_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, h_write)
    if args.guard:
        uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, h_unmapped)
    else:
        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, h_fault)
        uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, h_fault)
        uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, h_fault)

    led.t_at_stop = led._t_prev if led._t_prev is not None else None
    led.extra["ram_map"] = [hex(ram_lo), hex(RAM_HI)]
    try:
        uc.emu_start(args.entry, args.until or 0, 0, 0)
        led.exit_reason = "emu_start 正常返回"
    except UcError as e:
        led.exit_err = str(e)
        led.exit_reason = str(e)
    try:
        led.exit_pc = uc.reg_read(UC_ARM_REG_PC)
    except Exception:
        pass
    try:
        led.snap_after = {"at": hex(SZ["base"]),
                          "hex": bytes(uc.mem_read(SZ["base"], 0x90)).hex()}
    except UcError:
        led.snap_after = {"at": hex(SZ["base"]), "hex": None}
    return uc


# ---------------------------------------------------------------- 离线回放
def run_replay(path, ranges, led):
    led.engine = "replay"
    n = bad = 0
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln[0] in "#;":
                continue
            n += 1
            p = ln.replace(",", " ").split()
            try:
                pc, addr, size, val = (int(p[i], 16) for i in range(4))
                t = int(p[4]) if len(p) > 4 and len(p[4]) == 1 else 0
            except Exception:
                bad += 1
                continue
            led.instrs += 1
            led.last_pc = pc
            if led.in_ranges(addr, size):
                led.add_write(pc, addr, size, val, t)
    led.extra["replay"] = {"file": os.path.abspath(path), "lines": n, "bad": bad}


# ---------------------------------------------------------------- 自测
def selftest():
    import struct
    lo, hi = LAYER_PRECISE
    cv = 0x00100000
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(cv, 0x1000)
    uc.mem_map(lo, hi - lo, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(0x00200000, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_write(cv, b"\x04\x00\x9f\xe5" + b"\x10\xff\x2f\xe1" + b"\x00\x00\x00\x00"
                 + struct.pack("<I", cv + 0x11))
    # ARM 跳板 -> Thumb: movs r1,#0x37 ; ldr r3,=wh ; str r1,[r3] ;
    #                    ldr r3,=0x200000(窗外) ; str r1,[r3] ; bkpt
    nop = b"\xbf\x00"
    thumb = (b"\x37\x21" + b"\x05\x4b" + b"\x19\x60"
             + b"\x05\x4b" + b"\x19\x60" + b"\x00\xbe" + nop * 6
             + struct.pack("<I", SZ["wh"]) + struct.pack("<I", 0x00200000))
    uc.mem_write(cv + 0x10, thumb)

    led = Ledger({"selftest": True}, [(lo, hi)])
    led.engine = "selftest"
    uc.hook_add(UC_HOOK_CODE, lambda u, a, s, d: (
        setattr(led, "instrs", led.instrs + 1), setattr(led, "last_pc", a),
        led.observe_t(u.reg_read(UC_ARM_REG_CPSR) & 0x20)))
    uc.hook_add(UC_HOOK_MEM_WRITE,
                lambda u, ac, a, s, v, d: led.in_ranges(a, s) and led.add_write(
                    led.last_pc, a, s, v, bool(u.reg_read(UC_ARM_REG_CPSR) & 0x20)))
    try:
        uc.emu_start(cv, cv + 0x1a, 0, 40)
    except UcError as e:
        led.exit_err = str(e)
    led.observe_reach(0x00100010, True, True)     # 锚点 + T=1 -> 真到达

    ok = True
    print("  writes:", [(hex(w["pc"]), hex(w["addr"]), w["size"], hex(w["value"]), w["t"])
                        for w in led.writes])
    if not led.writes:
        print("  [FAIL] 未捕获写")
        return 1
    w = led.writes[0]
    for chk, msg in ((w["addr"] == SZ["wh"], "addr"),
                     (w["value"] == 0x37, "value"),
                     (w["t"] == 1, "CPSR.T=Thumb"),
                     (len(led.writes) == 1, "窗外写被误记"),
                     (led.state()[0] == STATE_WRITES, "state=WRITES"),
                     (led.t_switches == 1, f"t_switches={led.t_switches}(应=1)")):
        if not chk:
            print(f"  [FAIL] {msg}")
            ok = False

    def fresh(**kw):
        l = Ledger({}, [(lo, hi)])
        for k, v in kw.items():
            setattr(l, k, v)
        return l

    # phantom 写：t_ever_thumb=False 期间的写不算 real，也不得判 WRITES
    _ph = fresh(instrs=5000, t_ever_thumb=False)
    _ph.add_write(0x61EF00, SZ["wh"], 4, 0x99, False)
    if _ph.real_writes or len(_ph.phantom_writes) != 1:
        print("  [FAIL] phantom 写未正确分类")
        ok = False
    if _ph.state()[0] == STATE_WRITES:
        print("  [FAIL] phantom 写被判成 WRITES")
        ok = False
    _ph2 = fresh(instrs=5000, t_ever_thumb=True)
    _ph2.add_write(0x61EF00, SZ["wh"], 4, 0x99, True)
    if _ph2.state()[0] != STATE_WRITES:
        print("  [FAIL] real 写未判 WRITES")
        ok = False

    _fr = fresh(instrs=50000, t_switches=0)
    _fr.observe_reach(0x499438, False, True)      # T=0 命中 Thumb 锚点 -> 假到达
    for l, want, name in [
            (fresh(instrs=0), STATE_NOT_STARTED, "加载/未跑"),
            # 到过锚点但 t_switches=0 -> 必须降级为 UNREACHED（team-lead 强制规则）
            (fresh(instrs=400000, reach_hit=True, reached=[0x499438], t_switches=0),
             STATE_UNREACHED, "到锚点但全程ARM"),
            (fresh(instrs=400000, min_instrs=200000, t_switches=0),
             STATE_UNREACHED, "跑够条数但全程ARM"),
            (fresh(instrs=400000, reach_hit=True, reached=[0x499438], t_switches=3,
                   t_ever_thumb=True),
             STATE_REACHED_NO_WRITE, "到锚点且进过Thumb"),
            (fresh(instrs=100), STATE_UNREACHED, "跑过但未达锚点"),

            (fresh(instrs=10, exit_err="UC_ERR_WRITE_UNMAPPED"), STATE_ABORTED,
             "异常退出"),
            # 命中锚点但 T=0 -> FALSE_REACH（team-lead 要求）
            (_fr, STATE_FALSE_REACH, "撞错模式"),
            ]:
        got = l.state()[0]
        if got != want:
            print(f"  [FAIL] 四态 {name}: got {got} want {want}")
            ok = False
    if not (SUSPECT_TL[0] > RAM_HI):
        print("  [FAIL] 0x1915b000 应在 RAM 之外")
        ok = False
    print("  selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


# ---------------------------------------------------------------- 打印
def fmt(v):
    return "None" if v is None else hex(v)


def print_report(led):
    j = led.to_json()
    s = j["status"]
    print(f"[status] {s['state']}  ({s['reason']})")
    print(f"[engine] {j['engine']}  instrs={s['instrs']} exit_pc={fmt(s['exit_pc'])} "
          f"exit={s['exit_reason']}")
    print(f"[mode] t_switches={s['t_switches']} t_ever_thumb={s['t_ever_thumb']} "
          f"t_at_stop={s.get('t_at_stop')}"
          + ("  <-- 全程未执行 Thumb：0 写不构成'没人写'"
             if not s['t_ever_thumb'] else ""))
    pr = j["engine_extra"].get("insn_invalid_probe")
    if pr:
        print(f"[insn!] pc={hex(pr['pc'])} bytes={pr.get('bytes')} word_le="
              f"{hex(pr.get('word_le', 0))}")
        print(f"[insn!] cpsr={pr.get('cpsr_at_fault')} T_at_fault={pr.get('T_at_fault')} "
              f"prev_pc={pr.get('prev_pc')} prev_T={pr.get('prev_T')}")
        print(f"[insn!] ring={pr.get('ring')}")
        print(f"[insn!] r0={pr.get('regs', {}).get('r0')} r3={pr.get('regs', {}).get('r3')} "
              f"lr={pr.get('regs', {}).get('lr')} sp={pr.get('regs', {}).get('sp')}")
    if s.get("mode_mismatch"):
        print("[mode!] MODE_MISMATCH_FETCH: " +
              ", ".join(hex(m["pc"]) for m in s["mode_mismatch"][:4]) +
              "  <-- ARM 取指落在已知 Thumb 代码上，本次运行为假执行")
    if s.get("false_reach"):
        print("[false] 锚点命中但模式不符: "
              + ", ".join(f"{hex(x['pc'])} T={x['t']}(期望{x['want_t']})"
                          for x in s["false_reach"][:3]))
    if s["zero_fetch_n"]:
        print(f"[zero] 取指落在全 0 页 {s['zero_fetch_n']} 次样本 "
              f"(pc={[hex(x) for x in s['zero_fetch_pcs']]}) -> 假跑，0 写不作数")
    print(f"[layers] {', '.join(j['summary']['layers'])}: "
          + " ".join(f"{a}..{b}" for a, b in j["watched_ranges"]))
    if j["config"].get("ranges_outside_ram"):
        print("[warn] 窗口越界(未映射): "
              + ", ".join(f"{a}..{b}" for a, b in j["config"]["ranges_outside_ram"]))
    m = j["summary"]
    for g in m.get("size_table_hits", []):
        print(f"   [target] {g['field']:<11} n={g['count']:<5} zero={g['zero']:<5} "
              f"nonzero={g['nonzero']:<3} phantom={g['phantom']:<5} "
              f"pc={[hex(x) for x in g['pcs']]}")
    print(f"[writes] real={m['total_writes']} (zero={m['zero_writes']} "
          f"nonzero={m['nonzero_writes']}) phantom={m['phantom_writes']} "
          f"distinct_pc={m['distinct_pc']} "
          f"distinct_addr={m['distinct_addr']} "
          f"span={fmt(m['addr_lo'])}..{fmt(m['addr_hi'])}")
    for r in m["by_pc"][:15]:
        print(f"   {fmt(r['pc'])} n={r['count']:<4} addrs={r['distinct_addr']:<3} "
              f"{fmt(r['addr_lo'])}..{fmt(r['addr_hi'])} sz={r['sizes']} T={r['thumb']} "
              f"fields={r['fields']} vals={[hex(v) for v in r['sample_values']]}")
    for f in j["faults"][:3]:
        print(f"[fault] {f['kind']} addr={fmt(f['addr'])} size={f['size']} pc={fmt(f['pc'])}")
    if j["unmapped_attempts"]:
        print(f"[guard] {len(j['unmapped_attempts'])} 次撞窗写意图：")
        for r in j["unmapped_attempts"][:8]:
            print(f"   pc={fmt(r['pc'])} addr={fmt(r['addr'])} size={r['size']} "
                  f"val={hex(r['value'])}")
    b, a = j["snapshot"]["before"], j["snapshot"]["after"]
    if b and a and b.get("hex") and a.get("hex"):
        print(f"[snapshot] {b['at']}: before==after -> {b['hex'] == a['hex']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="cpapp 写入监视器（只读离线仿真）")
    ap.add_argument("--engine", choices=["auto", "emu-core", "builtin"], default="auto")
    ap.add_argument("--bin", default=DEFAULT_BIN)
    ap.add_argument("--tag", default="a7cr", choices=["a7cr", "a7c2", "a7rv"])
    ap.add_argument("--entry", type=lambda s: int(s, 0), default=DEFAULT_ENTRY)
    ap.add_argument("--until", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--limit", type=int, default=1_000_000,
                    help="指令上限（emu_core: run limit；builtin: 触发 emu_stop）")
    ap.add_argument("--stub", default=None, help="emu_core 桩: pages,cp15pair,skip")
    ap.add_argument("--mmio", action="store_true", help="emu_core: 映射 0x03E00000")
    ap.add_argument("--map", action="append", default=[], help="builtin: va:size[:rwx]")
    ap.add_argument("--stack", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--layer", choices=["both", "precise", "wide", "global", "all"],
                    default="both")
    ap.add_argument("--range", action="append", default=[], help="额外区间 lo:hi")
    ap.add_argument("--reach", action="append", default=[],
                    type=lambda x: int(x, 0),
                    help="到达锚点 VA（如 0x499438），可多次")
    ap.add_argument("--reach-stop", action="store_true")
    ap.add_argument("--reach-arm", action="append", default=[],
                    type=lambda x: int(x, 0),
                    help="该锚点应是 ARM（默认全部按 Thumb 判 T 位）")
    ap.add_argument("--thumb-entry", action="append", default=[],
                    type=lambda x: int(x, 0),
                    help="新增已知 Thumb 入口（命中且 T=0 记 MODE_MISMATCH_FETCH）")
    ap.add_argument("--thumb-region", action="append", default=[],
                    help="新增已知 Thumb 区域 lo:hi")
    ap.add_argument("--allow-arm-only", action="store_true",
                    help="允许 t_switches==0 时仍判 REACHED_NO_WRITE（默认禁止）")
    ap.add_argument("--min-instrs", type=int, default=0,
                    help="跑够多少条即算'运行无写'（无锚点时的替代判据）")
    ap.add_argument("--guard", action="store_true",
                    help="builtin: 窗口 PROT_NONE，撞窗记写意图")
    ap.add_argument("--guard-continue", action="store_true")
    ap.add_argument("--replay")
    ap.add_argument("--out", default=os.path.join(HERE, "watch_ledger.json"))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    ranges = []
    if args.layer in ("all", "both", "precise"):
        ranges.append(LAYER_PRECISE)
    if args.layer in ("all", "both", "wide"):
        ranges.append(LAYER_WIDE)
    if args.layer in ("all", "global"):
        ranges.append(LAYER_GLOBAL)
    ranges += [parse_range(r) for r in args.range]
    ranges = list(dict.fromkeys(ranges))
    args.reach_set = set(args.reach)
    args.reach_arm_set = set(args.reach_arm)

    cfg = {"bin": os.path.abspath(args.bin), "tag": args.tag,
           "entry": hex(args.entry), "limit": args.limit, "stub": args.stub,
           "mmio": bool(args.mmio), "guard": bool(args.guard),
           "ranges": [[hex(a), hex(b)] for a, b in ranges],
           "reach": [hex(a) for a in args.reach], "min_instrs": args.min_instrs,
           "allow_arm_only": args.allow_arm_only,
           "suspect_layer_from_teamlead": [hex(SUSPECT_TL[0]), hex(SUSPECT_TL[1])]}
    led = Ledger(cfg, ranges)
    led.min_instrs = args.min_instrs
    led.allow_arm_only = args.allow_arm_only
    led.thumb_entries |= set(args.thumb_entry)
    led.thumb_regions += [parse_range(r) for r in args.thumb_region]

    engine = args.engine
    if engine == "auto":
        engine = ("emu-core" if os.path.exists(os.path.join(HERE, "emu_core.py"))
                  else "builtin")

    if args.replay:
        run_replay(args.replay, ranges, led)
    elif engine == "emu-core":
        try:
            run_emu_core(args, ranges, led)
        except Exception as e:
            print(f"[warn] emu_core 引擎失败({e}); 退回 builtin", file=sys.stderr)
            run_builtin(args, ranges, led)
    else:
        run_builtin(args, ranges, led)

    if led.extra.get("ranges_outside_ram"):
        cfg["ranges_outside_ram"] = led.extra["ranges_outside_ram"]
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(led.to_json(), f, ensure_ascii=False, indent=1)
    print_report(led)
    print(f"[ledger] {os.path.abspath(args.out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
