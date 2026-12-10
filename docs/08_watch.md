# WATCH：尺寸表写入监视（动态钩子）+ 静态写入者线索

交付：`work/fw/emu/watch.py`（写入监视器，可 `--engine emu-core` 直接对接）
`work/fw/emu/scan_writes.py` + `scan_writes.json`（静态"常量基址+偏移写"扫描）
`work/fw/emu/avcam_handles.py` + `avcam_handles.json`（avcam 句柄表解析）
台账样本：`ledger_builtin.json`、`ledger_e2e.json`；自测：`python watch.py --selftest` → PASS

## 0. 可引用结论（不必再复算）

1. **cpapp 直取 `0x0186xxxx` / `0x018bxxxx` / `0x019fxxxx`，`0x01910000` 页 0 次直接引用
   → `0x1915b30` 必为"块基址 + 偏移"**（指针经寄存器/结构体传递，非链接期常量）。
   量化：常量定义点按 64K 页计 0x18b=2600（681 有写）、0x19f=2464（601）、0x186=2280（482），
   而 0x191 页仅 1 处（数据区误命中、0 写）；0x190/0x192 合计 5 处、0 写；
   `0x1915b30 / 0x1915bb0 / 0x1915bb8 / 0x1915bbc` 字面量命中 0/0/0/0（audit4 独立复核 4 字面量亦全 0）。
2. **avcam 0x344940 句柄表不是尺寸表写入者**：2418 条 `{ptr, 0xffffffc0}`，ptr 0x010f62b0..0x01102018
   → cpapp 文件 0x0fee2b0..0x0ffa010（步长 8），目标是 8 字节描述符数组（小整数 v0/v1=995/960，
   Thumb 函数指针 v0=478/v1=527，如 0x74319c 为 `push {r7,lr}` 真函数）；尺寸表 5 个地址在表项
   与整块 0xbd68 字节中命中 **0**。
3. **页基正确值 = `0x01915000`**（`0x1915b30 & ~0xFFF`）。`0x1915b000` 是 8 位地址（≈420 MB），差 16 倍。

## 1. 结论速览

| 问题 | 回答 | 置信度 |
|---|---|---|
| 有常量写 0x1915b30/bb8 的代码吗 | **没有**。4 个地址在三份镜像中字面量命中 0/0/0/0 | 已证实 |
| 0x01915b30 所在 64K 页（0x01910000）被常量引用吗 | **1 处，且是数据区误命中、无写**；邻页 0x18b/0x19f 各 2600/2464 处引用 → 该地址**不是链接期常量**，只能运行期构造 | 已证实（量化） |
| avcam 0x344940 句柄表是尺寸表写入者/描述符吗 | **不是**。2418 条，全部指向 cpapp 0xfee2b0..0xffa010 的 8 字节记录数组，无一条引用尺寸表 | 已证实 |
| 谁写尺寸表 | **仍未抓到**。仿真只跑到 ARM 引导层（0 次 CPSR.T 切换），从未进入应用层 | 未找到 |
| 0x01915000 页到底有没有写 | **有，但只是 memset 清零**：262,144 次 4B 零写覆满宽窗，其中 **5 次正落在尺寸表 5 个字段**，值全 0，PC 全在 `0x61EF6C..0x61EFAC`（ARM memset）。未见任何非 0 写 | 已证实（钩子实测） |
| 0x1915b30 是谁构造的 | **仍未抓到**。启动路径在 0x613F5C 因 `UC_ERR_INSN_INVALID`（数据 0x00005ee3）中断，构造点未执行到 | 未找到 |

## 2. watch.py

- **引擎**：`--engine emu-core`（默认，复用 `emu_core.EmuCore` 的加载/映射/模式判定，同一个基址
  0x00108000、同一 RAM 0x01250000..0x02000000；通过官方扩展口 `core.write_cb` 收事件；
  PC 取 `core.absw`＝该条指令绝对地址）。`--engine builtin` 为独立实现（镜像 RWX + RAM + 栈，
  另支持 `--guard`）。
- **两层窗口**：`precise` 0x01915000..0x01916000（真实 4K 页，含 base 0x1915b30、base+0x50=0x1915b80、
  守卫 0x1915bb0/0x1915bbc、宽高对 0x1915bb8）；`wide` 0x01900000..0x01A00000。
  审计 v1 的 `0x1915b000..0x1915c000` 是 8 位地址（≈420 MB），与 0x1915b30（7 位 = 0x01915b30，≈26.3 MB）
  差 16 倍，脚本记为 `config.suspect_layer_from_teamlead` 且不映射（会吞 400 MB 空洞）；audit4 已自我更正。
- **记录**：`(pc, addr, size, value, cpsr.T, off_from_base, hits)`，`hits` 直接标出命中的是 base/guard_lo/wh/guard_hi/base+0x50。
- **五态台账**（team-lead 要求的四态 + 审计补的一条）：
  `NOT_STARTED`（instrs=0）/ `UNREACHED`（跑过但没到锚点）/ `ABORTED`（异常停机且未到锚点，
  附 stop_pc+reason+instrs+fault）/ `REACHED_NO_WRITE`（到过 `--reach` 锚点或跑够 `--min-instrs`，窗口 0 写）/ `WRITES`。
  有写恒判 WRITES（写后崩也不丢证据）。`--guard` 下窗口 PROT_NONE，撞窗记 `unmapped=True` 的**写意图**。
- **热点汇总**：按 PC 聚合 → 次数 / 不同地址数 / 地址范围 / size / T / 命中字段 / 样本值；导出 JSON。
- 另带运行前后 0x90 字节快照对比（钩子漏记时数据变化仍是物证）、`--replay` 离线台账、`--selftest`。

### 实测三态（重要：都不是"没人写"）
1. builtin，28 条：`ABORTED`，`read_unmapped @ 0x03e42001 pc=0x10897c`。
   该指令是 `movw r0,#0x2001; movt r0,#0x3e4; ldrb r1,[r0]; cmp r1,#0; bne` —— 硬件就绪轮询，
   需把 0x03E40000 起**至少 0x3000**（0x3e42001 在一页 0x3e41000 之外）映射为 0。
2. emu-core（`--stub pages,cp15pair`）400k 条：`未收敛`，`t_switches=0`，末尾 PC=0x61EFA8。
   **更正（两次）**：0x61EFA8 在镜像内（文件 0x516FA8），但**不是跑飞**——它是
   `0x61EF18` 这个 **ARM memset** 的 16×`strd` 展开体（`0x60D56C bl 0x61EF18`，进入时
   r0=0x01209418、r1=0x0097B744；`0x1209418+0x97B744 = 0x1B84B5C` 闭合）。
   所以 `strdge r2,r3,[ip],#8` 是**合法** ARM 指令（'ge' 是本条条件码），不是"Arm 跑 Thumb"，
   也不是零页。同页 0x61E002 另有成形 Thumb2（`movw r3,#0x65c4`+`movt r3,#0x11f` 命中 29 处），
   即**同一 4KB 页内 ARM/Thumb 共存** → 判 ISA 不能按页。
   我上一版把这段判成 `MODE_MISMATCH_FETCH` 是误判，已把默认 `--thumb-region` 清空（只留入口
   `0x499438`、`0x61E002`），并把该次运行改回 `ABORTED`（RAM 未铺到 0x1248000）。
3. `--selftest`：合成 ARM→Thumb 跳板 + `str r1,[r3]`，捕获 `pc=0x100014 addr=0x1915bb8 size=4 value=0x37 T=1`，
   窗外写不记；四条状态各 1 例，PASS。

## 3. 静态：cpapp 里有没有"常量基址 + 偏移"写

`scan_writes.py` 全镜像扫三类模式（`ldr Rt,[pc,#imm]` 字面量、`movw/movt` 配对、`add Rd,pc,#imm`），
再在 32 条指令窗口内跟踪该寄存器，取首个 `str/strh/strb [Rt,#off]`（capstone 复核解码）：

- 定义点 287,035 个，其中 28,496 个后面真有写；139,001 个不同常量。
- 字面量直接命中：`0x1915b30 / 0x1915bb0 / 0x1915bb8 / 0x1915bbc` = **0 / 0 / 0 / 0**。
- 常量落在 0x01800000..0x01A00000 的 11,856 个（含数据区误命中），但**按 64K 页分布极不均匀**：

  | 页 | 定义点 | 有写 | 页 | 定义点 | 有写 |
  |---|---|---|---|---|---|
  | 0x01860000 | 2280 | 482 | 0x01960000 | 803 | 157 |
  | 0x018b0000 | 2600 | 681 | 0x019e0000 | 809 | 237 |
  | 0x019f0000 | 2464 | 601 | **0x01910000** | **1** | **0** |

  0x190/0x191/0x192 三页合计 6 个定义点、0 个写；唯一那个（def 0x10122d8，常量 0x01900000）
  反汇编后是数据区误命中（`ldr r4,[pc,#0]` 后接 `lsls/movs` 噪声，无函数结构）。
- 结论：cpapp 用 `movw/movt` 直取 0x0186xxxx / 0x018bxxxx / 0x019fxxxx 这类**运行期数据区**
  （如 `movw r1,#0x8000; movt r1,#0x19f; ldr r1,[r1]; ldr r1,[r1]` 二级指针链），
  但**从不直取 0x01910000 页**。0x1915b30 只能来自"块指针 + 偏移"（分配器返回的基址 + 0x…），
  指针经寄存器/结构体字段传递 → 静态无法闭合，钩子是唯一手段（与 team-lead 的判断一致）。

## 4. 静态：avcam 0x344940 句柄表

`avcam_handles.py`：记录为 `{u32 ptr, u32 0xffffffc0}`，ptr−0x108000 = cpapp 文件偏移。

- 表 0x344940 起 **2418 条**（到 0x3494d0），a7c2 / a7cr 的 avcam 同址同内容；a7rv 无此表。
- ptr 0x010f62b0..0x01102018 → cpapp 文件 0x0fee2b0..0x0ffa010（页 0xfe/0xff），步长 8（2384/2417 条）。
- 目标不是代码：cpapp 该块是 8 字节记录数组，字段分布：<小整数 v0/v1> 995/960，
  <镜像内指针> v0 591 / v1 623（其中 478+527 为奇数＝Thumb 函数指针，如 0x74319c
  → `push {r7,lr}; mov r7,sp; sub sp,#8; bl #0x742daa`，是真实函数）。
- 尺寸表地址在这 2418 条 ptr 与整个 0xbd68 字节目标块中命中 **0**。
- 判定：这是"项/回调描述符表"（{函数指针或数值, 标识}），**不是尺寸表的写入者或写描述符**。

## 5. 下一步（给 emu-core / team-lead）

1. `emu_core.py:196` 在 `--stub pages` 时 `mem_map(0x03E42000)`，若同时给 `--mmio`
   （已映射 0x03E00000..0x03E80000）直接 `UC_ERR_MAP`；二者需互斥或先判覆盖。
2. 0x03E42001 触发页应是 0x03E40000+0x3000（0x3e42001 不在 0x3e40000 单页内）。
3. 桩页填 0 会让 PC 漂进空页并被当指令执行（400k 条 `strdge`）—— 需要在桩页上禁取指或
   记住"PC 进入桩区即停机"，否则"未收敛"会被误读成"跑通"。
4. 真正需要到达的锚点：Thumb 应用层入口 + `0x499438`（A7CR screen-6 handler）。到达后
   `watch.py --reach 0x499438 --min-instrs …` 才会给出 `REACHED_NO_WRITE` 或 `WRITES`。

## 5.5 T 位 / 假跑判定（team-lead + audit4 强制）

- 台账字段（**务必区分两个 T 概念**）：
  `status.t_ever_thumb`＝**整轮**是否执行过 Thumb 指令（判定用），
  `status.t_at_stop`＝**停机/报错那一刻**的 T 位（现场描述用），
  两者不可互相推断：本轮 `t_ever_thumb=True` 而 `t_at_stop=0` 是正常的。
  `status.t_switches`（CPSR.T 变化次数）、
  `status.mode_mismatch`（`MODE_MISMATCH_FETCH` 事件：ARM 取指落在已知 Thumb 代码上）、
  `status.real_writes / status.phantom_writes`、
  `status.false_reach`（地址命中但 T 不符）、`status.zero_fetch_n / zero_fetch_pcs`
  （抽样取指处 8 字节全 0 的次数与 PC）、`engine_extra.trace_tail`（尾部轨迹）。
- 判定规则（`watch.py` 的 `Ledger.state()`）：
  1) 有写 → `WRITES`（写后崩也不丢证据）；
  2) `zero_fetch_n > 0` → **不得** `REACHED_NO_WRITE`（有 exit_reason 判 `ABORTED`，否则 `UNREACHED`），
     reason 明写 "fake progress, 0 writes is NOT evidence"；
  3) 从未执行过 Thumb（`t_ever_thumb=False`）→ 到锚点/跑够条数也**最多** `UNREACHED`
     （除非显式 `--allow-arm-only`）；
  4) 锚点还需 **PC 命中 + T 位相符**：`0x499438` 是 Thumb，命中但 `T=0` 记 `FALSE_REACH`，
     不算到达（ARM 解出来是 `svcge` 之类垃圾）；
  5) 到了锚点且 `t_ever_thumb=True` 才允许 `REACHED_NO_WRITE`；
  6) **`MODE_MISMATCH_FETCH`**：取指 PC 命中"已知 Thumb 入口/区域"（默认 `0x499438`、
     `0x61E000..0x61F000`，`--thumb-entry/--thumb-region` 可扩）而 `T==0` → 直接判假执行，
     状态压到 `UNREACHED`。不用"解码是否成功"做判据（ARM 下 `vqadd` 合法，骗得过）。
  7) **写分 real/phantom**：`t_ever_thumb=False` 期间的写一律 `phantom=true`，`summary.total_writes`
     只数 real，phantom 另列 `phantom_by_pc`；有 phantom 无 real 时状态**不是** `WRITES`。

- 实测（护栏生效）：`--entry 0x0061A0B8 --limit 300000` → 状态 `UNREACHED`，reason 为
  `MODE_MISMATCH_FETCH: ... at 0x61ef18, 0x61ef1c, 0x61ef20`。
  **注**：这组 PC 后经 emu-core/audit4 复核是**真 ARM memset**，属误报——因为当时默认还带整页
  白名单 `0x61E000..0x61F000`。现已把默认白名单收紧为"函数入口"（0x499438、0x61E002），
  区间需用 `--thumb-region` 显式指定（只对确认纯净的 Thumb 小区段用）。
- 实测（本轮，重要发现）：
  * `--entry 0x0061A0B8`（desc[0]）/ `--entry 0x0060D53C`（core0）各跑 36,246 / 36,204 条后停在
    **PC=0x61EFA0，`WRITE_UNMAPPED @ 0x01248000`**；该地址正好是**镜像末端**（VA 0x12474A0 页对齐），
    即 cpapp 的 `.bss` 从 0x1248000 起——原始 .bin 不含它，必须补映射（已把 builtin 的 RAM 起点改为
    `align_up(BASE+len)`＝0x1248000；补映射后可在 0x61EF68..0x61EFAC 空转 30 万条）。
  * 该 4KB 页**混 ISA**：`0x61E002` 起是成形 Thumb2（`movw r3,#0x65c4`+`movt r3,#0x11f` 命中 29 处），
    `0x61EF18` 起是 ARM memset（见上）。`0x61EFA8` 只是 memset 的 `strd` 内部地址，别拿它单独反汇编
    判"Thumb 成形"（按 2 字节解会得到垃圾对）。两路运行停在 0x61EFA0 时 `t_ever_thumb=False`、
    `t_switches=0`，**但这是 memset 的 ARM `strd` 正常执行**（`strdge` 的 'ge' 是条件码），
    不是"拿 ARM 跑 Thumb"；上一版的这条判断已作废。
  * 直接 `--entry 0x0061E001`（Thumb 进入）：`t_ever_thumb=True`，9 条后 `read_unmapped @ 0x0
    pc=0x61e014`（`ldrsb.w r0,[sl]`，sl/r9 未按调用约定初始化）→ 需要调用上下文，不是入口问题。
  → 结论：这两条起跑点在 memset 阶段是**正常 ARM 执行**；真正拦路的是 `.bss` 未映射（0x1248000）
    与后续 `WFE` 伪错，不是 T 位。
- 待命命令：`python watch.py --engine emu-core --reach 0x499438 --min-instrs 200000`（进 Thumb 后先出
  `REACHED_NO_WRITE` 基线，出现 `WRITES` 即抓到写入者）。

## 5.8 本轮实测：第一次抓到窗口写（全为 memset 零写）

`python watch.py --engine emu-core --stub pages,cp15pair --entry 0x0061A0B8 --layer all --limit 4000000 --reach 0x499438`
→ `instrs=1,398,831`，`t_switches=10`、`t_ever_thumb=True`，末停 `PC=0x613F5C UC_ERR_INSN_INVALID (0x00005ee3)`。

- `phantom=263,168` 次 4B 写（含三个窗），**全部 value=0**，PC 全在 `0x61EF6C..0x61EFAC` 的 memset 循环；
- `size_table_hits`：`base / base+0x50 / guard_lo / wh / guard_hi` **各 1 次，全 0，全 phantom** →
  **尺寸表区被 memset 清零，未被构造**（与 team-lead 的"1024 次写全 0"一致，本处是三层窗合计 263,168）；
- 快照 before==after 亦为 True（原值本就是 0）。
- 结论口径："0 写" → 改称"**被 memset 清零、未见非 0 写**"；`WRITES` 只认 **nonzero_real**。

另：audit4 指出的另一张**固定全局表 `0x01A51EE0`** 已独立复核成立——构造点 `0x4B7570`：
`movw r4,#0x1ee0`(0x4B7596) + `movt r4,#0x1a5`(0x4B75A0) → `str r0,[r4]`、
`str r0,[r4,#0x1c]`、`strb.w r0,[r4,#0x3c]`、`strh.w r0,[r4,#0x60]`、`strh.w r1,[r4,#0x62]`、
`str r2,[r4,#0x64]`。已加 `--layer global`（页 0x1A51000..0x1A52000），本轮该页同样只被 memset 清零。

## 5.10 0x613F5C 卡点勘验（team-lead 指定的一轮，之后收口）

`UC_ERR_INSN_INVALID (0x00005ee3 @ pc=0x00613f5c)`，现场（`watch.py` 的 `probe_invalid` 自动记录）：

| 项 | 值 |
|---|---|
| pc | 0x613F5C（`t_at_stop=0`＝该处 ARM；`t_ever_thumb=True` 只是**整轮**标志，不代表该指令的 T） |
| 前后 8 B | `00 00 5e e3 1c 00 00 0a` |
| 4 字节小端字 | **0xE35E0000**（不是 0x00005EE3） |
| Thumb 解码 | `movs r0,r0` / `b #0x61461e` / `movs r4,r3` |
| ARM 解码 | `cmp lr,#0` / `beq #0x613fd8` |
| 边界判定 | 从 0x613F5A / 0x613F58 起正常解，0x613F5C **是**指令起点 → 不是"落在指令中间" |

- **现象（三方独立复现一致）**：
  · 前一条 `0x613F58` 字节 `02 f0 20 e3` = **ARM `WFE`（0xE320F002）**（capstone 亦解为 `wfe`）；
  · emu-core 最小复现：`WFE ; CMP lr,#0` 从 0x1000 起跑 → `INSN_INVALID @0x1004`；单独从第二条起跑正常；
  · audit4 决胜测试：ARM 模式**直接**从 0x613F5C 起跑正常（落 0x613F60 `beq #0x613fd8`），
    从 0x613F58 顺序进入则报 `INSN_INVALID`（T 全程 0）。
  → 同一指令"直接进入 OK、顺序进入报错"，**只与"前一条是否为 WFE"相关**。
- **成因**：**Unicorn 2.1.4 的状态依赖（WFE 之后的取指/译码伪错）**。
  已排除的候选：①非 4 字节对齐（直接进入同样对齐，却不报错）；②T 位/模式错配（T 全程 0）；
  ③Thumb2 指令中间（0x613F5C 是合法 ARM 指令起点，`cmp lr,#0`）。
  `0x00005EE3` 只是把 `5e e3` 按**大端**读成 0x5EE3 的打印产物，不能当作"取指址 = PC+2"的证据。
  故本文件前版"ARM 非对齐取指"作废（我曾据此误判，已撤回）。
- **报错瞬间的原始量**：`CPSR=0x200000DF` → **T=0（ARM 模式）**；`prev_pc=0x613F58, prev_T=0`；
  ring 全为 ARM（`0x614034→0x614038→0x61403C→0x613F58`）；`r0=0xFF, r3=0, lr=0x01A9C834, sp=0x1BA5FA0`。
  而非法值 `0x00005EE3` 的两个半字（`0x5EE3`,`0x0000`）实际在 **0x613F5E**（=PC+2）——
  ARM 取指要求 4 字节对齐，+2 即非法 → 现象是**"ARM 模式下取指地址非 word 对齐"**。

判定（按 team-lead 的二分法 + audit4 隔离复现）：
- **不是"跳进指令中间"**（边界成立），也**不确认是 Unicorn 解码缺口**：Unicorn 上报的 `0x00005ee3`
  与该 PC 处的 4 字节字 `0xE35E0000` 不符（等于把 +2 的半字拼进来），audit4 在隔离环境
  （`UC_MODE_THUMB`、只映射该段）从 0x613F5C/0x613F5E 起跑**均不报错**，且落点 0x613FD8 与
  ARM 解码一致 → 更像**对齐/IT 块或 PC 语义差 2B**，不是指令不支持。
- 结论：**Unicorn WFE 伪错**（前一条是 `WFE`）。`t_at_stop=0` 只是"停机处 T=0"，与"整轮进过 Thumb"
  （`t_ever_thumb=True`）不矛盾，两者已分成两个字段，避免被误读成"T 位错了"。
- 因此**不加 skip 桩、不改路径**；引擎侧若要过这一点，正确做法是把 `WFE` 当 NOP 跳过
  （emu_core 的 hint 桩），而不是把中断点标成"跑飞"。留作已知边界，收口。

另（emu-core 全量台账）：放开写条数上限后，`0x01A51EE0+0x40..+0x130` 共 **89 条写、其中 85 条非零**，
89 个 PC 全在构造函数体 `0x4B75D2..0x4B77xx`（`+0x88←0x1000 @pc 0x4B761A`、`+0x98←0x0F00 @pc 0x4B7636`）。
我这边看到的"表区 72 次全 0、pc 0x61EF90"是 memset 另一条路径扫过——两者并存、都对。
`WATCH.md` 的口径按"**写入者 PC 段**"分组阅读：`0x61EF18..0x61F034` = memset（清零），
`0x4B75D2..0x4B77xx` = 构造（非零），不按地址区间混计。

另按 audit4 要求，`phantom` 判定追加一条：**写 PC 落在 `0x61EF18..0x61F034`（memset 本体）一律 phantom**，
不进 `WRITES` 判定 —— 因为该 memset 的 `dst 0x1209418 + len 0x97B744 = 0x1B84B5C`
**同时覆盖 0x1915B30 与 0x1A51EE0**，其零写永远是"被清零"，不构成构造证据。

## 5.9 已知阻塞（外部）

- `emu_core.py:370` 目前 `self.prev_cpsr = cpsr` 会抛 `UnboundLocalError`（`cpsr` 只在部分分支赋值），
  导致 `--engine emu-core` 任何运行在建核阶段/首条指令即失败；`watch.py` 会打印
  `[warn] emu_core 引擎失败(...); 退回 builtin` 并继续用 builtin，不会静默假跑。
  `ledger_e2e.json` 为修复前样本；修复后重跑：
  `python watch.py --engine emu-core --stub pages,cp15pair --limit 400000 --reach 0x499438`。

## 6. 复现

```
python watch.py --selftest
python watch.py --engine builtin --limit 200000
python watch.py --engine emu-core --stub pages,cp15pair --limit 400000 --reach 0x499438
python watch.py --engine builtin --entry 0x0061A0B8 --stack 0x00109EC8   # 新起跑点（desc[0]）
python scan_writes.py
python avcam_handles.py
```
