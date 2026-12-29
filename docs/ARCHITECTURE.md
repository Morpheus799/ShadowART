# ShadowART 被动透明影子页架构文档

> [!NOTE]
> 本文档记录 ShadowART（ARM64 Android 15 GKI 6.6 与 Android 16 GKI 6.12）被动透明 Execute-Only 影子页内核模块的架构设计、安全边界核实与验证摘要。文档内容与当前源码 [shadowart.c](../kernel/shadowart.c) 一致。

## 1. 目标与范围界定

### 1.1 问题背景

* **主动注册式方案的兼容性约束**：依赖修改上层 Hook 框架源码并替换 `LSPlant` 的 `inline_hooker` 回调向内核主动注册地址的方案，无法直接兼容未修改的预编译 LSPosed、Dobby、Frida Gum 或 ShadowHook。
* **预编译用户态 Hook 引擎对 `libart.so` 的修改**：以静态链接 Dobby 为例，LSPosed 在 `postAppSpecialize` 阶段通过 `mprotect(RWX)` 覆写 `libart.so` 代码页的函数入口，产生字节修改、`/proc/self/maps` VMA 拆分以及 `/proc/self/smaps` 中 `Private_Dirty` 与 `Anonymous` 写时复制（COW）计数增长。

### 1.2 设计目标

在不修改预编译 LSPosed 及其他用户态 inline hook 引擎二进制的前提下，通过内核模块对受保护动态库（默认 `libart.so`）建立同虚拟地址双物理页视图：

1. **被动拦截写入**：拦截受保护动态库可执行 VMA 上的 `mprotect` 系统调用，不调用 `do_mprotect_pkey`，避免 `/proc/self/maps` VMA 拆分与内核 COW 导致的 `Private_Dirty` 增长。
2. **执行与读取分离**：在同一虚拟地址（VA）下，EL0 指令取指以 Execute-Only 权限直接执行 `shadow_page`（存放 Hook 跳转桩）；EL0 数据读取、同进程 `process_vm_readv`、`/proc/self/mem`、`ptrace`、系统调用内核态代读（如 `pipe()+write()`、`writev`、`sendto`、`sendmsg`）及非豁免跨进程读取均返回 `orig_page`（原厂文件页）或运行期写入后的进程私有读回副本 `orig_cow_page`。
3. **内核内存生命周期安全**：覆盖 `fork()`、`munmap`/`dlclose`、`madvise`、页回收/迁移、进程正常退出、`SIGKILL` 强杀以及 `rmmod` 卸载路径，保证不破坏 Linux 6.6 与 6.12 的 `mm` 与 `rmap` 不变量。

> [!IMPORTANT]
> **范围边界**：本模块针对 `libart.so` 等受保护动态库代码页（`.text` 段）的字节校验、映射布局与写入探测。本模块不隐藏用户态匿名跳板 VMA，不隐藏 `LSPlant` 对 ART 堆内 `ArtMethod` 结构体、`InMemoryDexClassLoader` 与 Java 调用栈的改动，也不消除软件缺页指令模拟带来的单次访存耗时差异。

---

## 2. 核心硬件与内核机制（ARM64 GKI 6.6 / 6.12）

### 2.1 同址双视图的必要性

若将原厂 `libart.so` 与修改后的 `libart.so` 分别映射到两个不同虚拟地址 `A` 与 `B`，存在三项固有缺陷：

1. 目标应用可经由 `JNIEnv->functions`、`LR` 返回地址或线程 TLS（`TPIDR_EL0` 指向的 `art::Thread`）定位真实执行地址 `B` 并读取校验。
2. 对比 `/proc/self/maps`、`soinfo` 与 `dladdr` 地址会暴露 `A != B`。
3. `libart.so` 在 Zygote 初始化后，内部绝对地址已引用至进程堆、`ArtMethod`、TLS 及其他动态库的 GOT/PLT，运行时无法整体重定位。

因此必须保持虚拟地址（VA）不变，通过 ARM64 Stage-1 PTE 权限位在同一 VA 上分离指令取指与数据读取。

### 2.2 ARM64 Stage-1 PTE 权限组合

ARMv8/v9 Stage-1 页表将数据读写权限（`AP[2:1]`，对应 Linux 宏 `PTE_USER` 与 `PTE_RDONLY`）与非特权级取指权限（`PTE_UXN`）解耦。在 ARM64 硬件上，内核头文件 `arch/arm64/include/asm/pgtable-prot.h` 中的 `_PAGE_EXECONLY` 组合（`PTE_USER=0, PTE_RDONLY=1, PTE_UXN=0, PTE_PXN=1`）在 `EPAN=0` 与 `EPAN=1` 条件下均可使 EL0 取指正常执行且使 EL0 数据读写触发 Level 3 权限缺页（`ESR = 0x9200000f`）。经核对 Linux 6.12 `arch/arm64/include/asm/pgtable-prot.h`，`patch_pte`、`exec_pte` 与 `noexec_pte` 对应的权限位索引（`PTE_PI_IDX_0..3`）同时匹配 ARMv8.9 Permission Indirection Extension（`PIE_E0` 与 `PIE_E1`）编码。

| 托管状态 | `PTE_USER` | `PTE_RDONLY` | `PTE_WRITE` | `PTE_UXN` | `PTE_PXN` | EL0 指令取指 | EL0 数据读 | EL0 数据写 | 对应物理页 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- | :--- | :--- |
| **`STATE_SHADOW_EXEC`（常态）** | `0` | `1` | `0` | `0` | `1` | 直接执行（0 缺页） | L3 权限缺页 | L3 权限缺页 | `shadow_page` |
| **`noexec_pte`（虚拟去除 `PROT_EXEC`）** | `0` | `1` | `0` | `1` | `1` | 取指缺页（派发 `SIGSEGV`） | L3 权限缺页 | L3 权限缺页 | `shadow_page` |
| **`STATE_PATCHING`（初始化写入窗口）** | `1` | `0` | `1` | `0` | `1` | 直接执行 | 直接读取 | 直接写入（无 COW） | `shadow_page` |
| **还原态（`orig_pte`）** | `1` | `1` | `0` | `0` | `1` | 直接执行 | 直接读取 | 触发写保护 | `orig_page` |

### 2.3 GKI 6.6 与 6.12 关键内核接口设计

1. **零 `.rodata` 写入挂载点（适配 EL2 `pKVM` 与 `pkvm_mkp`）**：在开启 EL2 `pKVM` 与 `pkvm_mkp` 的真机上，EL2 在 Stage-2 页表对内核 `.rodata` 施加只读保护，通过 `vmap` 写入 `.rodata` 会触发 Stage-2 权限故障并导致设备重启。ShadowART 全部挂载点均建立在内核可写内存上的官方接口：
   * **缺页拦截**：通过 `cpuhp_setup_state()` 在每个在线 CPU 上调用 `perf_event_create_kernel_counter()` 注册 `PERF_COUNT_SW_PAGE_FAULTS`（`sample_period = 1`、`exclude_kernel = 0`、`exclude_hv = 1`），回调内重置 `event->hw.interrupts = 0` 防止采样限流。EL0 缺页地址命中 `STATE_SHADOW_EXEC` 影子页时，回调经 `task_work_add(..., TWA_SIGNAL)` 延后至 `shadow_fault_task_work()` 执行加载、存储或缓存维护指令模拟，并在必要时调用 `dequeue_signal()` 撤销内核入队的 `SIGSEGV`；EL1 缺页命中 `STATE_SHADOW_EXEC` 影子页时，进入 EL1 `LDTR*` 模拟与 `fixup_exception()` 防护路径。
   * **系统调用拦截**：通过 `tracepoint_probe_register()` 注册 `__tracepoint_sys_enter` 与 `__tracepoint_sys_exit` 回调。在 `sys_enter` 阶段，模块对命中条件的系统调用（`mprotect`、`clone`、`clone3`、`process_vm_readv`、`ptrace`，以及地址与进程影子页包络区间 `[exec_min_va, exec_max_va)` 重叠的 `write`、`pwrite64`、`writev`、`pwritev`、`pwritev2`、`sendto`、`sendmsg`）将 `regs->syscallno` 置为 `-1`，经 `task_work_add(..., TWA_SIGNAL)` 延后至可睡眠的 `shadow_syscall_task_work()` 执行。`arch/arm64/kernel/ptrace.c` 中 `secure_computing()` 先于 `trace_sys_enter()` 执行，Android 应用的 seccomp 策略不受影响。
   * **`/proc/<pid>/mem` 拦截**：在 `sys_exit` 阶段检查 `openat` 与 `openat2` 返回的文件描述符对应的堆上 `struct file->f_op` 是否等于 `proc_mem_operations`，匹配时在获取 `try_module_get(THIS_MODULE)` 后将堆对象的 `f->f_op` 替换为模块 `.data` 段的 `shadow_proc_mem_fops`，并在 `shadow_proc_mem_release()` 释放模块引用计数。
2. **只读符号解析与 kCFI 包装**：模块在初始化阶段以只读方式读取 `sys_call_table` 与 `proc_mem_operations` 中的原厂函数指针，并通过 `kallsyms_lookup_name()` 解析 `security_file_mprotect`、`force_sig_fault`、`task_work_add`、`dequeue_signal` 与 `fixup_exception`。全部非取地址内核函数指针均通过 `noinline __nocfi` 包装调用，满足 `CONFIG_CFI_CLANG=y`（及 GKI 6.12 的 `CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y`）校验要求。
3. **未导出符号规避与 6.12 物理地址位兼容**：GKI 内核中 `set_pte_at()` 与 `flush_tlb_page()` 依赖未导出符号，模块改用导出符号 `caches_clean_inval_pou()`、底层 `__set_pte()` 与内联 `__tlbi(vale1is)` / `__tlbi_user(vale1is)` 实现 Break Before Make（BBM）页表更新。针对 Linux 6.12 ARM64 移除 `PTE_ADDR_MASK` 的变化，模块通过 `shadow_pte_replace_phys()` 在 6.6 上使用 `PTE_ADDR_MASK`，在 6.12 上使用 `PTE_ADDR_LOW` 与 `PTE_ADDR_HIGH`/`PTE_MAYBE_SHARED` 替换物理页地址并保留共享属性位。
4. **`PTE_CONT` 连续映射解除**：持有 `ptl` 时调用内核导出的 `contpte_try_unfold()` 完成整组 `CONT_PTES`（4KB 页为 16 个 PTE / 64KB，16KB 页为 128 个 PTE / 2MB）的安全解除，并在无 `set_ptes` 宏的内核上回退至显式 BBM 循环。
5. **FPSIMD 与 SVE 状态同步**：完成可睡眠内存读取后调用导出符号 `kernel_neon_begin()` 与 `kernel_neon_end()` 更新 `current->thread.uw.fpsimd_state`（启用 `CONFIG_ARM64_SVE` 且 `fp_type == FP_STATE_SVE` 时同步更新 `current->thread.sve_state` 并清零高比特位），设置 `TIF_FOREIGN_FPSTATE` 由内核在返回 EL0 时恢复硬件寄存器。
6. **Linux 6.6 与 6.12 条件编译适配**：按 `LINUX_VERSION_CODE` 区分 3 项内核接口差异：`dequeue_signal()` 在 6.11 及以上版本使用 3 参数签名；`cpus_have_const_cap(ARM64_HAS_EPAN)` 在 6.12 及以上版本替换为 `cpus_have_final_cap(ARM64_HAS_EPAN)`；`MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver)` 仅在 6.12 以下版本保留（`android16-6.12` 中 `kernel_write` 以 `EXPORT_SYMBOL(kernel_write)` 导出）。
7. **内存生命周期管理**：使用导出接口 `mmu_notifier`（`alloc_notifier`、`free_notifier`、`release`、`invalidate_range_start`）与独立工作队列 `shadowart_wq` 接管进程退出、`SIGKILL`、`munmap`、`dlclose`、`madvise` 与页回收。

---

## 3. 架构设计与模块实现

### 3.1 核心工作流程

```mermaid
flowchart TD
    A["用户态 Hook 引擎在初始化阶段调用 mprotect(PROT_WRITE)"] --> B["shadow_sys_mprotect 命中受保护 .so 可执行 VMA"]
    B --> C["检测 PTE_CONT 并调用 contpte_try_unfold 解除连续映射"]
    C --> D["固定 orig_page 并分配 shadow_page, 递增 patch_refcnt, 切换 PTE 为 STATE_PATCHING"]
    D --> E["Hook 引擎写入跳转桩并调用 mprotect(PROT_READ | PROT_EXEC)"]
    E --> F["patch_refcnt 归零时执行 rewrite_literal_jump_stubs 与 I-Cache 刷新"]
    F --> G{"shadow_page 与 orig_cow_page 是否均与 orig_page 一致"}
    G -->|"一致 (如卸载 Hook 后)"| H["PATCH_CLEAN_REVERT: 还原 orig_pte 并释放条目"]
    G -->|"存在修改"| I["PATCH_SEAL: 切换 PTE 为 Execute-Only (STATE_SHADOW_EXEC), 更新 VA 包络区间"]
    I --> J["目标进程首次 mmap /data/app/ 路径文件"]
    J --> K["shadow_mmap_lockdown_fd 将进程切换为 STAGE_LOCKED"]
    K --> L{"运行阶段访问类型"}
    L -->|"EL0 取指执行"| M["直接执行 shadow_page (0 缺页; virt_prot 无 PROT_EXEC 时派发 SIGSEGV)"]
    L -->|"EL0 数据读 (标量/NEON/SVE/跨页/同页 gadget)"| N["shadow_fault_task_work 模拟 Load 返回 orig_cow_page 或 orig_page"]
    L -->|"EL1 代读 (write/writev/sendto/sendmsg/LDTR*)"| E1["按包络区间透明清洗输出 orig_cow_page 或 orig_page; 其他系统调用模拟 LDTR* 或 fixup_exception"]
    L -->|"主进程 mprotect(PROT_WRITE) / Store / /proc/self/mem 写"| O{"policy_mode 模式选择"}
    O -->|"0: 策略 A (静默丢弃)"| O1["校验 SELinux FILE__EXECMOD; 仅写入 orig_cow_page 返回成功且读回一致, shadow_page 保持不变"]
    O -->|"1: 策略 B (双写隔离)"| O2["校验 SELinux FILE__EXECMOD; 同步双写 orig_cow_page 与 shadow_page 并刷新 I-Cache"]
    L -->|"fork() 子进程 mprotect"| P["passthrough 标记生效, 直接调用原厂 orig_sys_mprotect"]
    L -->|"跨进程读 (pvm/proc_mem/ptrace)"| Q["本进程与非 root 返回 orig_cow_page 或 orig_page; 外部 uid==0 按配置返回 shadow_page"]
```

### 3.2 托管页与进程状态机

```mermaid
stateDiagram-v2
    [*] --> Clean: 目标 .so 加载 (orig_pte, r-xp)
    Clean --> Patching: STAGE_INIT 收到 mprotect(PROT_WRITE) (patch_refcnt=1)
    Patching --> Patching: 嵌套或并发 mprotect(PROT_WRITE) (patch_refcnt++)
    Patching --> ShadowExec: mprotect(RX) 且 patch_refcnt 归零且字节有修改
    Patching --> Clean: mprotect(RX) 且 patch_refcnt 归零且字节与 orig_page 一致
    ShadowExec --> ShadowExec: EL0 取指 (0 缺页) / EL0 与 EL1 读返回 orig_page
    ShadowExec --> Patching: STAGE_INIT 收到新的 mprotect(PROT_WRITE)
    ShadowExec --> LockedShadowExec: 首次 mmap /data/app/ 或 root 写入 lock_pid
    LockedShadowExec --> LockedShadowExec: 策略 A 仅写 orig_cow_page / 策略 B 双写 orig_cow_page 与 shadow_page
    LockedShadowExec --> ShadowExec: root 写入 -pid 手动解锁
    ShadowExec --> [*]: mmu_notifier release 或 invalidate_range_start 还原 orig_pte
    LockedShadowExec --> [*]: mmu_notifier release 或 invalidate_range_start 还原 orig_pte
```

### 3.3 关键子模块与优化细节

1. **零执行缺页跳转桩改写（`rewrite_literal_jump_stubs`）**：
   * 在 `shadow_close_patch_page()` 封页前，内核扫描 `shadow_page` 中与 `orig_page` 存在差异且匹配 `LDR Xt, #(4*k); BR Xt; [NOP...]; .quad <target_va>`（`2 <= k <= 8`，涵盖 16 字节与 Android 15 LSPosed 24 字节桩）的跳转桩：目标地址为 48 位时改写为 16 字节 `MOVZ Xt; MOVK Xt, LSL #16; MOVK Xt, LSL #32; BR Xt`（尾部补 `NOP`）；目标地址超过 48 位且桩长不小于 20 字节时改写为 20 字节 64 位立即数序列。改写后执行已 Hook 函数产生的数据读缺页次数为 `0`。
   * 对 `mprotect(RX)` 之后发生的 `DC CVAU` / `IC IVAU`（编码前缀 `0xd50b7000`），`shadow_fault_task_work()` 在内核态对 `shadow_page` 执行 `caches_clean_inval_pou()`、推进 `regs->pc += 4` 并撤销 `SIGSEGV`。
2. **ARM64 加载与存储指令模拟器（标量 + NEON/FPSIMD + SVE + 跨页）**：
   * 加载支持标量 `LDR`/`LDRB`/`LDRH`/`LDRSB`/`LDRSH`/`LDRSW`（立即数、非缩放 `LDUR`、前后变址、寄存器偏移、PC 相对字面量）、`LDP`/`LDNP`、`LDAR*`/`LDAPR*`，以及 NEON/FPSIMD `LDR`/`LDUR`（`B`/`H`/`S`/`D`/`Q`）、`LDP`/`LDNP`、`LD1`（1 至 4 寄存器及单通道）、`LD2`/`LD3`/`LD4`、`LD1R`。
   * 存储支持标量 `STR`/`STRB`/`STRH`、`STP`/`STNP`、`STLR*`、ARMv8.1 LSE 原子 `CAS`/`CASA`/`CASL`/`CASAL`，以及 NEON/FPSIMD `STR`/`STUR`、`STP`/`STNP`、`ST1`/`ST2`/`ST3`/`ST4`。
   * 跨页非对齐访问（`read_bytes_from_mm()` 与 `write_bytes_to_mm()`）按 `PAGE_SIZE` 切分最多 64 字节范围，兼容影子页与相邻影子页及普通页的边界跨越。
3. **三层 EL1 内核态代读防护**：
   * 当用户态应用通过 `pipe()+write()` 等系统调用令内核以 EL1 `LDTR*` 访问 Execute-Only 页时，由于 VMA 具备 `VM_READ` 而硬件页表项 `PTE_USER=0`，原厂 `handle_mm_fault()` 返回 `0` 而不置位 `PTE_USER`，会引发内核态无限缺页循环。
   * **第一层（零开销快速过滤 + 透明清洗）**：每个 `shadow_mm_ctx` 维护原子包络区间 `[exec_min_va, exec_max_va)`。`shadow_tp_sys_enter()` 对 `write`、`pwrite64`、`writev`、`pwritev`、`pwritev2`、`sendto`、`sendmsg` 执行 O(1) 区间重叠判断，不重叠时零开销放行；重叠且命中 `STATE_SHADOW_EXEC` 页时延后至 `shadow_syscall_task_work()`，从 `orig_cow_page` 或 `orig_page` 组装内核中转缓冲后经 `kernel_write()` 或 `kernel_sendmsg()` 完成写出。
   * **第二层（EL1 `LDTR*` 直接模拟）**：开启 `.exclude_kernel = 0` 后，对其他任意未拦截系统调用触发的 EL1 缺页，`shadow_handle_el1_fault()` 解码 `regs->pc` 处指令，仅对 ARM64 `LDTR*` 读指令（跳过 `STTR*` 写指令避免二次 `fixup_exception` 崩溃）校验实时 `VM_READ` VMA 后，从 `orig_cow_page`/`orig_page` 模拟加载至目标寄存器并推进 `regs->pc += 4`。
   * **第三层（安全异常回退）**：当 `LDTR*` 命中虚拟 `PROT_NONE` 或未映射跨页边界时，调用 `shadow_call_fixup_exception(regs)` 使该次 `copy_from_user()` 返回 `-EFAULT` 并记录计数，阻止任何路径进入死循环。
4. **页内自读收紧与锁规则**：
   * 全部进程内 EL0 读取（含同页 `LDR` gadget）默认返回 `orig_cow_page` 或 `orig_page`；仅当指令位于同页且严格匹配未改写 16 字节 `LDR Xt, #8; BR Xt` 跳转桩时返回 `shadow_page`。
   * 热路径查找使用 256 桶 RCU 无锁哈希表（`g_mm_htable`）与不可变 RCU 规则快照（`g_uid_tbl`）。锁顺序严格禁止 `ctx->lock` 与页表锁 `ptl` 嵌套，全部可睡眠调用位于自旋锁与 `kernel_neon_begin()`/`kernel_neon_end()` 之外。
5. **`fork()` 子进程隔离与直通**：
   * 在 `shadow_sys_clone()` 与 `shadow_sys_clone3()` 中（`!(clone_flags & CLONE_VM)`），父进程存在活跃 `shadow_mm_ctx` 时，调用原厂 `clone` 前短暂还原 `orig_pte`，子进程创建后为子进程 `mm` 标记 `passthrough = 1`，随后恢复父进程影子页权限；`shadow_sys_mprotect()` 同时检查 `real_parent->mm` 以消除窗口竞态。
6. **运行期写入策略（策略 A 静默丢弃与策略 B 双写隔离）**：
   * 进入 `STAGE_LOCKED` 后，策略 A（`policy_mode=0`）与策略 B（`policy_mode=1`）均保持硬件 PTE 为 `exec_pte` 或 `noexec_pte`，永不切回 `patch_pte`，并在修改权限前通过浅拷贝 `fake_vma` 调用内核 `security_file_mprotect()` 执行真实 SELinux `FILE__EXECMOD` 校验（移除 `PROT_EXEC` 时切至 `noexec_pte` 并在取指时经 `force_sig_fault()` 派发 `SIGSEGV`）。
   * **策略 A（静默丢弃）**：ARM64 Store 模拟与 `/proc/self/mem` 写入仅落入 `orig_cow_page`，不写入 `shadow_page` 并递增 `silent_discards`；写入调用返回成功且读回一致，同时保持 `shadow_page` 中已生效的 Hook 不被反 Hook 覆写破坏。跨 VMA 写入与 `ptrace` 写入仍返回 `-EACCES`。
   * **策略 B（双写隔离）**：ARM64 Store 模拟与 `/proc/self/mem` 写入同步写入 `orig_cow_page` 与 `shadow_page` 并刷新 `shadow_page` 指令缓存，允许运行期原生插件写入并执行新代码。

### 3.4 运行时参数与热切换接口

模块在 `/sys/module/shadowart/parameters/` 下提供实时读写接口：

| 接口文件 | 权限 | 取值与格式 | 行为说明 |
| :--- | :---: | :--- | :--- |
| `enabled` | `0644` | `0` / `1` | 全局总开关。设为 `0` 时，新启动进程直通原厂路径 |
| `default_enabled` | `0644` | `0` / `1` | 未配置独立规则应用的默认行为：`0` 关闭（白名单模式），`1` 默认按 `policy_mode` 保护 |
| `policy_mode` | `0644` | `0` / `1` | 默认运行期写入策略：`0` 策略 A（静默丢弃），`1` 策略 B（双写隔离）。每进程初始化时快照自身 `ctx->policy_mode` |
| `uid_rules` | `0644` | `<uid>:<0\|1\|2>`、`<uid>:-`、`clear` | 按精确进程 UID（`userId * 100000 + appId`）覆写策略（`0` 关闭、`1` 策略 A、`2` 策略 B，上限 512 条），多用户相互隔离 |
| `target_so` | `0644` | 逗号分隔 `.so` 列表（上限 255 字节） | 默认 `libart.so`，支持多个目标库名 |
| `allow_root_cross_read` | `0644` | `0` / `1` | 控制外部 `uid==0` 跨进程读是否返回 `shadow_page`（默认 `1`） |
| `lock_pid` | `0200` | `<pid>` 或 `-<pid>` | Root 专用：手动进入或解除指定进程的 `STAGE_LOCKED` 状态 |
| `status` | `0444` | `key=value` 文本 | 只读输出配置、`cfi`、`page_size`、`rule_count`、`active_mms` 及全部运行时计数器 |

修改上述参数无需重启设备，对新启动进程生效；已运行进程在 WebUI 停止并重启后按新规则初始化。

### 3.5 KernelSU 模块与双系列打包

1. **对齐 KernelSU 官方 DDK 基线与双内核系列分发**：[release.yml](../.github/workflows/release.yml) 使用与 KernelSU 相同的 `ghcr.io/ylarod/ddk-min` 官方工具链容器，分别构建 `android15-6.6`（`4k`/`16k`）与 `android16-6.12`（`4k`/`16k`，开启 `CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y`、`CONFIG_EXTENDED_MODVERSIONS=y` 及 16K `CONFIG_PAGE_BLOCK_ORDER=7`），剔除 `.BTF` 与 `.BTF.base` 节，由 [pack_module.py](../scripts/pack_module.py) 执行 ELF/ABI 校验（`android15-6.6`：`init_module=0x188`、`cleanup_module=0x5B8`；`android16-6.12`：`init_module=0x188`、`cleanup_module=0x5F8`）并分别生成 `ShadowART-<version>-android15-6.6.zip` 与 `ShadowART-<version>-android16-6.12.zip`。
2. **内核系列与页大小自动校验**：每个 ZIP 内置 `kernel.conf`（`TARGET_KMI`、`TARGET_KERNEL_SERIES`）及 `bin/shadowart_4k.ko`、`bin/shadowart_16k.ko`。[customize.sh](../module/customize.sh) 与 [shadowart-ctl.sh](../module/shadowart-ctl.sh) 校验 `uname -r` 主次版本号与 `TARGET_KERNEL_SERIES` 一致，不匹配时中止安装或加载；匹配时按宿主机页大小自动选择 `4k` 或 `16k` 变体并优先调用 `ksud insmod` 加载。
3. **三页式多用户 WebUI**：`module/webroot/` 提供“概览”“作用域”“设置”三页，通过 `pm list users` 列出设备上的全部 Android 用户空间（例如主用户 `0`、工作资料或应用分身用户）并按精确 UID 独立管理作用域，内置策略 A/B 区别说明弹窗与运行日志查看/导出功能。

---

## 4. LSPosed 生命周期与 Android SELinux 权限基线

### 4.1 `LSPlant` 与 `LSPosed` 对 `libart.so` 的实际访问时机

1. **一次性修改窗口位于 `postAppSpecialize`**：LSPosed 在 `postAppSpecialize` 阶段调用 `lsplant::Init`，每进程仅执行一次 `InitNative`，期间通过 `DobbyHook` 安装全部 `libart.so` 内部 Hook。
2. **运行时 Java 层 Hook 不读写 `libart.so` 代码页**：`lsplant::Hook`、`lsplant::UnHook` 与 `lsplant::Deoptimize` 仅操作 ART 堆中的 `ArtMethod`、匿名跳板页与匿名 DEX 缓冲区。
3. **符号解析不读取已加载 `libart.so` 代码页**：符号解析通过独立打开磁盘文件并以 `PROT_READ` 映射实现。
4. **阶段切换边界**：`postAppSpecialize` 执行时进程已完成降权，无法按 `uid == 0` 区分初始化逻辑；此时目标应用 `/data/app/` 下的 APK 与业务 `.so` 尚未加载，因此以首次 `mmap` `/data/app/` 路径文件作为 `STAGE_INIT -> STAGE_LOCKED` 的切换点。

### 4.2 原厂 Android 15/16 的 `mprotect` 与 SELinux 基线

基于 AOSP `security/selinux/hooks.c` 与 `system/sepolicy`（`private/app.te` 与 `private/domain.te`）：

| 普通 `untrusted_app` 操作序列（针对 `libart.so` `MAP_PRIVATE` `r-xp` 页） | `selinux_file_mprotect` 检查路径 | 原厂系统结果 |
| :--- | :--- | :--- |
| `mprotect(RWX)` -> 写入 -> 回读 -> 执行 -> `mprotect(RX)` | 原 VMA 含 `VM_EXEC`，不触发 `FILE__EXECMOD`；校验 `PROCESS__EXECMEM` | 返回 `0` 且成功 |
| `mprotect(RW)` -> 写入 -> 回读 | 不含 `PROT_EXEC`，仅校验 `FILE__READ` | 返回 `0` 且成功 |
| `mprotect(RW)` -> 写入（产生 `vma->anon_vma`）-> `mprotect(RX)` | `(prot & PROT_EXEC) && !(vma->vm_flags & VM_EXEC)` 且 `file && vma->anon_vma` 为真，触发 `FILE__EXECMOD` | 返回 `-EACCES` |

### 4.3 策略 A 与策略 B 对比

| 维度 | 策略 A（`policy_mode=0`，静默丢弃） | 策略 B（`policy_mode=1`，双写隔离） |
| :--- | :--- | :--- |
| **运行阶段读取 `libart.so`** | 返回 `orig_cow_page`（未写偏移返回 `orig_page`） | 返回 `orig_cow_page`（未写偏移返回 `orig_page`） |
| **主进程 `mprotect(RW/RWX)` 与 Store 写入** | 返回成功；仅写入 `orig_cow_page`，`shadow_page` 不变；按原厂执行 SELinux `FILE__EXECMOD` 与 `PTE_UXN` 校验 | 返回成功；同步双写 `orig_cow_page` 与 `shadow_page` 并刷新 I-Cache；按原厂执行 SELinux `FILE__EXECMOD` 与 `PTE_UXN` 校验 |
| **主进程 `/proc/self/mem` 写入** | 返回成功；仅写入 `orig_cow_page`，`shadow_page` 不变 | 返回成功；同步双写 `orig_cow_page` 与 `shadow_page` |
| **对已生效 LSPosed Hook 的保护** | 阻止反 Hook 覆写清除已生效的 LSPosed Hook，同时阻止运行期再注入新的原生 Hook | 允许运行期原生模块写入非 Hook 偏移；若直接覆写同一入口偏移则会覆盖原有 Hook |
| **`fork()` 子进程 `mprotect(RW)`** | `passthrough` 直通原厂 `orig_sys_mprotect` | `passthrough` 直通原厂 `orig_sys_mprotect` |
| **隐藏覆盖范围** | 覆盖只读校验、内存映射检查与“写入并读回”探测；写入自定义指令并调用执行时会检测到执行结果未改变 | 同时覆盖只读校验、内存映射检查与“写入、回读并执行”探测 |

---

## 5. 安全边界与对抗矩阵

| 检测维度 | 策略 A（`policy_mode=0`） | 策略 B（`policy_mode=1`） | 说明 |
| :--- | :--- | :--- | :--- |
| **`libart.so` `.text` 标量、NEON/SVE 向量与跨页校验** | 已覆盖 | 已覆盖 | EL0 加载模拟返回 `orig_page` 或 `orig_cow_page` |
| **同页内 gadget 读取 `libart.so` 跳转桩** | 已覆盖 | 已覆盖 | 同页 `LDR` gadget 读取返回 `orig_page`/`orig_cow_page` |
| **磁盘 vs 内存 `libart.so` 逐字节对比与 APEX 哈希** | 已覆盖 | 已覆盖 | 磁盘保留原厂 APEX，内存读取返回原厂字节 |
| **同进程 `/proc/self/mem`、`process_vm_readv`、`ptrace` 读取** | 已覆盖 | 已覆盖 | `sanitize_user_read_buf()` 返回原厂或读回副本字节 |
| **内核态代读（`pipe()+write()`、`writev`、`sendto`、`sendmsg`、`LDTR*`）** | 已覆盖 | 已覆盖 | 三层 EL1 读防护输出原厂或读回副本字节且不陷入死循环 |
| **`/proc/self/maps` VMA 拆分与 `smaps` `Private_Dirty`/`Anonymous`** | 已覆盖 | 已覆盖 | 被动 `mprotect` 与 `/proc/self/mem` 写入均不拆分 VMA，不触发内核 COW |
| **`fork()` 子进程内 `mprotect(RW)` 写入回读与 COW 探测** | 已覆盖 | 已覆盖 | `passthrough` 子进程直通原厂 `orig_sys_mprotect` |
| **主进程内 `mprotect(RW/RWX)` 与 `/proc/self/mem` 写入并读回探测** | 已覆盖 | 已覆盖 | 均返回成功且读回一致，且保持 Execute-Only 不暴露 `patch_pte` |
| **主进程写入自定义指令并调用执行探测** | 未覆盖（执行结果不变） | 已覆盖（非 Hook 偏移） | 策略 A 不修改 `shadow_page`；策略 B 双写 `shadow_page` 并刷新 I-Cache |
| **用户态匿名 `r-xp` 跳板 VMA 扫描** | 未覆盖（见第 7 节） | 未覆盖（见第 7 节） | 用户态匿名跳板页仍在 `/proc/self/maps` 中 |
| **ART 堆内 `ArtMethod`、`InMemoryDexClassLoader` 与 Java 调用栈** | 不在本模块范围 | 不在本模块范围 | 属于用户态 ART 运行时与框架层特征 |
| **`CNTVCT_EL0` 访存耗时侧信道** | 不在本模块范围 | 不在本模块范围 | 软件缺页指令模拟单次访存耗时高于硬件直接访存 |

---

## 6. 验证摘要

* **ARM64 GKI 6.6 与 6.12 编译与 ABI 校验**：使用 AOSP 官方 Clang 工具链（`android15-6.6` 与 `android16-6.12` 对应 DDK 环境）分别编译 `4k` 与 `16k` 变体，0 编译警告；`android16-6.12` 模块全部 106 个未定义符号均匹配 AOSP `Module.symvers`，`struct module` 重定位偏移与版本节通过 `pack_module.py` 断言。
* **QEMU ARM64 回归测试（GKI 6.6 与 GKI 6.12）**：在开启 `CONFIG_CFI_CLANG=y`（6.12 另开启 `CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y`）、`CONFIG_KASAN_HW_TAGS=y`、`CONFIG_ARM64_EPAN=y` 与 MTE 的 QEMU 8.2.9 环境中，接入真实 ARM64 `Dobby` 执行 `tests/shadowart_test.c` 全量用例（`TEST1` 至 `TEST10` 含 `TEST4b` 及 30 次 `SIGKILL` 压测），策略 A 与策略 B 全部返回 `0`（`rcA=0 rc1=0 rc2=0 rcU=0 kill_ok=30/30`），无 KASAN、kCFI、Oops、BUG 或页表泄漏记录。
* **Android 15 GKI 6.6 真机验证**：在开启 EL2 `pKVM` 与 `pkvm_mkp`、`CONFIG_CFI_CLANG=y`、`EPAN=1` 且部署官方 `zygisk_lsposed` 的 ARM64 Android 15 GKI 6.6 真机上，验证 `ksud insmod` 加载零符号缺失、24 字节字面量跳转桩自动改写、目标进程 `libart.so` `.text` 保持单段且 `Private_Dirty=0 kB`/`Anonymous=0 kB`、以及 `pipe()+write()` 内核态代读清洗正常无 EL1 死循环。Android 16 真机用户态环境尚待实机验证。

---

## 7. 后续演进方向

1. **Android 16 真机实测**：在运行 Android 16（含 GKI 6.6 升级设备与 GKI 6.12 设备）的真机上完成用户态 ART 跳转桩、多用户 `pm` 接口与 `ksud insmod` 全链路验证。
2. **用户态匿名跳板 VMA 隐藏探索**：评估追踪跳转桩目标地址匿名 VMA 并执行 Execute-Only 锁定及 Maple Tree 摘除的可行性与副作用。
3. **控制面隐蔽化**：评估将 `/sys/module/shadowart` 参数接口替换为不暴露 `sysfs` 条目的 Root 控制通道。
