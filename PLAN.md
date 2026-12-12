# GHOST — 内核级免检测 Hook 框架 · 执行计划

> 目标：让普通 app（untrusted_app 域、无 root、公开 API）**读不到自己被改过**。
> 手段：内核在数据出口处重写 + 零痕迹注入。不用 Xposed、不用 dex、不用 ptrace。
> 设备：OnePlus PLF110 / MT6989 / Android 16 / `6.1.157-android14-11-o-gc2dad16af736` / aarch64
> 状态：见文末「进度」。

---

## 0 为什么是内核

检测的本质是「app 通过内核观察自己」。用户态方案（LSPosed、Frida、自研 Zygisk + maps 净化）
都是**白名单思路**：枚举「他会怎么读」然后逐个堵 —— 而 `svc 0` 内联系统调用、`openat2`、
`pread64`、`/proc/self/task/<tid>/maps` 都是绕过口，漏一个全盘皆输。

内核方案不枚举路径，**在 syscall 返回处改数据本身**。app 无论怎么读都经过那里，且
untrusted_app 域无法构造对照组验证真假 —— 这是权限模型的根基。

---

## 1 已确认事实（2026-12-12 实测，非推测）

### 1.1 内核

| 项 | 值 |
|---|---|
| 版本 | `6.1.157-android14-11-o-gc2dad16af736` |
| 编译器 | Android clang 17.0.2，`+pgo +bolt +lto` |
| 架构 / 页大小 | aarch64 / 4096 |
| `CONFIG_MODULES` | y |
| `CONFIG_MODVERSIONS` | **y**（编译时关掉即可绕过 CRC） |
| `CONFIG_MODULE_SIG` / `_FORCE` | y / **未开** → 无签名模块可加载 |
| `CONFIG_KALLSYMS_ALL` | y，476435 个符号 |
| `CONFIG_KPROBES` / `KPROBE_EVENTS` | y / y，`kprobe_events` 可写 |
| `CONFIG_STRICT_KERNEL_RWX` / `MODULE_RWX` | y / y → 只能走 kprobe 等正规插桩点 |
| `CONFIG_DEBUG_INFO_BTF` | y，`/sys/kernel/btf/vmlinux` 5.8MB |
| `CONFIG_ARM64_BTI` | y，但 `ARM64_BTI_KERNEL` 未开 → 模块不需要 BTI landing pad |
| `arm64.nomte` | cmdline 有 → MTE 关闭 |
| `kptr_restrict` | 2 → 地址一律清零（名字仍可见） |

### 1.2 加载能力

- `tainted = 12801 = 0x3201` → bit0 专有 + bit9 WARN + **bit12 树外** + **bit13 无签名**
- `/proc/modules` 604 行，大量 `(OE)` 标记的 OPLUS 模块 → **系统本来就在跑未签名树外模块**
- 因此「insmod 未签名 .ko」不卡验证链，唯一变量是 vermagic 与 CRC

### 1.3 KSU

- `ksud 3.2.5`，`/data/adb/ksu/{bin,lib,log,profile}` 齐全
- `/proc/kallsyms` 里 `ksu_*` 符号带 `[kernelsu]` 后缀 → **KSU 是 LKM 模块**
- `/data/adb/ksu/bin/`：`ksud` `busybox` `resetprop` `bootctl` `znctl`

### 1.4 关键符号（kallsyms 实查）

| 符号 | 存在 | 说明 |
|---|---|---|
| `__arm64_sys_setresuid` / `setresgid` | ✅ | FORK-GATE 注入锚点 |
| `kthread_use_mm` | ✅ | 切入目标 mm |
| `vm_mmap` | ✅ | 向目标 mm 映射 |
| `access_process_vm` | ✅ | 跨进程读写 |
| `register_kprobe` / `unregister_kprobe` | ✅ | 插桩 |
| `kallsyms_lookup_name` | ✅（名字在，但 **5.7+ 不 EXPORT**） | 需用 kprobe 取地址技巧 |
| `task_pt_regs` | ❌（宏，非函数） | 自己按 `task_stack_page + THREAD_SIZE - sizeof(pt_regs)` 算 |

### 1.5 分区 / 刷机

- A/B：`boot_a/b` `init_boot_a/b` `vendor_boot_a/b`
- `oplusboot.verifiedbootstate=orange` → bootloader 已解锁
- 救砖：KSU 自带音量键方案 + fastboot 回刷原 boot

### 1.6 PC 环境（第 1 步要解决）

| 项 | 状态 |
|---|---|
| git | ✅ `C:\Program Files\Git\cmd\git.exe` |
| python 3.10 | ✅ |
| NDK clang 28.2 | ✅（Windows 版，不能直接编内核模块） |
| WSL / Docker / make / 交叉 gcc | ❌ 全无 |
| GitHub | ✅（唯一下载通道） |

**结论：必须在 Linux 环境里交叉编译内核模块。**

---

## 2 路线

```
P0  编译环境 + hello.ko 能 insmod          ← 当前
P1  视图层：vfs_read 改写 /proc/self/maps 输出
P2  FORK-GATE：kprobe 改 pt_regs 注入空载荷
P3  agent：ELF 自解析、JNIEnv、ArtMethod 偏移标定
P4  Java hook 引擎 + 反 JIT
P5  隐匿全量：status 数值校正、fd/task 对齐、内核视图过滤
P6  检测矩阵回归 + 微信/QQ 实跑
```

**顺序理由**：P0 是硬闸门（过不了则全废）；P1 零风险且当天见效（不改任何进程内存）；
P2 起才碰"往别人进程里放代码"，风险陡增。

---

## 3 每条不变量

任何阶段都必须守住这三条，破了就是自曝：

- **I1 地址空间不变量**：目标进程 VMA 集合与冷启动一致（无新增段、无权限变化、VmSize 自洽）
- **I2 资源不变量**：无新线程、无新 fd、无新 signal handler、`dl_iterate_phdr` 结果不变
- **I3 内核视图不变量**：普通进程读 `/proc/modules`、`/proc/kallsyms`、`dmesg`、
  `/sys/kernel/tracing/*` 拿不到本框架证据

---

## 4 进度

| 步骤 | 内容 | 状态 |
|---|---|---|
| **P0** | **模块加载 / 符号解析全通** | ✅ **完成** |
| &nbsp;&nbsp;P0-1 | 推到 GitHub，CI 编出 `.ko` | ✅ |
| &nbsp;&nbsp;P0-2 | `insmod` 成功、`dmesg` 9 个符号全 OK、`rmmod` 干净 | ✅ |
| **P1a** | kprobe 识别「目标进程正在读 /proc/self/maps」 | ✅ **完成** |
| **P1b** | 改写 maps 输出（等长替换，零副作用） | ✅ **完成** |
| **P2a** | 跨进程读：`access_process_vm` 读目标 text 段 | ✅ **完成** |
| **P2b** | 跨进程写：workqueue + `kthread_use_mm` + `vm_mmap` + 写入读回 | ✅ **完成** |
| **P2c-1** | 写穿只读代码段：`FOLL_FORCE` 改写 `r-xp` | ✅ **完成** |
| **P3** | 内核 syscall 代理：kretprobe 改返回值 | ✅ **完成** |
| **P4-1** | 定位 ART 内存区域（maps 解析，70+ 个 LinearAlloc 页） | ✅ **完成** |
| **P4-2** | 定位 ArtMethod（LinearAlloc 扫描 + entry_point 代码验证） | ✅ **完成** |
| **P4-3** | 改写 ArtMethod entry_point（mode=1 写回相同值验证） | ✅ **完成** |
| P4-4 | 解析 declaring_class / dex_method_index 找出方法名 | ⏳ 下一步 |
| P4-5 | entry_point 指向 trampoline，验证 Java 层行为改变 | ⏳ |
| P5-1 | 反 JIT 寄生巡检 | ⏳ |
| P6-1 | 内核视图过滤（modules / kallsyms / dmesg） | ⏳ |
| P6-2 | 13 项探针全绿 | ⏳ |
| P6-3 | 微信/QQ 实跑 24h | ⏳ |

### P4 实测结果（2026-12-12，微信 pid 13921）

| 阶段 | 方法 | 实测 |
|---|---|---|
| **P4-1** | `cat /proc/13921/maps` 后由模块解析 | 7538 行；找到 70+ 个 `[anon:dalvik-LinearAlloc]`（每个 2MB）；libart.so r-xp = `0x7a509a9000-0x7a5133c000`；确认 `/memfd:jit-zygote-cache (deleted)` 与 `/memfd:jit-cache (deleted)` 存在 |
| **P4-2** | 扫 LinearAlloc 找 ArtMethod | 页 `0x7a3d911000` 找到 **55 个候选**；四项验证全中：decl 是压缩引用、flags 是合法 modifier、ep 落在 libart r-xp、**ep 指向真实 ARM64 函数序言**（如 `sub sp,sp,#0x200` + `stp x29,x30,[sp,#0x1f0]`） |
| **P4-3** | 改写 entry_point（+0x18） | `[2] @0x7a3d953fc0` 原 ep = `0x0000007a50ae0d90`；mode=1 写回相同 8 字节成功；**微信 pid 未变、未崩溃** |

**P4 过程中踩的三个坑**：

1. `kernel_read` 返回 `-22`：它第一行是 `if (!file->f_op->read) return -EINVAL`，而 procfs 走 `read_iter`
2. `__kernel_read` 也返回 `-22`：它要求 `FMODE_CAN_READ`，procfs 打开时不给 → 改为用户态 dump 到普通文件
3. `ep1_size` 传成 `0x9953000`（多一个 0，应为 `0x993000`），区间放大 10 倍 → 160 个假候选；修正后收敛到真实候选
4. `mm_struct` 的成员被 `__randomize_layout` 从 BTF 隐掉，且 6.1 的 VMA 挂 maple tree 而非链表 → 放弃遍历 mm，改读 maps 文本

### P1–P3 实测结果（2026-12-12，全部在 PLF110 真机验证）

| 阶段 | 验证方式 | 实测输出 |
|---|---|---|
| **P1a** | kretprobe 挂 `seq_read`，`cat /proc/self/maps` | `total=7573 maps=18`；`vfs_read` 命中 **0** 次（证实 LTO 内联） |
| **P1b** | `insmod target=libc.so` 后读 maps | `libc.so` 从 **4 次变 0 次**，空行 0→4，卸载后完全恢复 |
| **P2a** | 读微信 `mm->start_code` | `9f2403d5 1d0080d2 1e0080d2 e0030091` = `bti`/`mov x29,#0`/`mov x30,#0`/`mov x0,sp` |
| **P2b** | 在微信里 mmap 一页并写入 | `vm_mmap(RW)=0x7394b6e000`，写入 14 字节，读回一致，unmap 干净 |
| **P2c-1** | 读 text 16 字节，写回相同 16 字节 | 写入成功且内容未变 → `FOLL_FORCE` 能写穿 `r-xp` |
| **P3** | kretprobe 挂 `__arm64_sys_finit_module` | `insmod` 被拒 `-EPERM`（原返回值 0 被改写），卸载后恢复 |

**关键副作用记录**：全程目标进程（微信）未崩溃、pid 未变、系统未重启（除第一次 `this_module` 段大小 bug 导致的三次 panic，已修复）。

### P0 实测结果（2026-12-12）

```
ghost_hello: ==== loaded ====
ghost_hello: sizeof(struct module) = 1024
ghost_hello: sym kallsyms_lookup_name    = ffffffeeb89d9520 OK
ghost_hello: sym __arm64_sys_setresuid   = ffffffeeb8aeec80 OK
ghost_hello: sym __arm64_sys_setresgid   = ffffffeeb8aeee80 OK
ghost_hello: sym kthread_use_mm          = ffffffeeb8a73760 OK
ghost_hello: sym vm_mmap                 = ffffffeeb878dcb0 OK
ghost_hello: sym access_process_vm       = ffffffeeb88a0f5c OK
ghost_hello: sym vfs_read                = ffffffeeb8807cec OK
ghost_hello: sym seq_read                = ffffffeeb8624b14 OK
ghost_hello: sym register_kprobe         = ffffffeeb89d33d8 OK
ghost_hello: ==== done ====
ghost_hello: unloaded
```

P1–P3 需要的每个内核接口都已确认可用。

---

## 4.1 P0 踩过的 8 个坑（一次性，已全部固化进 CI）

Android 内核加载外部模块有一串隐藏关卡，报错基本不告诉你真实原因。

| # | 报错 | 真实原因 | 解法 |
|---|---|---|---|
| 1 | `No rule to make target 'xxx.o'` | `obj-m += ghost_hello.o` 但源文件叫 `hello.c` | 改名对齐 |
| 2 | 同上 | `Makefile` 里的 `all:` 覆盖了 kbuild 目标链 | 改用 `Kbuild`，只放 `obj-m` |
| 3 | `use of undeclared identifier 'VERMAGIC_STRING'` | `linux/vermagic.h` 有 `#ifndef MODULE #error` 守卫 | 外部模块拿不到，改用 `UTS_RELEASE` |
| 4 | `insmod: Exec format error` | vermagic 多了 ` aarch64`（arm64 的 `MODULE_ARCH_VERMAGIC` 实际为空） | 对齐字符串 |
| 5 | 同上，**内核一个字都不打** | 缺 `__versions` 段 → `check_version()` 走 `try_to_force_load()`，而真机 `CONFIG_MODULE_FORCE_LOAD` 未开 → 静默 `-ENOEXEC` | 提供 `__versions` 段 |
| 6 | 同上 | 段名是 `__versions`（双下划线），不是 `.versions` | 改段名 |
| 7 | 同上 + 内核终于 `pr_err` | `index.vers != 0` 后 `same_magic()` 只比第一个空格之后的部分，而我们的 vermagic 缺 `modversions` | 编译时保留 `CONFIG_MODVERSIONS=y` |
| 8 | **内核 panic → 手机重启（花屏）** | `.gnu.linkonce.this_module` 段按源码布局生成 = 1024 字节，真机 `sizeof(struct module)` = 1088，`exit` 偏移 968 vs 984 → 内核越界/读错 → `mod_sysfs_setup+0x218` 的 `blr x8` 跳进机器码 | 用真机 BTF 偏移重建段 + 修正 `.rela` 的 `r_offset` |

### 第 5、7、8 关是怎么定位的

- **第 5 关**：dmesg 完全为空，说明走了不打日志的路径。查内核源码 `kernel/module/main.c`，12 处 `-ENOEXEC` 里只有 2 处静默，其一就是 `try_to_force_load()` 的 `#else` 分支。
- **第 7 关**：用 `kprobe_events` 跟踪 `check_version` / `try_to_force_load` / `load_module` 的返回值，确认走了 force_load 路径；修好后内核用 `pr_err` 直接把目标 vermagic 打了出来。
- **第 8 关**：三次 panic 的 PC 完全相同。从 `/sys/kernel/btf/vmlinux` 解析出真机 `struct module` = 1088 字节 / 70 字段，与编译产物（1024）对比定位到 64 字节差异；再用 BTF 偏移重建段解决。

### 沉淀下来的工具

| 文件 | 作用 |
|---|---|
| `kernel/btf/vmlinux.btf` | 真机 BTF（5.6MB），所有内核结构体布局的唯一真相来源 |
| `tools/btf_struct.py` | 从 BTF 读任意 struct 的字段偏移：`python btf_struct.py vmlinux.btf module` |
| `tools/rebuild_this_module.py` | 按 BTF 重建 `.gnu.linkonce.this_module` 段并修正重定位 |
| `tools/patch_modinfo.py` | 修 `.modinfo` 里的 vermagic 字符串 |
| `tools/fix_vermagic.py` | vermagic 校验 / 等长原位改写 |
| `tools/deploy_and_test.ps1` | 一条命令完成推送 + insmod + 收集 dmesg |
| `tools/trace_sysfs.sh` | 用 `trace_pipe` 落盘 kprobe 记录，能撑过 panic |
| `tools/check_syms.sh` / `check_p2syms.sh` / `check_p3.sh` | 上机前批量查符号是否存在 |
| `tools/find_traced.sh` | 扫 `/proc/*/maps` 找出被注入的进程 |

### 内核模块开发的五个必踩坑（P0–P3 全部实测）

| # | 坑 | 症状 | 解法 |
|---|---|---|---|
| 1 | 符号未导出 | `Unknown symbol xxx (err -2)` | kprobe 取址 + 函数指针调用 |
| 2 | 符号被 LTO 内联 | 地址有效但永远不会被调用（`vfs_read` 命中 0 次） | 换成通过函数指针间接调用的函数（`seq_read`） |
| 3 | 结构体布局不一致 | `this_module` 1024 vs 真机 1088 → `blr` 跳进机器码 → panic | 用 BTF 偏移重建段 + 修正 `.rela` 的 `r_offset` |
| 4 | 内核线程上下文要求 | `kthread_use_mm` 要求 `PF_KTHREAD` | 把工作丢进 `system_wq` 的 worker |
| 5 | 数据符号不能 kprobe | `找不到 sys_call_table` | 先 kprobe 取 `kallsyms_lookup_name`，再用它查数据符号 |

另外两条 Android 特有约束：

- **`PROT_EXEC` 被 SELinux `execmem` 拒绝**（`vm_mmap` 返回 `-EACCES`，RW 可以 RWX 不行）→ 不注入 shellcode，改走「改数据 / 改 syscall 返回值」
- **`set_memory_rw` 改不了内核镜像的 rodata**（arm64 的 `change_memory_common()` 要求 `find_vm_area()` 成功，直接映射区查不到 vm_area，返回 `-EINVAL`）→ 不碰 `sys_call_table`，改用 kretprobe 挂 syscall handler

**结论**：以后任何新的内核模块，编译产物开箱即可 `insmod`，这一整套坑不用再踩第二遍。

### 为什么 P0 走 CI 而不是本地 WSL

本地 WSL 需要从 Microsoft 下载发行版（`aka.ms`），在目标网络环境下大概率不通，
且内核构建还要额外装 `build-essential / bc / bison / flex / libssl-dev / libelf-dev`
（来自 Ubuntu 源）。GitHub Actions 的 `ubuntu-24.04` runner 一次全解决，
而且内核源码本来就要从 GitHub 拉 —— 唯一的通道正好用得上。

---

## 5 目录

```
ghost/
├── PLAN.md            本文件
├── docs/
│   ├── 00-recon.md    侦察原始数据与解读
│   └── recon-raw.txt  设备输出的原文
├── tools/
│   └── recon.sh       侦察脚本（可重跑）
├── kernel/            内核模块源码（P0 起）
├── payload/           用户态载荷（P2 起）
└── probe/             检测探针（P6）
```
