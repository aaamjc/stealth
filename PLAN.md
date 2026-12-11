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
| **P0-1** | 推到 GitHub，CI 编出 `ghost_hello.ko`（vermagic 对齐） | ⏳ 待执行 |
| **P0-2** | 下载 artifact → `insmod` 成功 → `dmesg` 看到 4 行探针输出 | ⏳ |
| P1-1 | kprobe `vfs_read` 观测 `/proc/self/maps` 读取 | ⏳ |
| P1-2 | 改写输出：删行 + status 数值校正 | ⏳ |
| P2-1 | workqueue 向目标 mm `vm_mmap` 写 canary | ⏳ |
| P2-2 | kprobe `setresuid` 改 pt_regs 跳转 | ⏳ |
| P3-1 | ArtMethod 偏移运行期标定 | ⏳ |
| P3-2 | Java hook 打通（hook `Activity.onCreate`） | ⏳ |
| P4-1 | 反 JIT 寄生巡检 | ⏳ |
| P5-1 | 内核视图过滤（modules / kallsyms / dmesg） | ⏳ |
| P6-1 | 13 项探针全绿 | ⏳ |
| P6-2 | 微信/QQ 实跑 24h | ⏳ |

### 为什么 P0 走 CI 而不是本地 WSL

本地 WSL 需要从 Microsoft 下载发行版（`aka.ms`），在你的网络环境下大概率不通，
且内核构建还要额外装 `build-essential / bc / bison / flex / libssl-dev / libelf-dev`
（来自 Ubuntu 源）。GitHub Actions 的 `ubuntu-24.04` runner 一次全解决，
而且内核源码本来就要从 GitHub 拉 —— 唯一的通道正好用得上。

代价：每次迭代 5–10 分钟。P0 之后如果迭代变频繁，再考虑本地 WSL2。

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
