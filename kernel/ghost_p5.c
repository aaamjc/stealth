// ghost/kernel/ghost_p5.c —— P4-2：扫描 LinearAlloc 找 ArtMethod
//
// P4-1 拿到的事实（微信实测）：
//   1. ArtMethod 数组在 [anon:dalvik-LinearAlloc] 里，共 70+ 个 2MB 页
//   2. entry_point 的合法落点有 4 类：
//        libart.so r-xp           0x7a509a9000-0x7a5133c000
//        boot-core-libart.oat r-xp 0xa9dd8000-0xa9e3f000
//        /memfd:jit-zygote-cache  0xd5e9c000-0xd7e9c000
//        /memfd:jit-cache         0xd9e9c000-0xdbe9c000
//
// ArtMethod 布局（ART 14/15，64 位，32 字节）：
//   +0x00  declaring_class_   (GcRoot, uint32 压缩引用)
//   +0x04  access_flags_      (uint32，低 16 位是 Java modifier)
//   +0x08  dex_method_index_  (uint32)
//   +0x0c  method_index_      (uint16)
//   +0x0e  hotness_count_     (uint16)
//   +0x10  data_              (void*)
//   +0x18  entry_point_from_quick_compiled_code_  <-- 要改的就是它
//
// 扫描判据（三选二即可，宁松勿严，先看有没有候选）：
//   a) +0x18 的指针落在上面四类区间之一
//   b) +0x04 的 access_flags 低 16 位非 0 且有合理的 modifier 组合
//   c) 相邻 32 字节也是 ArtMethod（连续性）
//
// 本步纯只读：只扫、只打印，一个字节都不写。
//
// 用法：
//   insmod ghost_p5.ko target_pid=13921 \
//          scan_addr=0x7a351a9000 scan_size=0x200000 \
//          ep1_base=0x7a509a9000 ep1_size=0x9953000

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p5"
#define CHUNK 65536
#define ART_METHOD_SIZE 32
#define MAX_EP_RANGES 4

static int target_pid;
module_param(target_pid, int, 0444);
MODULE_PARM_DESC(target_pid, "pid to scan");

static unsigned long scan_addr;
module_param(scan_addr, ulong, 0444);
MODULE_PARM_DESC(scan_addr, "start of the LinearAlloc region to scan");

static unsigned long scan_size = 0x200000;
module_param(scan_size, ulong, 0444);
MODULE_PARM_DESC(scan_size, "how many bytes to scan");

/* entry_point 合法区间，最多 4 段，用 epN_base/epN_size 给 */
static unsigned long ep_base[MAX_EP_RANGES];
static unsigned long ep_size[MAX_EP_RANGES];
static int ep_count;

static unsigned long ep1_base, ep2_base, ep3_base, ep4_base;
static unsigned long ep1_size, ep2_size, ep3_size, ep4_size;

module_param(ep1_base, ulong, 0444);
module_param(ep1_size, ulong, 0444);
module_param(ep2_base, ulong, 0444);
module_param(ep2_size, ulong, 0444);
module_param(ep3_base, ulong, 0444);
module_param(ep3_size, ulong, 0444);
module_param(ep4_base, ulong, 0444);
module_param(ep4_size, ulong, 0444);

typedef struct pid *(*fn_find_vpid)(int nr);
typedef struct task_struct *(*fn_pid_task)(struct pid *pid, enum pid_type type);
typedef struct mm_struct *(*fn_get_task_mm)(struct task_struct *task);
typedef void (*fn_mmput)(struct mm_struct *mm);
typedef int (*fn_apvm)(struct task_struct *tsk, unsigned long addr,
		       void *buf, int len, unsigned int gup_flags);
typedef unsigned long (*fn_kallsyms_lookup_name)(const char *name);

static fn_apvm f_apvm;

static void *ghost_lookup_func(const char *name)
{
	struct kprobe kp = {
		.symbol_name = name,
	};
	unsigned long addr = 0;

	if (register_kprobe(&kp) == 0) {
		addr = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
	}
	return (void *)addr;
}

static bool ep_valid(unsigned long ep)
{
	int i;

	for (i = 0; i < ep_count; i++) {
		if (ep >= ep_base[i] && ep < ep_base[i] + ep_size[i])
			return true;
	}
	return false;
}

/* access_flags 的合理范围：低 16 位非 0，且不全是垃圾位 */
static bool flags_plausible(unsigned int f)
{
	unsigned int java = f & 0xFFFF;

	if (java == 0)
		return false;
	/* 至少要有 public/private/protected/static/final 之一 */
	if (!(java & 0x071F))
		return false;
	return true;
}

static int __init ghost_p5_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	fn_kallsyms_lookup_name kln;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned char *buf;
	unsigned long off;
	int found = 0;
	int scanned = 0;
	int rv;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	if (target_pid <= 0 || !scan_addr) {
		pr_err(GHOST_TAG ": 需要 target_pid 和 scan_addr\n");
		return 0;
	}

	/* 收集 ep 区间 */
	if (ep1_base && ep1_size) {
		ep_base[ep_count] = ep1_base;
		ep_size[ep_count++] = ep1_size;
	}
	if (ep2_base && ep2_size) {
		ep_base[ep_count] = ep2_base;
		ep_size[ep_count++] = ep2_size;
	}
	if (ep3_base && ep3_size) {
		ep_base[ep_count] = ep3_base;
		ep_size[ep_count++] = ep3_size;
	}
	if (ep4_base && ep4_size) {
		ep_base[ep_count] = ep4_base;
		ep_size[ep_count++] = ep4_size;
	}
	pr_info(GHOST_TAG ": ep 区间 %d 段\n", ep_count);
	{
		int k;

		for (k = 0; k < ep_count; k++)
			pr_info(GHOST_TAG ":   ep%d = %px .. %px\n", k + 1,
				(void *)ep_base[k],
				(void *)(ep_base[k] + ep_size[k]));
	}

	kln = (fn_kallsyms_lookup_name)ghost_lookup_func("kallsyms_lookup_name");
	if (!kln) {
		pr_err(GHOST_TAG ": 拿不到 kallsyms_lookup_name\n");
		return 0;
	}
	f_find_vpid = (fn_find_vpid)kln("find_vpid");
	f_pid_task = (fn_pid_task)kln("pid_task");
	f_get_task_mm = (fn_get_task_mm)kln("get_task_mm");
	f_mmput = (fn_mmput)kln("mmput");
	f_apvm = (fn_apvm)kln("access_process_vm");

	if (!f_find_vpid || !f_pid_task || !f_get_task_mm || !f_mmput || !f_apvm) {
		pr_err(GHOST_TAG ": 符号缺失\n");
		return 0;
	}

	p = f_find_vpid(target_pid);
	if (!p) {
		pr_err(GHOST_TAG ": 进程 %d 不存在\n", target_pid);
		return 0;
	}
	task = f_pid_task(p, PIDTYPE_PID);
	if (!task) {
		pr_err(GHOST_TAG ": pid_task 空\n");
		return 0;
	}
	mm = f_get_task_mm(task);
	if (!mm) {
		pr_err(GHOST_TAG ": 无 mm\n");
		return 0;
	}
	pr_info(GHOST_TAG ": 目标 %s(%d)  扫描 %px + %lu\n",
		task->comm, task->pid, (void *)scan_addr, scan_size);

	buf = kmalloc(CHUNK, GFP_KERNEL);
	if (!buf) {
		f_mmput(mm);
		return 0;
	}

	for (off = 0; off < scan_size; off += CHUNK) {
		int len = (scan_size - off < CHUNK) ? (int)(scan_size - off) : CHUNK;
		int i;

		rv = f_apvm(task, scan_addr + off, buf, len, FOLL_FORCE);
		if (rv <= 0)
			continue;
		scanned += rv;

		for (i = 0; i + ART_METHOD_SIZE <= rv; i += 8) {
			unsigned int flags;
			unsigned long long ep;

			memcpy(&flags, buf + i + 4, 4);
			memcpy(&ep, buf + i + 0x18, 8);

			if (ep_valid((unsigned long)ep) && flags_plausible(flags)) {
				found++;
				if (found <= 8) {
					unsigned int decl;
					unsigned int idx;
					unsigned char code[8];
					int cn;

					memcpy(&decl, buf + i, 4);
					memcpy(&idx, buf + i + 8, 4);

					/* 决定性验证：读 entry_point 指向的前 8 字节。
					 * 是真 ArtMethod 的话，那里应该是合法的 ARM64 指令序言。
					 */
					cn = f_apvm(task, (unsigned long)ep, code,
						    sizeof(code), FOLL_FORCE);

					pr_info(GHOST_TAG ": [%d] @%px decl=%08x flags=%08x "
						"dex=%u ep=%llx code=%*phN(%d)\n",
						found, (void *)(scan_addr + off + i),
						decl, flags, idx, ep,
						cn > 0 ? cn : 0, code, cn);
				}
			}
		}
	}

	pr_info(GHOST_TAG ": 扫描了 %d 字节，找到 %d 个候选\n", scanned, found);
	if (found > 0)
		pr_info(GHOST_TAG ": 有候选 —— ArtMethod 布局假设成立\n");
	else
		pr_warn(GHOST_TAG ": 没找到候选，需要重新校准特征\n");

	kfree(buf);
	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p5_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p5_init);
module_exit(ghost_p5_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P4-2: scan LinearAlloc for ArtMethod candidates");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
