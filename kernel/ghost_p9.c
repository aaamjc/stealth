// ghost/kernel/ghost_p9.c —— ArtMethod 布局标定：找某个值在所有偏移上的出现位置
//
// 背景：
//   P8 按 +0x08 == 123（dex_method_index）去扫 sc 的 LinearAlloc，没命中。
//   回看 P5 的原始输出就发现问题了：
//     @0x75c2fd1e88 decl=fda71a58 flags=0x74 dex=4255586928 ep=74fda71aa0
//     @0x75c2fd1e90 decl=fda71a70 flags=0x74 dex=4255586952 ep=74fda71ad0
//   候选之间只隔 8 字节，而 ArtMethod 是 32 字节 —— 那些显然是误报，
//   而且 +0x08 读出来是指针低 32 位，不是小整数。
//
//   所以 Android 16 的 ArtMethod 布局和我按 ART 14/15 假设的不一样，必须重新标定。
//
// 本模块做的事很朴素：
//   扫一段内存，报告「值 == needle 的 4 字节，出现在相对结构起点的哪个偏移上」，
//   并统计每种偏移的命中次数。命中最多的那个偏移，就是该字段的真实位置。
//
// 用法：
//   insmod ghost_p9.ko target_pid=<pid> scan_addr=0x75c2fce000 \
//          scan_size=0x20000 needle=123 align=32
//
//   对齐粒度用 align 控制：ArtMethod 是 32 字节，所以 align=32 只检查每个
//   32 字节块的内部偏移，避免把任意位置的对齐噪声算进来。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p9"
#define CHUNK 65536
#define MAX_STRUCT 64

static int target_pid;
static unsigned long scan_addr;
static unsigned long scan_size = 0x20000;
static int needle;
static int align = 32;

module_param(target_pid, int, 0444);
module_param(scan_addr, ulong, 0444);
module_param(scan_size, ulong, 0444);
module_param(needle, int, 0444);
module_param(align, int, 0444);

typedef struct pid *(*fn_find_vpid)(int nr);
typedef struct task_struct *(*fn_pid_task)(struct pid *pid, enum pid_type type);
typedef struct mm_struct *(*fn_get_task_mm)(struct task_struct *task);
typedef void (*fn_mmput)(struct mm_struct *mm);
typedef int (*fn_apvm)(struct task_struct *tsk, unsigned long addr,
		       void *buf, int len, unsigned int gup_flags);
typedef unsigned long (*fn_kallsyms_lookup_name)(const char *name);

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

static int __init ghost_p9_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	fn_apvm f_apvm;
	fn_kallsyms_lookup_name kln;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned char *buf;
	unsigned long off;
	int hits_by_offset[MAX_STRUCT];
	int total = 0;
	int scanned = 0;
	int i;
	int a;

	pr_info(GHOST_TAG ": ==== loaded ====\n");
	pr_info(GHOST_TAG ": needle=%d  align=%d\n", needle, align);

	if (align <= 0 || align > MAX_STRUCT) {
		pr_err(GHOST_TAG ": align 必须在 1..64\n");
		return 0;
	}
	if (target_pid <= 0 || !scan_addr) {
		pr_err(GHOST_TAG ": 需要 target_pid 和 scan_addr\n");
		return 0;
	}

	for (i = 0; i < MAX_STRUCT; i++)
		hits_by_offset[i] = 0;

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

	pr_info(GHOST_TAG ": 目标 %s(%d)\n", task->comm, task->pid);

	buf = kmalloc(CHUNK, GFP_KERNEL);
	if (!buf) {
		f_mmput(mm);
		return 0;
	}

	for (off = 0; off < scan_size; off += CHUNK) {
		int len = (scan_size - off < CHUNK) ? (int)(scan_size - off) : CHUNK;
		int rv;

		rv = f_apvm(task, scan_addr + off, buf, len, FOLL_FORCE);
		if (rv <= 0) {
			pr_warn(GHOST_TAG ": 读 %px 失败 rv=%d\n",
				(void *)(scan_addr + off), rv);
			continue;
		}

		scanned += rv;

		/* 第一块打印前 64 字节，确认到底读到了什么 */
		if (off == 0) {
			pr_info(GHOST_TAG ": 首块 rv=%d\n", rv);
			pr_info(GHOST_TAG ": 前 64 字节: %*phN\n",
				64, buf);
		}

		/* 按 align 对齐遍历每个"结构起点"，再看它内部每个 4 字节 */
		for (i = 0; i + align <= rv; i += align) {
			for (a = 0; a + 4 <= align; a += 4) {
				int v;

				memcpy(&v, buf + i + a, 4);
				if (v == needle) {
					hits_by_offset[a]++;
					total++;
					if (total <= 12) {
						pr_info(GHOST_TAG ": hit @%px (+0x%x)\n",
							(void *)(scan_addr + off + i + a), a);
					}
				}
			}
		}
	}

	pr_info(GHOST_TAG ": 共扫描 %d 字节\n", scanned);

	pr_info(GHOST_TAG ": ---- 共 %d 次命中 ----", total);
	if (total > 0) {
		pr_info(GHOST_TAG ": 偏移分布（命中最多的就是该字段位置）:");
		for (a = 0; a + 4 <= align; a += 4) {
			if (hits_by_offset[a] > 0)
				pr_info(GHOST_TAG ":   +0x%02x -> %d 次\n",
					a, hits_by_offset[a]);
		}
	} else {
		pr_warn(GHOST_TAG ": 该区间没出现 %d\n", needle);
	}

	kfree(buf);
	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p9_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p9_init);
module_exit(ghost_p9_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P9: calibrate which struct offset holds a given value");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
