// ghost/kernel/ghost_p6.c —— P4-3：改写 ArtMethod 的 entry_point
//
// P4-1/P4-2 已验证（微信实测）：
//   1. ArtMethod 在 [anon:dalvik-LinearAlloc]，共 70+ 页，只有部分页有
//   2. 定位判据四项全中才算真：
//        decl  是压缩引用（GcRoot）
//        flags 是合法 Java modifier 组合
//        ep    落在 libart.so 的 r-xp 区间
//        code  ep 指向的是合法 ARM64 函数序言
//   3. 实测 0x7a3d911000 那一页有 55 个候选，全部通过验证
//      例：@0x7a3d953fc0 decl=6c8e82d0 flags=0x78 ep=0x7a50ae0d90
//          code = sub sp,sp,#0x200 ; stp x29,x30,[sp,#0x1f0]
//
// 本模块做改写，分三档，用 mode 参数控制：
//   mode=0  只读：扫一遍，打印候选（等同 P4-2，无任何副作用）
//   mode=1  写回相同的 8 字节：验证写权限，内容不变，目标无感
//   mode=2  写到 patch_to 指定的值：真正的改写，可能让目标崩溃
//
// ★ 为什么默认 mode=0：
//   改 entry_point 会让那个 Java 方法下次被调用时跳到错误地址，
//   立刻 SIGSEGV。所以必须先证明「能写」，再考虑「写什么」。
//
// ★ 写 per-method 而不是批量：
//   hit_index 指定要动第几个候选，一次只碰一个。批量改一个页的 55 个
//   ArtMethod，微信必崩，而且崩了不知道是哪个的错。
//
// 用法：
//   insmod ghost_p6.ko target_pid=13921 scan_addr=0x7a3d911000 \
//          ep1_base=0x7a509a9000 ep1_size=0x993000 mode=0
//   insmod ... mode=1 hit_index=2          （写回相同值）
//   insmod ... mode=2 hit_index=2 patch_to=0x... （真改，危险）

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p6"
#define CHUNK 65536
#define ART_METHOD_SIZE 32
#define MAX_EP_RANGES 2

static int target_pid;
static unsigned long scan_addr;
static unsigned long scan_size = 0x200000;
static int mode;
static int hit_index = -1;
static unsigned long patch_to;

module_param(target_pid, int, 0444);
module_param(scan_addr, ulong, 0444);
module_param(scan_size, ulong, 0444);
module_param(mode, int, 0444);
module_param(hit_index, int, 0444);
module_param(patch_to, ulong, 0444);

static unsigned long ep1_base, ep1_size;
static unsigned long ep2_base, ep2_size;
static unsigned long ep_base[MAX_EP_RANGES];
static unsigned long ep_size[MAX_EP_RANGES];
static int ep_count;

module_param(ep1_base, ulong, 0444);
module_param(ep1_size, ulong, 0444);
module_param(ep2_base, ulong, 0444);
module_param(ep2_size, ulong, 0444);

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

static bool flags_plausible(unsigned int f)
{
	unsigned int java = f & 0xFFFF;

	if (java == 0)
		return false;
	if (!(java & 0x071F))
		return false;
	return true;
}

static int __init ghost_p6_init(void)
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
	int rv;
	int target_hit = -1;
	unsigned long target_amt = 0;
	unsigned char saved_ep[8];

	pr_info(GHOST_TAG ": ==== loaded (mode=%d) ====\n", mode);

	if (target_pid <= 0 || !scan_addr) {
		pr_err(GHOST_TAG ": 需要 target_pid 和 scan_addr\n");
		return 0;
	}

	if (ep1_base && ep1_size) {
		ep_base[ep_count] = ep1_base;
		ep_size[ep_count++] = ep1_size;
	}
	if (ep2_base && ep2_size) {
		ep_base[ep_count] = ep2_base;
		ep_size[ep_count++] = ep2_size;
	}
	pr_info(GHOST_TAG ": ep 区间 %d 段\n", ep_count);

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

		for (i = 0; i + ART_METHOD_SIZE <= rv; i += 8) {
			unsigned int flags;
			unsigned long long ep;
			unsigned long amt;

			memcpy(&flags, buf + i + 4, 4);
			memcpy(&ep, buf + i + 0x18, 8);

			if (!ep_valid((unsigned long)ep) || !flags_plausible(flags))
				continue;

			found++;
			amt = scan_addr + off + i;

			if (found <= 5)
				pr_info(GHOST_TAG ": [%d] @%px flags=%08x ep=%llx\n",
					found, (void *)amt, flags, ep);

			/* 记住要动的那一个 */
			if (hit_index > 0 && found == hit_index) {
				target_hit = found;
				target_amt = amt;
				memcpy(saved_ep, &ep, 8);
			}
		}
	}

	pr_info(GHOST_TAG ": 共 %d 个候选\n", found);

	if (mode == 0) {
		pr_info(GHOST_TAG ": mode=0 只读，未做任何改动\n");
		goto out;
	}

	if (hit_index <= 0 || target_hit < 0) {
		pr_err(GHOST_TAG ": mode=%d 需要 hit_index，且它要落在候选范围内（1..%d）\n",
		       mode, found);
		goto out;
	}

	pr_info(GHOST_TAG ": 目标是 [%d] @%px  原 ep=%*phN\n",
		target_hit, (void *)target_amt, 8, saved_ep);

	if (mode == 1) {
		/* 写回相同的 8 字节：验证写权限，内容不变 */
		rv = f_apvm(task, target_amt + 0x18, saved_ep, 8,
			    FOLL_WRITE | FOLL_FORCE);
		if (rv == 8)
			pr_info(GHOST_TAG ": mode=1 写回相同值成功 —— 写权限确认\n");
		else
			pr_err(GHOST_TAG ": mode=1 写入失败: %d\n", rv);
	} else if (mode == 2) {
		unsigned char new_ep[8];
		unsigned long long v = (unsigned long long)patch_to;

		if (!patch_to) {
			pr_err(GHOST_TAG ": mode=2 需要 patch_to\n");
			goto out;
		}
		memcpy(new_ep, &v, 8);
		rv = f_apvm(task, target_amt + 0x18, new_ep, 8,
			    FOLL_WRITE | FOLL_FORCE);
		if (rv == 8) {
			unsigned char verify[8];
			int vr = f_apvm(task, target_amt + 0x18, verify, 8,
					FOLL_FORCE);

			pr_info(GHOST_TAG ": mode=2 已写入 %llx，读回=%*phN(%d)\n",
				v, vr > 0 ? vr : 0, verify, vr);
			pr_warn(GHOST_TAG ": entry_point 已改，该方法下次被调用会跳到新地址\n");
		} else {
			pr_err(GHOST_TAG ": mode=2 写入失败: %d\n", rv);
		}
	} else {
		pr_err(GHOST_TAG ": 未知 mode=%d\n", mode);
	}

out:
	kfree(buf);
	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p6_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p6_init);
module_exit(ghost_p6_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P4-3: rewrite ArtMethod entry_point (3 safety levels)");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
