// ghost/kernel/ghost_p10.c —— 按精确地址改写 ArtMethod.entry_point
//
// 前面所有环节已实测：
//   P7   file RX 映射到目标进程成功（可执行代码注入成立）
//   P2c  access_process_vm + FOLL_WRITE 能写穿 r-xp
//   P9   证明 ArtMethod 布局：+0x08 dex_method_index / +0x18 entry_point
//   app  通过反射 Executable.artMethod 字段直接报出真实地址
//        实测 checkHookStatus = 0x7400063380，该处内容完全符合 ArtMethod 布局
//        （+0x04 access_flags=0x0a=private|static，+0x18 entry_point 落在 libart 内）
//
// 关键教训：不要再按 dex_method_index 去扫。
//   dex2oat 的 dexlayout 会重排 method_ids，运行时索引和静态 dex 里的不一样
//   （实测静态 123/127，运行时 129/130）。所以索引只适合当参考，不能当判据。
//   既然 app 能报出精确地址，就直接用地址。
//
// 本模块做三件事：
//   1) 把 payload blob 以 r-xp 映射进目标进程
//   2) 把 am_addr + 0x18 写成 blob 地址
//   3) 读回校验
//
// 参数：
//   target_pid  目标进程
//   am_addr     ArtMethod 地址（由 app 报告）
//   blob_path   payload.bin 路径
//   mode        0 = 只读校验（打印当前 entry_point）
//               1 = 映射 blob 并改写
//
// 用法：
//   insmod ghost_p10.ko target_pid=15593 am_addr=0x7400063380 \
//          blob_path=/data/local/tmp/ghost_payload.bin mode=1

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/mman.h>
#include <linux/err.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p10"
#define OFF_ENTRY 0x18

static int target_pid;
static unsigned long am_addr;
static char *blob_path = "/data/local/tmp/ghost_payload.bin";
static int mode;

module_param(target_pid, int, 0444);
module_param(am_addr, ulong, 0444);
module_param(blob_path, charp, 0444);
module_param(mode, int, 0444);

typedef struct pid *(*fn_find_vpid)(int nr);
typedef struct task_struct *(*fn_pid_task)(struct pid *pid, enum pid_type type);
typedef struct mm_struct *(*fn_get_task_mm)(struct task_struct *task);
typedef void (*fn_mmput)(struct mm_struct *mm);
typedef int (*fn_apvm)(struct task_struct *tsk, unsigned long addr,
		       void *buf, int len, unsigned int gup_flags);
typedef void (*fn_use_mm)(struct mm_struct *mm);
typedef void (*fn_unuse_mm)(struct mm_struct *mm);
typedef unsigned long (*fn_vm_mmap)(struct file *file, unsigned long addr,
				    unsigned long len, unsigned long prot,
				    unsigned long flag, unsigned long offset);
typedef struct file *(*fn_filp_open)(const char *filename, int flags,
				     umode_t mode);
typedef void (*fn_fput)(struct file *file);
typedef bool (*fn_queue_work_on)(int cpu, struct workqueue_struct *wq,
				 struct work_struct *work);
typedef bool (*fn_flush_work)(struct work_struct *work);
typedef unsigned long (*fn_kallsyms_lookup_name)(const char *name);

static fn_apvm f_apvm;
static fn_use_mm f_use_mm;
static fn_unuse_mm f_unuse_mm;
static fn_vm_mmap f_vm_mmap;
static fn_filp_open f_filp_open;
static fn_fput f_fput;
static fn_queue_work_on f_queue_work_on;
static fn_flush_work f_flush_work;

static struct work_struct ghost_work;
static struct mm_struct *gw_mm;
static struct file *gw_file;
static unsigned long gw_addr;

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

static void ghost_map_fn(struct work_struct *work)
{
	f_use_mm(gw_mm);
	gw_addr = f_vm_mmap(gw_file, 0, PAGE_SIZE,
			    PROT_READ | PROT_EXEC,
			    MAP_PRIVATE, 0);
	f_unuse_mm(gw_mm);
}

static int __init ghost_p10_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	fn_kallsyms_lookup_name kln;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned char cur[8];
	unsigned char new_ep[8];
	unsigned long long v;
	int rv;

	pr_info(GHOST_TAG ": ==== loaded (mode=%d) ====\n", mode);

	if (target_pid <= 0 || !am_addr) {
		pr_err(GHOST_TAG ": 需要 target_pid 和 am_addr\n");
		return 0;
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
	f_use_mm = (fn_use_mm)kln("kthread_use_mm");
	f_unuse_mm = (fn_unuse_mm)kln("kthread_unuse_mm");
	f_vm_mmap = (fn_vm_mmap)kln("vm_mmap");
	f_filp_open = (fn_filp_open)kln("filp_open");
	f_fput = (fn_fput)kln("fput");
	f_queue_work_on = (fn_queue_work_on)kln("queue_work_on");
	f_flush_work = (fn_flush_work)kln("flush_work");

	if (!f_find_vpid || !f_pid_task || !f_get_task_mm || !f_mmput ||
	    !f_apvm || !f_use_mm || !f_unuse_mm || !f_vm_mmap ||
	    !f_filp_open || !f_fput || !f_queue_work_on || !f_flush_work) {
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
	gw_mm = mm;

	pr_info(GHOST_TAG ": 目标 %s(%d)\n", task->comm, task->pid);
	pr_info(GHOST_TAG ": ArtMethod = %px\n", (void *)am_addr);

	/* ---- 读当前 entry_point ---- */
	memset(cur, 0, sizeof(cur));
	rv = f_apvm(task, am_addr + OFF_ENTRY, cur, 8, FOLL_FORCE);
	if (rv != 8) {
		pr_err(GHOST_TAG ": 读 entry_point 失败 rv=%d\n", rv);
		f_mmput(mm);
		return 0;
	}
	memcpy(&v, cur, 8);
	pr_info(GHOST_TAG ": 当前 entry_point = 0x%llx\n", v);

	if (mode == 0) {
		pr_info(GHOST_TAG ": mode=0 只读，未改动\n");
		f_mmput(mm);
		return 0;
	}

	/* ---- 映射 blob ---- */
	gw_file = f_filp_open(blob_path, O_RDONLY, 0);
	if (IS_ERR(gw_file)) {
		pr_err(GHOST_TAG ": filp_open(%s) 失败: %ld\n",
		       blob_path, PTR_ERR(gw_file));
		gw_file = NULL;
		f_mmput(mm);
		return 0;
	}

	INIT_WORK(&ghost_work, ghost_map_fn);
	f_queue_work_on(WORK_CPU_UNBOUND, system_wq, &ghost_work);
	f_flush_work(&ghost_work);

	if (IS_ERR_VALUE(gw_addr) || !gw_addr) {
		pr_err(GHOST_TAG ": blob 映射失败 (%ld)\n", (long)gw_addr);
		f_fput(gw_file);
		f_mmput(mm);
		return 0;
	}
	pr_info(GHOST_TAG ": blob 映射到 %px (r-x)\n", (void *)gw_addr);

	/* ---- 改写 entry_point ---- */
	v = (unsigned long long)gw_addr;
	memcpy(new_ep, &v, 8);

	rv = f_apvm(task, am_addr + OFF_ENTRY, new_ep, 8,
		    FOLL_WRITE | FOLL_FORCE);
	if (rv != 8) {
		pr_err(GHOST_TAG ": 写入失败 rv=%d\n", rv);
	} else {
		unsigned char chk[8];
		int cr;

		memset(chk, 0, sizeof(chk));
		cr = f_apvm(task, am_addr + OFF_ENTRY, chk, 8, FOLL_FORCE);
		if (cr == 8) {
			unsigned long long nv;
			memcpy(&nv, chk, 8);
			pr_info(GHOST_TAG ": 改写后 entry_point = 0x%llx\n", nv);
			if (nv == v)
				pr_info(GHOST_TAG ": OK 改写成功，调用该方法将执行 blob\n");
			else
				pr_warn(GHOST_TAG ": 读回值不匹配\n");
		}
	}

	f_fput(gw_file);
	gw_file = NULL;
	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p10_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p10_init);
module_exit(ghost_p10_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P10: patch ArtMethod.entry_point at a known address");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
