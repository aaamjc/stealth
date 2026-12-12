// ghost/kernel/ghost_p7.c —— 决定性实验：文件映射能否带 PROT_EXEC
//
// 背景：
//   P2b 实测 vm_mmap(NULL, ..., PROT_READ|PROT_WRITE|PROT_EXEC, MAP_ANONYMOUS)
//   返回 -EACCES。那是匿名可执行页，被 SELinux 的 execmem 检查挡住。
//
//   但 LSPosed 这类框架注入代码走的是 dlopen —— 加载的是**文件**。
//   文件映射的可执行性检查走 security_mmap_file 的 execute 路径，
//   检查的是文件 SELinux 标签，而不是 execmem。
//
//   所以关键问题：vm_mmap 映射一个真实文件时，能不能带 PROT_EXEC？
//
// 这个实验结果决定整条路线：
//   ✅ 成功 -> 可以给目标进程注入可执行代码，之后接 ELF 重定位 +
//             entry_point 跳转，就是 LSPosed 等价效果
//   ❌ -EACCES -> 「注入代码」在当前系统上封死，只能做「改已有行为」
//
// 本步只做映射试验，不写目标进程任何字节。
//
// 用法：
//   insmod ghost_p7.ko target_pid=1234 lib_path=/data/local/tmp/ghost_payload.so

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

#define GHOST_TAG "ghost_p7"

static int target_pid;
module_param(target_pid, int, 0444);
MODULE_PARM_DESC(target_pid, "pid to test against");

static char *lib_path = "/data/local/tmp/ghost_payload.so";
module_param(lib_path, charp, 0444);
MODULE_PARM_DESC(lib_path, "path of the shared object to map");

typedef struct pid *(*fn_find_vpid)(int nr);
typedef struct task_struct *(*fn_pid_task)(struct pid *pid, enum pid_type type);
typedef struct mm_struct *(*fn_get_task_mm)(struct task_struct *task);
typedef void (*fn_mmput)(struct mm_struct *mm);
typedef void (*fn_use_mm)(struct mm_struct *mm);
typedef void (*fn_unuse_mm)(struct mm_struct *mm);
typedef unsigned long (*fn_vm_mmap)(struct file *file, unsigned long addr,
				    unsigned long len, unsigned long prot,
				    unsigned long flag, unsigned long offset);
// ★ vm_munmap 返回 int，不是 unsigned long。
//   写错会被 ARM64 的 CFI 拦下，直接 Oops（实测
//   "CFI failure at ghost_unmap_fn (target: vm_munmap+0x0/0x20)"）。
//   凡是通过 kallsyms 取的函数指针，typedef 必须和内核签名逐字一致。
typedef int (*fn_vm_munmap)(unsigned long addr, size_t len);
typedef struct file *(*fn_filp_open)(const char *filename, int flags,
				     umode_t mode);
typedef void (*fn_fput)(struct file *file);
typedef bool (*fn_queue_work_on)(int cpu, struct workqueue_struct *wq,
				 struct work_struct *work);
typedef bool (*fn_flush_work)(struct work_struct *work);
typedef unsigned long (*fn_kallsyms_lookup_name)(const char *name);

static fn_vm_mmap f_vm_mmap;
static fn_vm_munmap f_vm_munmap;
static fn_filp_open f_filp_open;
static fn_fput f_fput;
static fn_use_mm f_use_mm;
static fn_unuse_mm f_unuse_mm;
static fn_queue_work_on f_queue_work_on;
static fn_flush_work f_flush_work;

static struct work_struct ghost_work;
static struct mm_struct *gw_mm;
static struct file *gw_file;
static unsigned long gw_addr;
static int gw_mode;
static const char *gw_label;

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

/*
 * 在内核线程上下文里做映射。
 * gw_mode: 0 = 文件 + RX，1 = 文件 + RW，2 = 文件 + RWX
 */
static void ghost_map_fn(struct work_struct *work)
{
	int mode = gw_mode;

	f_use_mm(gw_mm);

	if (mode == 0) {
		gw_addr = f_vm_mmap(gw_file, 0, PAGE_SIZE,
				    PROT_READ | PROT_EXEC,
				    MAP_PRIVATE, 0);
	} else if (mode == 1) {
		gw_addr = f_vm_mmap(gw_file, 0, PAGE_SIZE,
				    PROT_READ | PROT_WRITE,
				    MAP_PRIVATE, 0);
	} else {
		gw_addr = f_vm_mmap(gw_file, 0, PAGE_SIZE,
				    PROT_READ | PROT_WRITE | PROT_EXEC,
				    MAP_PRIVATE, 0);
	}

	f_unuse_mm(gw_mm);
}

static void ghost_unmap_fn(struct work_struct *work)
{
	if (IS_ERR_VALUE(gw_addr) || !gw_addr)
		return;

	f_use_mm(gw_mm);
	f_vm_munmap(gw_addr, PAGE_SIZE);
	f_unuse_mm(gw_mm);
}

static void ghost_try(int mode, const char *label)
{
	gw_mode = mode;
	gw_label = label;
	gw_addr = 0;

	INIT_WORK(&ghost_work, ghost_map_fn);
	f_queue_work_on(WORK_CPU_UNBOUND, system_wq, &ghost_work);
	f_flush_work(&ghost_work);

	if (IS_ERR_VALUE(gw_addr) || !gw_addr) {
		pr_info(GHOST_TAG ": %-18s -> 失败 (%ld)\n",
			label, (long)gw_addr);
	} else {
		pr_info(GHOST_TAG ": %-18s -> OK  addr=%px\n",
			label, (void *)gw_addr);

		INIT_WORK(&ghost_work, ghost_unmap_fn);
		f_queue_work_on(WORK_CPU_UNBOUND, system_wq, &ghost_work);
		f_flush_work(&ghost_work);
	}
}

static int __init ghost_p7_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	fn_kallsyms_lookup_name kln;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	if (target_pid <= 0 || !lib_path || !lib_path[0]) {
		pr_err(GHOST_TAG ": 需要 target_pid 和 lib_path\n");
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
	f_use_mm = (fn_use_mm)kln("kthread_use_mm");
	f_unuse_mm = (fn_unuse_mm)kln("kthread_unuse_mm");
	f_vm_mmap = (fn_vm_mmap)kln("vm_mmap");
	f_vm_munmap = (fn_vm_munmap)kln("vm_munmap");
	f_filp_open = (fn_filp_open)kln("filp_open");
	f_fput = (fn_fput)kln("fput");
	f_queue_work_on = (fn_queue_work_on)kln("queue_work_on");
	f_flush_work = (fn_flush_work)kln("flush_work");

	if (!f_find_vpid || !f_pid_task || !f_get_task_mm || !f_mmput ||
	    !f_use_mm || !f_unuse_mm || !f_vm_mmap || !f_vm_munmap ||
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
	pr_info(GHOST_TAG ": 文件 %s\n", lib_path);

	gw_file = f_filp_open(lib_path, O_RDONLY, 0);
	if (IS_ERR(gw_file)) {
		pr_err(GHOST_TAG ": filp_open 失败: %ld\n", PTR_ERR(gw_file));
		gw_file = NULL;
		f_mmput(mm);
		return 0;
	}
	pr_info(GHOST_TAG ": filp_open 成功 %px\n", gw_file);

	/* 关键对比实验 */
	pr_info(GHOST_TAG ": ---- 文件映射试验 ----");
	ghost_try(1, "file RW");
	ghost_try(0, "file RX  <-- 关键");
	ghost_try(2, "file RWX");

	pr_info(GHOST_TAG ": ==== 判读 ====");
	pr_info(GHOST_TAG ": 若 file RX 成功 -> 可执行代码注入这条路成立\n");
	pr_info(GHOST_TAG ": 若全部失败     -> 注入路线在当前系统封死\n");

	f_fput(gw_file);
	f_mmput(mm);
	return 0;
}

static void __exit ghost_p7_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p7_init);
module_exit(ghost_p7_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P7: can a file mapping carry PROT_EXEC?");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
