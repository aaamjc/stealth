// ghost/kernel/ghost_p2b.c —— P2b：往目标进程地址空间写入（零破坏）
//
// P2a 已验证：拿到 mm、读到 start_code 处的真实 AArch64 函数序言。
//
// 本步做写入，但严格限制在「我们自己新映射的一页」里，不碰目标进程
// 任何已有的代码 / 数据 / 堆 / 栈。即使失败，那一页也是空白，目标无感。
//
// ★ 为什么必须绕一圈用 workqueue：
//   kthread_use_mm() 里有 WARN_ON_ONCE(!(current->flags & PF_KTHREAD))。
//   insmod 跑在 su 的用户进程上下文（current->mm 非空），直接调用会把
//   「我们自己」的地址空间切成微信的，立刻崩。
//   所以把 kthread_use_mm + vm_mmap 丢进 queue_work_on(system_wq) ——
//   workqueue 的 worker 是内核线程（current->mm == NULL），才是合法调用者。
//
// 步骤：
//   1) get_task_mm 拿引用（防止目标进程退出时 mm 被释放）
//   2) workqueue 里：kthread_use_mm -> vm_mmap 一页 RWX -> kthread_unuse_mm
//   3) 主上下文：access_process_vm + FOLL_WRITE 写入一段标记
//   4) 读回校验
//   5) workqueue 里：vm_munmap 清掉
//
// 用法：insmod ghost_p2b.ko target_pid=14979

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/mman.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p2b"
#define GHOST_MARK "GHOST-P2B-OK\n"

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
typedef int (*fn_vm_munmap)(unsigned long addr, size_t len);
typedef bool (*fn_queue_work_on)(int cpu, struct workqueue_struct *wq,
				 struct work_struct *work);
typedef bool (*fn_flush_work)(struct work_struct *work);

static fn_apvm f_apvm;
static fn_use_mm f_use_mm;
static fn_unuse_mm f_unuse_mm;
static fn_vm_mmap f_vm_mmap;
static fn_vm_munmap f_vm_munmap;
static fn_queue_work_on f_queue_work_on;
static fn_flush_work f_flush_work;

static int target_pid;
module_param(target_pid, int, 0444);
MODULE_PARM_DESC(target_pid, "pid to inject into");

/* 1 = RW 失败时再试一次带 PROT_EXEC；0 = 只试 RW */
static int rwx_probe = 1;
module_param(rwx_probe, int, 0444);
MODULE_PARM_DESC(rwx_probe, "also try PROT_EXEC when RW fails");

static struct work_struct ghost_map_work;
static struct work_struct ghost_unmap_work;
static struct mm_struct *gw_mm;
static unsigned long gw_addr;

static void *ghost_lookup(const char *name)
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

/* 在内核线程上下文里：切换到目标 mm，映射一页 RWX */
static void ghost_map_fn(struct work_struct *work)
{
	unsigned long addr;
	struct mm_struct *before = current->mm;

	pr_info(GHOST_TAG ": worker before use_mm: current->mm=%px  PF_KTHREAD=%d\n",
		before, !!(current->flags & PF_KTHREAD));

	f_use_mm(gw_mm);

	pr_info(GHOST_TAG ": worker after  use_mm: current->mm=%px  (want %px)%s\n",
		current->mm, gw_mm,
		current->mm == gw_mm ? "  OK" : "  <<< kthread_use_mm 没生效");

	if (current->mm != gw_mm) {
		/* 不能继续 —— vm_mmap 会因为 current->mm 为空返回 -EACCES */
		gw_addr = (unsigned long)-EACCES;
		f_unuse_mm(gw_mm);
		return;
	}

	/*
	 * 先只请求 RW。上一版带 PROT_EXEC 时 vm_mmap 返回 -EACCES，
	 * 而 mm/mmap.c 里匿名映射路径唯一的 EACCES 来源是
	 *     error = security_mmap_addr(addr);
	 * 也就是 SELinux 的 execmem 检查。先用 RW 确认是不是这一条。
	 */
	addr = f_vm_mmap(NULL, 0, PAGE_SIZE,
			 PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, 0);

	pr_info(GHOST_TAG ": vm_mmap(RW, 4096) = %px\n", (void *)addr);

	if (IS_ERR_VALUE(addr) && rwx_probe) {
		pr_info(GHOST_TAG ": 再试一次带 PROT_EXEC ...\n");
		addr = f_vm_mmap(NULL, 0, PAGE_SIZE,
				 PROT_READ | PROT_WRITE | PROT_EXEC,
				 MAP_PRIVATE | MAP_ANONYMOUS, 0);
		pr_info(GHOST_TAG ": vm_mmap(RWX, 4096) = %px\n", (void *)addr);
	}

	f_unuse_mm(gw_mm);

	gw_addr = addr;
}

/* 在内核线程上下文里：把那一页还回去 */
static void ghost_unmap_fn(struct work_struct *work)
{
	if (IS_ERR_VALUE(gw_addr) || !gw_addr)
		return;

	f_use_mm(gw_mm);
	f_vm_munmap(gw_addr, PAGE_SIZE);
	f_unuse_mm(gw_mm);
}

static int __init ghost_p2b_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned char rbuf[32];
	int n;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	if (target_pid <= 0) {
		pr_err(GHOST_TAG ": 需要 target_pid\n");
		return 0;
	}

	f_find_vpid = (fn_find_vpid)ghost_lookup("find_vpid");
	f_pid_task = (fn_pid_task)ghost_lookup("pid_task");
	f_get_task_mm = (fn_get_task_mm)ghost_lookup("get_task_mm");
	f_mmput = (fn_mmput)ghost_lookup("mmput");
	f_apvm = (fn_apvm)ghost_lookup("access_process_vm");
	f_use_mm = (fn_use_mm)ghost_lookup("kthread_use_mm");
	f_unuse_mm = (fn_unuse_mm)ghost_lookup("kthread_unuse_mm");
	f_vm_mmap = (fn_vm_mmap)ghost_lookup("vm_mmap");
	f_vm_munmap = (fn_vm_munmap)ghost_lookup("vm_munmap");
	f_queue_work_on = (fn_queue_work_on)ghost_lookup("queue_work_on");
	f_flush_work = (fn_flush_work)ghost_lookup("flush_work");

	if (!f_find_vpid || !f_pid_task || !f_get_task_mm || !f_mmput ||
	    !f_apvm || !f_use_mm || !f_unuse_mm || !f_vm_mmap ||
	    !f_vm_munmap || !f_queue_work_on || !f_flush_work) {
		pr_err(GHOST_TAG ": 符号缺失\n");
		return 0;
	}
	pr_info(GHOST_TAG ": 符号全部解析成功\n");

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
	pr_info(GHOST_TAG ": 目标 = %s(%d)  mm=%px\n", task->comm, task->pid, mm);

	/* ---- 1) 内核线程里映射一页 ---- */
	INIT_WORK(&ghost_map_work, ghost_map_fn);
	f_queue_work_on(WORK_CPU_UNBOUND, system_wq, &ghost_map_work);
	f_flush_work(&ghost_map_work);

	if (IS_ERR_VALUE(gw_addr) || !gw_addr) {
		pr_err(GHOST_TAG ": vm_mmap 失败, 返回 %px\n", (void *)gw_addr);
		f_mmput(mm);
		return 0;
	}
	pr_info(GHOST_TAG ": 在目标里映射到 %px (RWX, 4096 字节)\n",
		(void *)gw_addr);

	/* ---- 2) 写入标记 ---- */
	n = f_apvm(task, gw_addr, (void *)(uintptr_t)GHOST_MARK,
		   sizeof(GHOST_MARK), FOLL_WRITE | FOLL_FORCE);
	if (n < 0) {
		pr_err(GHOST_TAG ": 写入失败: %d\n", n);
	} else {
		pr_info(GHOST_TAG ": 写入 %d 字节\n", n);

		/* ---- 3) 读回校验 ---- */
		memset(rbuf, 0, sizeof(rbuf));
		n = f_apvm(task, gw_addr, rbuf, sizeof(GHOST_MARK), FOLL_FORCE);
		if (n > 0) {
			pr_info(GHOST_TAG ": 读回 %d 字节: %*phN\n", n, n, rbuf);
			if (!memcmp(rbuf, GHOST_MARK, sizeof(GHOST_MARK)))
				pr_info(GHOST_TAG ": OK 写入读回一致 —— 跨进程写成功\n");
			else
				pr_warn(GHOST_TAG ": 读回内容和写入不一致\n");
		} else {
			pr_err(GHOST_TAG ": 读回失败: %d\n", n);
		}
	}

	/* ---- 4) 清掉这一页，不留痕迹 ---- */
	INIT_WORK(&ghost_unmap_work, ghost_unmap_fn);
	f_queue_work_on(WORK_CPU_UNBOUND, system_wq, &ghost_unmap_work);
	f_flush_work(&ghost_unmap_work);
	pr_info(GHOST_TAG ": 已 unmap %px\n", (void *)gw_addr);

	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p2b_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p2b_init);
module_exit(ghost_p2b_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P2b: write into target process via workqueue + kthread_use_mm");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
