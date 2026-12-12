// ghost/kernel/ghost_p2c.c —— P2c 阶段1：验证能否写穿目标进程的只读代码段
//
// P2b 已证明（设备实测）：
//   kthread_use_mm 在 workqueue 里正常工作，current->mm 切换到目标
//   vm_mmap(RW) 成功，写入 GHOST-P2B-OK 并读回一致
//   PROT_EXEC 被 SELinux execmem 拒绝 -> 不注入 shellcode，改走 inline hook
//
// inline hook 的核心前提是「能改写目标已经在执行的代码段」。
// 代码段是 r-xp，普通写入会被拒。内核里 access_process_vm 带 FOLL_FORCE
// 可以临时给页加写权限（ptrace 写代码就是这个原理，只是我们没 ptrace）。
//
// ★ 本步的零风险技巧：
//   读出目标代码段前 N 字节，然后「把完全相同的字节写回去」。
//   - 写入成功  -> 证明 FOLL_FORCE 写穿只读页可行（这正是我们要的能力）
//   - 内容不变  -> 目标进程的代码一个比特都没被改动
//   - 读回比对  -> 确认写入路径真的走通了，不是静默失败
//
// 用法：insmod ghost_p2c.ko target_pid=14979

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p2c"
#define PROBE_LEN 16

typedef struct pid *(*fn_find_vpid)(int nr);
typedef struct task_struct *(*fn_pid_task)(struct pid *pid, enum pid_type type);
typedef struct mm_struct *(*fn_get_task_mm)(struct task_struct *task);
typedef void (*fn_mmput)(struct mm_struct *mm);
typedef int (*fn_apvm)(struct task_struct *tsk, unsigned long addr,
		       void *buf, int len, unsigned int gup_flags);

static fn_apvm f_apvm;

static int target_pid;
module_param(target_pid, int, 0444);
MODULE_PARM_DESC(target_pid, "pid whose text segment we probe");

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

static int __init ghost_p2c_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned char orig[PROBE_LEN];
	unsigned char after[PROBE_LEN];
	unsigned long addr;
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

	if (!f_find_vpid || !f_pid_task || !f_get_task_mm || !f_mmput || !f_apvm) {
		pr_err(GHOST_TAG ": 符号缺失\n");
		return 0;
	}
	pr_info(GHOST_TAG ": 符号解析成功\n");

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

	addr = mm->start_code;
	pr_info(GHOST_TAG ": 目标 = %s(%d)  text=%px..%px\n",
		task->comm, task->pid, (void *)mm->start_code,
		(void *)mm->end_code);

	/* ---- 1) 先读出原始字节 ---- */
	memset(orig, 0, sizeof(orig));
	n = f_apvm(task, addr, orig, PROBE_LEN, FOLL_FORCE);
	if (n <= 0) {
		pr_err(GHOST_TAG ": 读取失败: %d\n", n);
		goto out;
	}
	pr_info(GHOST_TAG ": 原始 %d 字节: %*phN\n", n, n, orig);

	/* ---- 2) 把「完全相同的字节」写回去（零副作用） ---- */
	n = f_apvm(task, addr, orig, PROBE_LEN, FOLL_WRITE | FOLL_FORCE);
	if (n <= 0) {
		pr_err(GHOST_TAG ": ❌ 写入只读代码段失败: %d"
			"（FOLL_FORCE 不可用，inline hook 这条路要走别的办法）\n", n);
		goto out;
	}
	pr_info(GHOST_TAG ": 写入返回 %d 字节\n", n);

	/* ---- 3) 读回比对 ---- */
	memset(after, 0, sizeof(after));
	n = f_apvm(task, addr, after, PROBE_LEN, FOLL_FORCE);
	if (n <= 0) {
		pr_err(GHOST_TAG ": 读回失败: %d\n", n);
		goto out;
	}
	pr_info(GHOST_TAG ": 写回后 %d 字节: %*phN\n", n, n, after);

	if (!memcmp(orig, after, PROBE_LEN))
		pr_info(GHOST_TAG ": ✅ 代码段可写且内容未变 —— inline hook 的前提成立\n");
	else
		pr_warn(GHOST_TAG ": ⚠ 读回与原始不一致！目标代码被改动了\n");

out:
	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p2c_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p2c_init);
module_exit(ghost_p2c_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P2c-1: verify FOLL_FORCE can write target text segment");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
