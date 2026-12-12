// ghost/kernel/ghost_p2.c —— P2a：跨进程读内存（只读，零风险）
//
// 目标：证明我们能拿到目标进程的地址空间并读取它的内存。
//
// 一旦这个通了，P2b 就是把 access_process_vm 的 FOLL_WRITE 打开（写入），
// 再用 vm_mmap + kthread_use_mm 在目标进程里落地载荷。
//
// 这一步只读，不改任何东西。读失败也只是返回错误码，不会影响目标进程。
//
// 验证：insmod ghost_p2.ko target_pid=<微信pid>
//       dmesg 里应该看到从 mm->start_code 读出的 16 字节，前 4 个是 7f 45 4c 46
//
// 关于 put_task_struct：
//   这个符号在 LTO 内核里被消除了。改用 find_vpid + pid_task —— 它们的返回值
//   不持有引用，所以不需要 put_task_struct，也就绕开了这个缺失的符号。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p2"

typedef struct pid *(*fn_find_vpid)(int nr);
typedef struct task_struct *(*fn_pid_task)(struct pid *pid, enum pid_type type);
typedef struct mm_struct *(*fn_get_task_mm)(struct task_struct *task);
typedef void (*fn_mmput)(struct mm_struct *mm);
typedef int (*fn_access_process_vm)(struct task_struct *tsk, unsigned long addr,
				    void *buf, int len, unsigned int gup_flags);

static int target_pid;
module_param(target_pid, int, 0444);
MODULE_PARM_DESC(target_pid, "pid whose memory we want to read");

/* 用 kprobe 取任意符号地址（kallsyms_lookup_name 本身也要这样拿） */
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

static int __init ghost_p2_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	fn_access_process_vm f_apvm;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned char buf[16] = { 0 };
	unsigned long addr;
	int n;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	if (target_pid <= 0) {
		pr_err(GHOST_TAG ": 需要 target_pid，例如 insmod ghost_p2.ko target_pid=14979\n");
		return 0;
	}

	f_find_vpid = (fn_find_vpid)ghost_lookup("find_vpid");
	f_pid_task = (fn_pid_task)ghost_lookup("pid_task");
	f_get_task_mm = (fn_get_task_mm)ghost_lookup("get_task_mm");
	f_mmput = (fn_mmput)ghost_lookup("mmput");
	f_apvm = (fn_access_process_vm)ghost_lookup("access_process_vm");

	if (!f_find_vpid || !f_pid_task || !f_get_task_mm || !f_mmput || !f_apvm) {
		pr_err(GHOST_TAG ": 符号解析失败 find_vpid=%px pid_task=%px "
		       "get_task_mm=%px mmput=%px access_process_vm=%px\n",
		       (void *)f_find_vpid, (void *)f_pid_task,
		       (void *)f_get_task_mm, (void *)f_mmput, (void *)f_apvm);
		return 0;
	}
	pr_info(GHOST_TAG ": 符号全部解析成功\n");

	p = f_find_vpid(target_pid);
	if (!p) {
		pr_err(GHOST_TAG ": find_vpid(%d) 失败，进程不存在？\n", target_pid);
		return 0;
	}

	task = f_pid_task(p, PIDTYPE_PID);
	if (!task) {
		pr_err(GHOST_TAG ": pid_task 返回空\n");
		return 0;
	}
	pr_info(GHOST_TAG ": 目标 = %s(%d)\n", task->comm, task->pid);

	mm = f_get_task_mm(task);
	if (!mm) {
		pr_err(GHOST_TAG ": 该进程没有 mm（内核线程？）\n");
		return 0;
	}

	pr_info(GHOST_TAG ": mm = %px\n", mm);
	pr_info(GHOST_TAG ": start_code=%px end_code=%px\n",
		(void *)mm->start_code, (void *)mm->end_code);
	pr_info(GHOST_TAG ": start_data=%px start_stack=%px\n",
		(void *)mm->start_data, (void *)mm->start_stack);

	/* 读代码段开头 16 字节，期望是 ELF header：7f 45 4c 46 */
	addr = mm->start_code;
	n = f_apvm(task, addr, buf, sizeof(buf), FOLL_FORCE);
	if (n < 0) {
		pr_err(GHOST_TAG ": access_process_vm(%px) 失败: %d\n",
		       (void *)addr, n);
	} else {
		pr_info(GHOST_TAG ": 从 %px 读了 %d 字节: %*phN\n",
			(void *)addr, n, n, buf);
		if (n >= 4 && buf[0] == 0x7f && buf[1] == 'E' &&
		    buf[2] == 'L' && buf[3] == 'F')
			pr_info(GHOST_TAG ": ✅ ELF magic 校验通过 —— 跨进程读成功\n");
		else
			pr_warn(GHOST_TAG ": ⚠ 读到了数据但不是 ELF magic，"
				"可能 mm->start_code 偏移不对\n");
	}

	/* 再读一次栈顶，验证另一个区域 */
	if (mm->start_stack) {
		memset(buf, 0, sizeof(buf));
		n = f_apvm(task, mm->start_stack - 16, buf, sizeof(buf), FOLL_FORCE);
		pr_info(GHOST_TAG ": 从 stack(%px) 读了 %d 字节: %*phN\n",
			(void *)(mm->start_stack - 16), n, n > 0 ? n : 0, buf);
	}

	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p2_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p2_init);
module_exit(ghost_p2_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P2a: cross-process memory read proof");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
