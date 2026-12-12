// ghost/kernel/ghost_p3.c —— P3 阶段1：内核 syscall 代理
//
// P1/P2 的能力：
//   P1  内核改 /proc/<pid>/maps 的输出（kretprobe seq_read）
//   P2  在目标进程里 mmap + 写入 + 读回 + 写穿只读代码段
//
// 本步验证「内核直接改 syscall 行为」—— 目标进程一个字节都不动。
// 隐蔽性最高的一层：maps 零新段、代码段 CRC 不变、ArtMethod 不碰、
// 不用 ptrace、不建线程、不开 fd。
//
// ★ 为什么所有内核函数都走 kallsyms 而不是直接引用：
//   set_memory_rw / set_memory_ro 在 kallsyms 里看得见，但**没有 EXPORT_SYMBOL**。
//   直接引用编译能过，insmod 时会报 "Unknown symbol set_memory_rw (err -2)"。
//   这是一个很容易踩的坑：符号存在 ≠ 模块能链接。
//   统一改成 register_kprobe 取地址 + 函数指针调用，就绕开了导出限制。
//
// ★ 为什么先拿 finit_module 做验证：
//   这个 syscall 只有 insmod 会调。hook 它让它返回 -EPERM，就能用
//   「再 insmod 一个模块应该失败」验证 hook 生效，且绝不波及系统其它部分。
//
// 用法：insmod ghost_p3.ko
// 验证：再 insmod 任何模块 -> -EPERM，dmesg 里有拦截记录
// 恢复：rmmod ghost_p3

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/unistd.h>

#define GHOST_TAG "ghost_p3"

typedef long (*syscall_fn_t)(const struct pt_regs *regs);
typedef int (*fn_set_memory)(unsigned long addr, int numpages);

static unsigned long *p_sys_call_table;
static syscall_fn_t orig_finit_module;
static fn_set_memory f_set_memory_rw;
static fn_set_memory f_set_memory_ro;
static int hooked;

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

/* 我们的 handler：只拦 finit_module */
static long ghost_finit_module(const struct pt_regs *regs)
{
	pr_info(GHOST_TAG ": finit_module 被拦截  comm=%s pid=%d\n",
		current->comm, current->pid);
	return -EPERM;
}

/* 解开 / 恢复 sys_call_table 所在页的只读属性 */
static int ghost_unlock(unsigned long addr, int rw)
{
	unsigned long page = addr & PAGE_MASK;
	int npages = 1;

	if ((addr & ~PAGE_MASK) + sizeof(unsigned long) > PAGE_SIZE)
		npages = 2;

	if (rw)
		return f_set_memory_rw(page, npages);
	return f_set_memory_ro(page, npages);
}

static int __init ghost_p3_init(void)
{
	unsigned long table_addr;
	int err;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	p_sys_call_table = (unsigned long *)ghost_lookup("sys_call_table");
	f_set_memory_rw = (fn_set_memory)ghost_lookup("set_memory_rw");
	f_set_memory_ro = (fn_set_memory)ghost_lookup("set_memory_ro");

	if (!p_sys_call_table) {
		pr_err(GHOST_TAG ": 找不到 sys_call_table\n");
		return 0;
	}
	if (!f_set_memory_rw || !f_set_memory_ro) {
		pr_err(GHOST_TAG ": 找不到 set_memory_rw/ro (rw=%px ro=%px)\n",
		       (void *)f_set_memory_rw, (void *)f_set_memory_ro);
		return 0;
	}

	table_addr = (unsigned long)p_sys_call_table;
	pr_info(GHOST_TAG ": sys_call_table @ %px\n", (void *)table_addr);
	pr_info(GHOST_TAG ": set_memory_rw=%px set_memory_ro=%px\n",
		(void *)f_set_memory_rw, (void *)f_set_memory_ro);

	err = ghost_unlock(table_addr, 1);
	if (err) {
		pr_err(GHOST_TAG ": 解除只读失败: %d\n", err);
		return 0;
	}
	pr_info(GHOST_TAG ": 已临时解除只读\n");

	orig_finit_module = (syscall_fn_t)p_sys_call_table[__NR_finit_module];
	p_sys_call_table[__NR_finit_module] = (unsigned long)ghost_finit_module;
	hooked = 1;

	pr_info(GHOST_TAG ": finit_module[%d]: %px -> %px\n",
		__NR_finit_module, (void *)orig_finit_module,
		(void *)ghost_finit_module);

	err = ghost_unlock(table_addr, 0);
	if (err)
		pr_warn(GHOST_TAG ": 恢复只读失败: %d\n", err);
	else
		pr_info(GHOST_TAG ": 已恢复只读\n");

	pr_info(GHOST_TAG ": 现在再 insmod 任何模块都会被拒绝\n");
	return 0;
}

static void __exit ghost_p3_exit(void)
{
	unsigned long table_addr = (unsigned long)p_sys_call_table;
	int err;

	pr_info(GHOST_TAG ": bye, 恢复 syscall 表\n");

	if (hooked && p_sys_call_table && orig_finit_module) {
		err = ghost_unlock(table_addr, 1);
		if (!err) {
			p_sys_call_table[__NR_finit_module] =
				(unsigned long)orig_finit_module;
			ghost_unlock(table_addr, 0);
			pr_info(GHOST_TAG ": finit_module 已还原\n");
		} else {
			pr_err(GHOST_TAG ": 无法解开只读，表未还原！\n");
		}
		hooked = 0;
	}
	pr_info(GHOST_TAG ": done\n");
}

module_init(ghost_p3_init);
module_exit(ghost_p3_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P3-1: kernel syscall proxy via sys_call_table");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.1");
