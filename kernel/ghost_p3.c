// ghost/kernel/ghost_p3.c —— P3：内核 syscall 代理
//
// 隐蔽性最高的一层：目标进程一个字节都不动。
//   maps 零新段 / 代码段 CRC 不变 / ArtMethod 不碰 / 无 ptrace / 无新线程 fd
//
// ============================================================
// 方案演进记录（两次否决，都在设备上实测过）
// ============================================================
//
// 尝试 1：直接改 sys_call_table[__NR_finit_module]
//   失败：sys_call_table 在 .rodata，模块无法直接写。
//
// 尝试 2：set_memory_rw 临时解除只读再写
//   失败：set_memory_rw 返回 -EINVAL。
//   arm64 的 change_memory_common() 里有
//       area = find_vm_area((void *)start);
//       if (!area) return -EINVAL;
//   find_vm_area() 只认 vmalloc / module_alloc 区。sys_call_table 属于内核
//   镜像的直接映射区，查不到 vm_area，直接 EINVAL。
//   结论：set_memory_* 改不了内核镜像的 rodata，硬改只能手工改 PTE。
//
// 尝试 3（采用）：kretprobe 挂 __arm64_sys_finit_module，改返回值
//   理由：syscall handler 是通过 sys_call_table 间接调用的，LTO 内联不到，
//   kretprobe 能可靠挂上；不需要写任何只读内存；卸载即恢复。
//   这正是「内核代理」的本质：不改目标，不改内核代码，只在系统调用返回时
//   把结果换掉。
//
// ============================================================
// 为什么拿 finit_module 做验证
// ============================================================
//   这个 syscall 只有 insmod 会调。让它返回 -EPERM，就能用
//   「再 insmod 一个模块应该失败」验证代理生效，且绝不波及系统其它部分。
//   如果一上来就 hook read/openat，一次写错就是整机卡死。
//
// 用法：insmod ghost_p3.ko
// 验证：再 insmod 任何模块 -> -EPERM
// 恢复：rmmod ghost_p3

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p3"

static struct kretprobe ghost_krp;
static int hooked;

/*
 * 在系统调用返回点改返回值。
 * __arm64_sys_finit_module 的返回值放在 regs->regs[0]（即 x0），
 * 在这里把它换成 -EPERM，调用者（syscall 层）看到的就是 EPERM。
 */
static int ghost_finit_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	long orig = (long)regs->regs[0];

	pr_info(GHOST_TAG ": finit_module 被拦截 comm=%s pid=%d 原返回值=%ld\n",
		current->comm, current->pid, orig);

	regs->regs[0] = -EPERM;
	return 0;
}

/* 入口处只做计数与记录，不阻止原函数执行 */
static int ghost_finit_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return 0;
}

static int __init ghost_p3_init(void)
{
	int err;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	memset(&ghost_krp, 0, sizeof(ghost_krp));
	ghost_krp.kp.symbol_name = "__arm64_sys_finit_module";
	ghost_krp.entry_handler = ghost_finit_entry;
	ghost_krp.handler = ghost_finit_ret;
	ghost_krp.maxactive = 16;

	err = register_kretprobe(&ghost_krp);
	if (err) {
		pr_err(GHOST_TAG ": register_kretprobe(__arm64_sys_finit_module) 失败: %d\n",
		       err);
		return 0;
	}
	hooked = 1;

	pr_info(GHOST_TAG ": kretprobe 已挂在 __arm64_sys_finit_module\n");
	pr_info(GHOST_TAG ": 现在再 insmod 任何模块都会被换成 -EPERM\n");
	pr_info(GHOST_TAG ": rmmod ghost_p3 即恢复\n");
	return 0;
}

static void __exit ghost_p3_exit(void)
{
	if (hooked) {
		unregister_kretprobe(&ghost_krp);
		hooked = 0;
		pr_info(GHOST_TAG ": kretprobe 已卸载，finit_module 恢复正常\n");
	}
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p3_init);
module_exit(ghost_p3_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P3: kernel syscall proxy (kretprobe on __arm64_sys_finit_module)");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.2.0");
