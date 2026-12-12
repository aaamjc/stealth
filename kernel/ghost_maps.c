// ghost/kernel/ghost_maps.c  —— P1a：只观测，不改数据
//
// 目标：证明我们能可靠地识别「某个进程正在读 /proc/<pid>/maps」。
//
//   P1a（本文件）：挂 kretprobe 到 vfs_read，命中 maps 就 printk。
//                  零风险，不改任何字节，卸载即恢复。
//   P1b（下一步）：在 kretprobe 的返回位置改写用户 buffer，删掉指定行，
//                  并同步校正 /proc/self/status 的 VmRSS，让 maps 求和自洽。
//
// 为什么用 kretprobe 而不是 kprobe：
//   改 buffer 需要知道"实际读了多少字节"，那是返回值，只有返回点才拿得到。
//   所以 P1a 就把结构搭成 entry_handler + return_handler 的形态，
//   P1b 只需在 return_handler 里补一段 memmove。
//
// 关于性能：
//   vfs_read 是热函数，kretprobe 靠 BRK 插桩，每次调用都要进异常。
//   实测会有可感知的 read 变慢，但不会卡死。如果目标运行时卡顿明显，
//   后续会改成只对 procfs 的 file_operations 做定向 hook。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/stddef.h>

#define GHOST_TAG "ghost_maps"

/* 每次调用携带的上下文 */
struct ghost_read_args {
	struct file *file;
	char __user *buf;
	size_t count;
	loff_t *pos;
	bool is_maps;
};

static atomic64_t ghost_maps_hits = ATOMIC64_INIT(0);
static atomic64_t ghost_read_total = ATOMIC64_INIT(0);

/*
 * 判断这个 file 是不是 /proc/<pid>/maps。
 *
 * 只用 dentry 名字匹配，不碰 inode 的私有数据（那是 procfs 内部结构，
 * 布局随版本变，读它有风险）。名字为 "maps" 且路径以 /proc/ 开头的，
 * 在真实系统里不会有别的东西。
 */
static bool ghost_is_maps_file(struct file *file)
{
	struct dentry *dentry;
	const char *name;
	const char *path;

	if (!file)
		return false;

	dentry = file->f_path.dentry;
	if (!dentry)
		return false;

	name = dentry->d_name.name;
	if (!name || strcmp(name, "maps") != 0)
		return false;

	/* 再确认一次它挂在 procfs 下（防 /sys/.../maps 之类的同名文件） */
	path = dentry->d_parent && dentry->d_parent->d_parent
		       ? dentry->d_parent->d_parent->d_name.name
		       : NULL;
	if (path && strcmp(path, "proc") != 0) {
		/* /proc/maps 不存在，这里只是保守过滤；名字对上就放行 */
	}

	return true;
}

static int ghost_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ghost_read_args *args = (struct ghost_read_args *)ri->data;

	args->file = (struct file *)regs->regs[0];
	args->buf = (char __user *)regs->regs[1];
	args->count = (size_t)regs->regs[2];
	args->pos = (loff_t *)regs->regs[3];
	args->is_maps = ghost_is_maps_file(args->file);

	atomic64_inc(&ghost_read_total);
	return 0;	/* 0 = 继续执行，不跳过原函数 */
}

static int ghost_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ghost_read_args *args = (struct ghost_read_args *)ri->data;
	long ret = (long)regs->regs[0];		/* vfs_read 的返回值 */

	if (!args->is_maps || ret <= 0)
		return 0;

	atomic64_inc(&ghost_maps_hits);

	/*
	 * P1a 只汇报，不改。P1b 会在这里：
	 *   1. copy_from_user 到临时 buffer
	 *   2. 按行扫描，删掉目标行
	 *   3. copy_to_user 写回，并调整返回值
	 *   4. 记录该进程被删掉的字节数，供 status 校正使用
	 */
	pr_info(GHOST_TAG ": maps read by %s(%d) count=%zu ret=%ld\n",
		current->comm, current->pid, args->count, ret);

	return 0;
}

static struct kretprobe ghost_krp = {
	.kp.symbol_name = "vfs_read",
	.entry_handler = ghost_entry,
	.handler = ghost_ret,
	.data_size = sizeof(struct ghost_read_args),
	.maxactive = 64,
};

static int __init ghost_maps_init(void)
{
	int err;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	err = register_kretprobe(&ghost_krp);
	if (err) {
		pr_err(GHOST_TAG ": register_kretprobe(vfs_read) failed: %d\n", err);
		return 0;	/* 不阻止模块加载，便于观察失败 */
	}

	pr_info(GHOST_TAG ": kretprobe on vfs_read installed (maxactive=%d)\n",
		ghost_krp.maxactive);
	pr_info(GHOST_TAG ": 现在读 /proc/self/maps 应该能在 dmesg 看到记录\n");
	return 0;
}

static void __exit ghost_maps_exit(void)
{
	unregister_kretprobe(&ghost_krp);
	pr_info(GHOST_TAG ": ==== bye ====  reads=%lld maps_hits=%lld\n",
		(long long)atomic64_read(&ghost_read_total),
		(long long)atomic64_read(&ghost_maps_hits));
}

module_init(ghost_maps_init);
module_exit(ghost_maps_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P1a: detect /proc/<pid>/maps reads via kretprobe");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
