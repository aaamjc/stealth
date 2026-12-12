// ghost/kernel/ghost_maps.c  —— P1a：只观测，不改数据
//
// 目标：证明我们能可靠地识别「某个进程正在读 /proc/<pid>/maps」。
//
// 为什么同时挂两个点：
//   Android 内核是 +lto 编译的。第一次只挂 vfs_read 时 reads=0 —— 说明这个
//   导出符号虽然还在 kallsyms 里，但函数体已经被内联进调用者，那个地址上的
//   out-of-line 副本永远不会被执行。
//   seq_read 不一样：它通过 file->f_op->read 间接调用，LTO 内联不到，是可靠挂点。
//
// 为什么每个 probe 一套 handler：
//   struct kretprobe_instance 的字段在不同内核分支上不一致（没有 rp 成员），
//   所以不靠「从 ri 反查是哪个 probe」，而是让 handler 函数本身携带索引。
//
// 为什么用 kretprobe：
//   改 buffer 需要知道"实际读了多少字节"，那是返回值，只有返回点才拿得到。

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
#define GHOST_MAX_PROBES 2

struct ghost_read_args {
	struct file *file;
	char __user *buf;
	size_t count;
	loff_t *pos;
	bool is_maps;
};

static struct kretprobe ghost_krps[GHOST_MAX_PROBES];
static atomic64_t ghost_hits[GHOST_MAX_PROBES];
static atomic64_t ghost_maps_hits[GHOST_MAX_PROBES];
static const char *ghost_probe_names[GHOST_MAX_PROBES];
static bool ghost_registered[GHOST_MAX_PROBES];
static int ghost_nprobes;

/* 判断 file 是不是 /proc/<pid>/maps。只比 dentry 名字，不碰 procfs 私有结构。 */
static bool ghost_is_maps_file(struct file *file)
{
	struct dentry *dentry;
	const char *name;

	if (!file)
		return false;

	dentry = file->f_path.dentry;
	if (!dentry)
		return false;

	name = dentry->d_name.name;
	return name && strcmp(name, "maps") == 0;
}

static int ghost_entry_common(struct kretprobe_instance *ri, struct pt_regs *regs,
			      int idx)
{
	struct ghost_read_args *args = (struct ghost_read_args *)ri->data;

	args->file = (struct file *)regs->regs[0];
	args->buf = (char __user *)regs->regs[1];
	args->count = (size_t)regs->regs[2];
	args->pos = (loff_t *)regs->regs[3];
	args->is_maps = ghost_is_maps_file(args->file);

	atomic64_inc(&ghost_hits[idx]);
	return 0;	/* 0 = 继续执行原函数 */
}

static int ghost_ret_common(struct kretprobe_instance *ri, struct pt_regs *regs,
			    int idx)
{
	struct ghost_read_args *args = (struct ghost_read_args *)ri->data;
	long ret = (long)regs->regs[0];

	if (!args->is_maps || ret <= 0)
		return 0;

	atomic64_inc(&ghost_maps_hits[idx]);

	/* P1a 只汇报。P1b 在这里做 memmove + VmRSS 校正。 */
	pr_info(GHOST_TAG ": [%s] maps read by %s(%d) count=%zu ret=%ld\n",
		ghost_probe_names[idx], current->comm, current->pid,
		args->count, ret);

	return 0;
}

/* 每个 probe 一对独立 handler，索引编译期固定 */
#define GHOST_HANDLERS(n)						\
	static int ghost_entry_##n(struct kretprobe_instance *ri,	\
				   struct pt_regs *regs)		\
	{								\
		return ghost_entry_common(ri, regs, n);			\
	}								\
	static int ghost_ret_##n(struct kretprobe_instance *ri,		\
				 struct pt_regs *regs)			\
	{								\
		return ghost_ret_common(ri, regs, n);			\
	}

GHOST_HANDLERS(0)
GHOST_HANDLERS(1)

static void ghost_setup_probe(int i, const char *sym,
			      kretprobe_entry_handler_t entry,
			      kretprobe_handler_t ret)
{
	memset(&ghost_krps[i], 0, sizeof(ghost_krps[i]));
	ghost_krps[i].kp.symbol_name = sym;
	ghost_krps[i].entry_handler = entry;
	ghost_krps[i].handler = ret;
	ghost_krps[i].data_size = sizeof(struct ghost_read_args);
	ghost_krps[i].maxactive = 64;
	ghost_probe_names[i] = sym;
}

static int __init ghost_maps_init(void)
{
	int i, err;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	ghost_nprobes = 2;
	ghost_setup_probe(0, "seq_read", ghost_entry_0, ghost_ret_0);
	ghost_setup_probe(1, "vfs_read", ghost_entry_1, ghost_ret_1);

	for (i = 0; i < ghost_nprobes; i++) {
		err = register_kretprobe(&ghost_krps[i]);
		if (err) {
			pr_err(GHOST_TAG ": register_kretprobe(%s) failed: %d\n",
			       ghost_probe_names[i], err);
			ghost_probe_names[i] = "(failed)";
			ghost_registered[i] = false;
		} else {
			pr_info(GHOST_TAG ": kretprobe on %s installed\n",
				ghost_probe_names[i]);
			ghost_registered[i] = true;
		}
	}

	pr_info(GHOST_TAG ": 读 /proc/self/maps 应能看到记录\n");
	return 0;
}

static void __exit ghost_maps_exit(void)
{
	int i;

	for (i = 0; i < ghost_nprobes; i++) {
		if (ghost_registered[i])
			unregister_kretprobe(&ghost_krps[i]);
	}

	for (i = 0; i < ghost_nprobes; i++) {
		pr_info(GHOST_TAG ": bye [%s] total=%lld maps=%lld\n",
			ghost_probe_names[i],
			(long long)atomic64_read(&ghost_hits[i]),
			(long long)atomic64_read(&ghost_maps_hits[i]));
	}
}

module_init(ghost_maps_init);
module_exit(ghost_maps_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P1a: detect /proc/<pid>/maps reads (multi kretprobe)");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.2");
