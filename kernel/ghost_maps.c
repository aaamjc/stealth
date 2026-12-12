// ghost/kernel/ghost_maps.c  —— P1b：真正改写 maps 输出
//
// P1a 已验证（设备实测）：
//   insmod ghost_maps -> seq_read 命中 7573 次，其中 18 次是 /proc/<pid>/maps
//   vfs_read 命中 0 次  -> 该符号被 LTO 内联，函数体不会被执行
//   一份 maps 被分 7 次读完（count=4096）
//
// 本版开始真正改数据，采用「等长替换」：
//   把命中目标字符串的整行用空格覆盖，保留 '\n'。
//   长度不变 -> seq_read 的返回值不变 -> f_pos / m->count 保持一致 -> 零副作用。
//
//   为什么不直接删行：seq_read 用 f_pos 跟踪位置，返回更少的字节会让后续读
//   错位甚至死循环。等长替换是唯一不碰内部状态的做法。
//   代价是 maps 里留下空行；后续版本可替换成一条合法的假行。
//
// 用法：insmod ghost_maps.ko target=lspd
//       不传 target 则只观测（等同 P1a）。
//
// 验证：cat /proc/self/maps | grep lspd   -> 应该什么都 grep 不到

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/stddef.h>

#define GHOST_TAG "ghost_maps"
#define GHOST_MAX_PROBES 2
#define GHOST_MAX_BUF 8192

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
static atomic64_t ghost_lines_scrubbed = ATOMIC64_INIT(0);
static const char *ghost_probe_names[GHOST_MAX_PROBES];
static bool ghost_registered[GHOST_MAX_PROBES];
static int ghost_nprobes;

/* 要抹掉的子串。insmod ghost_maps.ko target=lspd 指定；为空则只观测。 */
static char *target = "";
module_param(target, charp, 0644);
MODULE_PARM_DESC(target, "substring to scrub from /proc/<pid>/maps lines");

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
	return 0;
}

/*
 * 在这一块数据里，把含 target 的整行用空格覆盖（保留换行符）。
 * 返回被抹掉的行数。长度严格不变。
 */
static int ghost_scrub_block(char *kbuf, size_t len, const char *needle)
{
	size_t nlen = strlen(needle);
	char *p = kbuf;
	char *end = kbuf + len;
	int scrubbed = 0;

	if (!nlen)
		return 0;

	while (p < end) {
		char *nl = memchr(p, '\n', end - p);
		size_t line_len = nl ? (size_t)(nl - p) : (size_t)(end - p);

		if (line_len > 0 && strnstr(p, needle, line_len)) {
			/* 只覆盖行内容，'\n' 原样保留 */
			memset(p, ' ', line_len);
			scrubbed++;
		}

		if (!nl)
			break;
		p = nl + 1;
	}
	return scrubbed;
}

static int ghost_ret_common(struct kretprobe_instance *ri, struct pt_regs *regs,
			    int idx)
{
	struct ghost_read_args *args = (struct ghost_read_args *)ri->data;
	long ret = (long)regs->regs[0];
	char *kbuf;
	int scrubbed;

	if (!args->is_maps || ret <= 0)
		return 0;

	atomic64_inc(&ghost_maps_hits[idx]);

	if (!target || !target[0]) {
		/* 只观测模式 */
		pr_info(GHOST_TAG ": [%s] maps read by %s(%d) count=%zu ret=%ld\n",
			ghost_probe_names[idx], current->comm, current->pid,
			args->count, ret);
		return 0;
	}

	if (ret > GHOST_MAX_BUF)
		return 0;

	kbuf = kmalloc(ret + 1, GFP_KERNEL);
	if (!kbuf)
		return 0;

	if (copy_from_user(kbuf, args->buf, ret)) {
		kfree(kbuf);
		return 0;
	}
	kbuf[ret] = '\0';

	scrubbed = ghost_scrub_block(kbuf, (size_t)ret, target);
	if (scrubbed > 0) {
		if (copy_to_user(args->buf, kbuf, ret)) {
			pr_err(GHOST_TAG ": copy_to_user failed\n");
		} else {
			atomic64_add(scrubbed, &ghost_lines_scrubbed);
			pr_info(GHOST_TAG ": scrubbed %d line(s) for %s(%d)\n",
				scrubbed, current->comm, current->pid);
		}
	}

	kfree(kbuf);
	return 0;	/* 返回值不动 —— 长度没变，seq_file 状态保持一致 */
}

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
			      kretprobe_handler_t entry,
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

	pr_info(GHOST_TAG ": ==== loaded (v0.2.0) ====\n");
	pr_info(GHOST_TAG ": target = \"%s\"%s\n",
		target ? target : "",
		(target && target[0]) ? "" : "  (空 -> 只观测，不改数据)");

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
	pr_info(GHOST_TAG ": lines scrubbed = %lld\n",
		(long long)atomic64_read(&ghost_lines_scrubbed));
}

module_init(ghost_maps_init);
module_exit(ghost_maps_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P1b: scrub matching lines from /proc/<pid>/maps");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.2.0");
