// ghost/kernel/ghost_p3b.c —— P3b：条件化拦截 openat（可见成果验证）
//
// 目的：把「内核代理」从一个无所谓的 syscall（finit_module）扩展成能
// 真正改变某个进程所见的文件系统视图。
//
// 这一版只拦截 openat，且加了两道条件：
//   target_comm  进程名匹配才动手（comm 最长 16 字节）
//   target_path  路径里含这个子串才拦截
// 都匹配时不执行真正的 openat，直接返回 -ENOENT。
// 其它一切照旧。
//
// 为什么用 kprobe 而不是 kretprobe：
//   kprobe 的 pre_handler 返回非 0 表示「跳过原函数」，此时 regs->regs[0]
//   就直接作为返回值。这样不会先打开文件再抛掉（避免 fd 泄漏），
//   一次系统调用内完成判断与拦截。
//
// 参数是怎么取的：
//   __arm64_sys_openat(const struct pt_regs *regs) 的「regs」本身是个指针，
//   放在 kprobe 的 regs->regs[0] 里。真正的用户参数在它指向的结构里：
//     ur->regs[0] = dfd
//     ur->regs[1] = filename (用户态指针)
//     ur->regs[2] = flags
//     ur->regs[3] = mode
//
// 用法：
//   insmod ghost_p3b.ko target_comm=cat target_path=/proc/version
// 验证：
//   cat /proc/version   -> No such file or directory
//   cat /proc/meminfo   -> 正常
//   rmmod ghost_p3b     -> cat /proc/version 恢复

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p3b"
#define GHOST_PATH_MAX 256

static char *target_comm = "";
module_param(target_comm, charp, 0444);
MODULE_PARM_DESC(target_comm, "only act when current->comm matches (max 15 chars)");

static char *target_path = "";
module_param(target_path, charp, 0444);
MODULE_PARM_DESC(target_path, "only intercept when filename contains this substring");

static struct kprobe ghost_kp;
static atomic64_t ghost_openat_seen = ATOMIC64_INIT(0);
static atomic64_t ghost_blocked = ATOMIC64_INIT(0);

static int ghost_openat_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *ur;
	const char __user *user_fn;
	char path[GHOST_PATH_MAX];
	long len;

	atomic64_inc(&ghost_openat_seen);

	/* 第一道条件：进程名 */
	if (!target_comm || !target_comm[0])
		return 0;
	if (strncmp(current->comm, target_comm, sizeof(current->comm)) != 0)
		return 0;

	/* 取参数 */
	ur = (const struct pt_regs *)regs->regs[0];
	if (!ur)
		return 0;
	user_fn = (const char __user *)ur->regs[1];
	if (!user_fn)
		return 0;

	/* 读用户态路径 */
	len = strncpy_from_user(path, user_fn, sizeof(path) - 1);
	if (len <= 0)
		return 0;
	path[len] = '\0';

	/* 第二道条件：路径子串 */
	if (!target_path || !target_path[0])
		return 0;
	if (!strstr(path, target_path))
		return 0;

	/* 命中：跳过真正的 openat，直接返回 ENOENT */
	atomic64_inc(&ghost_blocked);
	pr_info(GHOST_TAG ": 拦截 %s(%d) 打开 \"%s\" -> ENOENT\n",
		current->comm, current->pid, path);

	regs->regs[0] = -ENOENT;
	return 1;
}

static int __init ghost_p3b_init(void)
{
	int err;

	pr_info(GHOST_TAG ": ==== loaded ====\n");
	pr_info(GHOST_TAG ": target_comm=\"%s\"  target_path=\"%s\"\n",
		target_comm ? target_comm : "",
		target_path ? target_path : "");

	if (!target_comm || !target_comm[0]) {
		pr_warn(GHOST_TAG ": 没给 target_comm，本模块不会拦截任何东西\n");
	}

	memset(&ghost_kp, 0, sizeof(ghost_kp));
	ghost_kp.symbol_name = "__arm64_sys_openat";
	ghost_kp.pre_handler = ghost_openat_pre;

	err = register_kprobe(&ghost_kp);
	if (err) {
		pr_err(GHOST_TAG ": register_kprobe(__arm64_sys_openat) 失败: %d\n", err);
		return 0;
	}

	pr_info(GHOST_TAG ": kprobe 已挂在 __arm64_sys_openat\n");
	return 0;
}

static void __exit ghost_p3b_exit(void)
{
	unregister_kprobe(&ghost_kp);
	pr_info(GHOST_TAG ": bye  openat_seen=%lld blocked=%lld\n",
		(long long)atomic64_read(&ghost_openat_seen),
		(long long)atomic64_read(&ghost_blocked));
}

module_init(ghost_p3b_init);
module_exit(ghost_p3b_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P3b: conditional openat interception (visible proof)");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
