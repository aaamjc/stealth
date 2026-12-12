// ghost/kernel/ghost_p3b.c —— P3b：条件化拦截 openat（可见成果验证）
//
// 目的：让「内核代理」从一个无所谓的 syscall（finit_module）扩展到能真正
// 改变某个进程所见的文件系统视图。
//
// ============================================================
// v0.1.0 崩溃记录（在设备上实测，值得记住）
// ============================================================
//   拦截逻辑本身是对的，日志都打出来了：
//     ghost_p3b: 拦截 cat(23549) 打开 "/proc/version" -> ENOENT
//   但紧接着就崩：
//     Unable to handle kernel NULL pointer dereference at 0x6
//     pc : ghost_openat_pre+0xe4/0x1b8 [ghost_p3b]
//
//   原因：pre_handler 运行在 pagefault_disable 的原子上下文里，而
//   strncpy_from_user() 内部会做 pagefault_disable/enable 配对处理。
//   即使这次没有真的缺页、字符串也读对了，返回后的状态配平仍然出问题。
//
//   修法：改用 strncpy_from_user_nofault()。这个函数专门为「缺页不安全
//   的上下文」准备，不做 pagefault 处理，读不到就返回错误而不是去修页。
//   另外它没有 EXPORT_SYMBOL，所以要走 kallsyms。
//
// ============================================================
// 参数是怎么取的
// ============================================================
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
#define GHOST_PATH_MAX 192

typedef unsigned long (*fn_kallsyms_lookup_name)(const char *name);
typedef long (*fn_strncpy_user_nofault)(char *dst, const void __user *src,
					long count);

static char *target_comm = "";
module_param(target_comm, charp, 0444);
MODULE_PARM_DESC(target_comm, "only act when current->comm matches");

static char *target_path = "";
module_param(target_path, charp, 0444);
MODULE_PARM_DESC(target_path, "only intercept when filename contains this");

static struct kprobe ghost_kp;
static fn_strncpy_user_nofault f_strncpy_nofault;
static atomic64_t ghost_openat_seen = ATOMIC64_INIT(0);
static atomic64_t ghost_blocked = ATOMIC64_INIT(0);
static int registered;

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

static int ghost_openat_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *ur;
	const char __user *user_fn;
	char path[GHOST_PATH_MAX];
	long len;

	atomic64_inc(&ghost_openat_seen);

	/* 条件 1：进程名 */
	if (!target_comm || !target_comm[0])
		return 0;
	if (strncmp(current->comm, target_comm, sizeof(current->comm)) != 0)
		return 0;

	/* 条件 2：路径子串（必须用 nofault 版本，见文件头注释） */
	if (!f_strncpy_nofault || !target_path || !target_path[0])
		return 0;

	ur = (const struct pt_regs *)regs->regs[0];
	if (!ur)
		return 0;
	user_fn = (const char __user *)ur->regs[1];
	if (!user_fn)
		return 0;

	len = f_strncpy_nofault(path, user_fn, sizeof(path) - 1);
	if (len <= 0)
		return 0;
	path[len] = '\0';

	if (!strstr(path, target_path))
		return 0;

	/* 命中：跳过真正的 openat，直接返回 ENOENT */
	atomic64_inc(&ghost_blocked);
	pr_info(GHOST_TAG ": 拦截 %s(%d) 打开 \"%s\" -> ENOENT\n",
		current->comm, current->pid, path);

	regs->regs[0] = -ENOENT;
	return 1;	/* 1 = 跳过原函数，x0 作为返回值 */
}

static int __init ghost_p3b_init(void)
{
	fn_kallsyms_lookup_name kln;
	int err;

	pr_info(GHOST_TAG ": ==== loaded (v0.2.0) ====\n");
	pr_info(GHOST_TAG ": target_comm=\"%s\"  target_path=\"%s\"\n",
		target_comm ? target_comm : "",
		target_path ? target_path : "");

	/* strncpy_from_user_nofault 没有 EXPORT_SYMBOL，走 kallsyms */
	kln = (fn_kallsyms_lookup_name)ghost_lookup_func("kallsyms_lookup_name");
	if (!kln) {
		pr_err(GHOST_TAG ": 拿不到 kallsyms_lookup_name\n");
		return 0;
	}
	f_strncpy_nofault = (fn_strncpy_user_nofault)
		kln("strncpy_from_user_nofault");
	if (!f_strncpy_nofault) {
		pr_err(GHOST_TAG ": 找不到 strncpy_from_user_nofault\n");
		return 0;
	}
	pr_info(GHOST_TAG ": strncpy_from_user_nofault = %px\n",
		(void *)f_strncpy_nofault);

	memset(&ghost_kp, 0, sizeof(ghost_kp));
	ghost_kp.symbol_name = "__arm64_sys_openat";
	ghost_kp.pre_handler = ghost_openat_pre;

	err = register_kprobe(&ghost_kp);
	if (err) {
		pr_err(GHOST_TAG ": register_kprobe(__arm64_sys_openat) 失败: %d\n", err);
		return 0;
	}
	registered = 1;

	pr_info(GHOST_TAG ": kprobe 已挂在 __arm64_sys_openat\n");
	return 0;
}

static void __exit ghost_p3b_exit(void)
{
	if (registered) {
		unregister_kprobe(&ghost_kp);
		registered = 0;
	}
	pr_info(GHOST_TAG ": bye  openat_seen=%lld blocked=%lld\n",
		(long long)atomic64_read(&ghost_openat_seen),
		(long long)atomic64_read(&ghost_blocked));
}

module_init(ghost_p3b_init);
module_exit(ghost_p3b_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P3b: conditional openat interception (nofault user read)");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.2.0");
