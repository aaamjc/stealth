// ghost/kernel/ghost_p4.c —— P4-1：定位目标进程的 ART 内存区域
//
// P4-2（改 ArtMethod 入口）的前提是知道 ArtMethod 在哪。而 ArtMethod* 就是
// jmethodID，正常要靠 JNIEnv->GetMethodID() 拿 —— 那需要目标进程执行代码，
// 我们被 execmem 挡着，做不到。所以只能扫内存找。
//
// 扫之前必须先知道「扫哪里」。ArtMethod 数组在 ART 的 LinearAlloc 里，
// 对应 maps 里的 [anon:dalvik-LinearAlloc] 之类的匿名段。
//
// 但 6.1 内核的 struct mm_struct 带 __randomize_layout，BTF 把成员隐藏了，
// 而且 VMA 挂在 maple tree 上而不是链表 —— 直接遍历 mm 里的 VMA 很麻烦。
// 所以绕过去：读 /proc/<pid>/maps 这个文本文件，自己解析。
//
// 本步纯只读：
//   filp_open("/proc/<pid>/maps") -> kernel_read -> 逐行匹配 -> printk
// 不改任何内存，失败也只是读不到，目标进程无感。
//
// 用法：insmod ghost_p4.ko target_pid=14979
// 预期：打印出微信的 dalvik / libart 相关映射区间

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p4"
#define GHOST_CHUNK 65536

typedef struct file *(*fn_filp_open)(const char *filename, int flags,
				     umode_t mode);
typedef ssize_t (*fn_kernel_read)(struct file *file, void *buf,
				  size_t count, loff_t *pos);
typedef int (*fn_filp_close)(struct file *filp, fl_owner_t id);
typedef unsigned long (*fn_kallsyms_lookup_name)(const char *name);

static int target_pid;
module_param(target_pid, int, 0444);
MODULE_PARM_DESC(target_pid, "pid whose maps we want to inspect");

static fn_filp_open f_filp_open;
static fn_kernel_read f_kernel_read;
static fn_filp_close f_filp_close;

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

/* 一行是不是我们关心的 ART 区域 */
static bool ghost_interesting(const char *line)
{
	return strstr(line, "dalvik") || strstr(line, "libart") ||
	       strstr(line, "LinearAlloc") || strstr(line, "jit-zygote") ||
	       strstr(line, "jit-code");
}

static int __init ghost_p4_init(void)
{
	fn_kallsyms_lookup_name kln;
	struct file *f;
	char path[64];
	char *buf;
	loff_t pos = 0;
	ssize_t n;
	int total_lines = 0;
	int hit_lines = 0;

	pr_info(GHOST_TAG ": ==== loaded ====\n");

	if (target_pid <= 0) {
		pr_err(GHOST_TAG ": 需要 target_pid\n");
		return 0;
	}

	kln = (fn_kallsyms_lookup_name)ghost_lookup_func("kallsyms_lookup_name");
	if (!kln) {
		pr_err(GHOST_TAG ": 拿不到 kallsyms_lookup_name\n");
		return 0;
	}
	f_filp_open = (fn_filp_open)kln("filp_open");
	f_kernel_read = (fn_kernel_read)kln("kernel_read");
	f_filp_close = (fn_filp_close)kln("filp_close");

	if (!f_filp_open || !f_kernel_read || !f_filp_close) {
		pr_err(GHOST_TAG ": 符号缺失 open=%px read=%px close=%px\n",
		       (void *)f_filp_open, (void *)f_kernel_read,
		       (void *)f_filp_close);
		return 0;
	}

	snprintf(path, sizeof(path), "/proc/%d/maps", target_pid);
	pr_info(GHOST_TAG ": 读取 %s\n", path);

	f = f_filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f)) {
		pr_err(GHOST_TAG ": filp_open 失败: %ld\n", PTR_ERR(f));
		return 0;
	}

	buf = kmalloc(GHOST_CHUNK, GFP_KERNEL);
	if (!buf) {
		pr_err(GHOST_TAG ": kmalloc 失败\n");
		f_filp_close(f, NULL);
		return 0;
	}

	pr_info(GHOST_TAG ": ---- ART 相关映射 ----");
	while ((n = f_kernel_read(f, buf, GHOST_CHUNK - 1, &pos)) > 0) {
		char *p;

		buf[n] = '\0';
		p = buf;
		while (p && *p) {
			char *nl = strchr(p, '\n');

			if (nl)
				*nl = '\0';

			if (*p) {
				total_lines++;
				if (ghost_interesting(p)) {
					hit_lines++;
					pr_info(GHOST_TAG ": %s", p);
				}
			}

			if (!nl)
				break;
			p = nl + 1;
		}
	}
	pr_info(GHOST_TAG ": ---- 共 %d 行，命中 %d 行 ----",
		total_lines, hit_lines);

	kfree(buf);
	f_filp_close(f, NULL);

	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p4_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p4_init);
module_exit(ghost_p4_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P4-1: locate ART memory regions of target process");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
