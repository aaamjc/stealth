// ghost/kernel/ghost_p4.c —— P4-1：定位目标进程的 ART 内存区域
//
// P4-2（改 ArtMethod 入口）的前提是知道 ArtMethod 在哪。而 ArtMethod* 就是
// jmethodID，正常要靠 JNIEnv->GetMethodID() 拿 —— 那需要目标进程执行代码，
// 我们被 execmem 挡着，做不到。所以只能扫内存找，而扫之前要知道扫哪里。
//
// ============================================================
// 三次尝试，记录清楚（全部在设备上实测）
// ============================================================
// v0.1.0  kernel_read(filp_open("/proc/<pid>/maps"))
//         读回 0 行、read=-22。原因：kernel_read 第一行是
//             if (unlikely(!file->f_op->read)) return -EINVAL;
//         现代文件操作走 read_iter，f_op->read 为 NULL，一个字节都没读到。
//         注意：文件本身没问题，wc -l 是 7585 行，head 内容也正常。
//
// v0.2.0  __kernel_read —— 它是真实现，走 init_sync_kiocb + iov_iter_kernel
//         + call_read_iter。仍然 -22，因为它的开头还有两条：
//             if (WARN_ON_ONCE(!(file->f_mode & FMODE_READ))) return -EINVAL;
//             if (!(file->f_mode & FMODE_CAN_READ))           return -EINVAL;
//         procfs 打开时没给 FMODE_CAN_READ，内核态直接读 procfs 这条路走不通。
//
// v0.3.0（本版）绕开：目的不是"非要模块自己读 procfs"，而是"拿到 ART 区域"。
//         用户态先 cat 到普通文件，模块读那个普通文件。
//         模块只认一个 maps_path 参数。
//
// 用法：
//   adb shell "su -c 'cat /proc/<pid>/maps > /data/local/tmp/ghost_maps.txt'"
//   insmod ghost_p4.ko maps_path=/data/local/tmp/ghost_maps.txt
//
// 本步纯只读：读不到就打印失败，不改任何内存。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p4"
#define GHOST_CHUNK 65536

static char *maps_path = "/data/local/tmp/ghost_maps.txt";
module_param(maps_path, charp, 0444);
MODULE_PARM_DESC(maps_path, "plain text file holding the maps dump");

typedef struct file *(*fn_filp_open)(const char *filename, int flags,
				     umode_t mode);
typedef ssize_t (*fn_kernel_read)(struct file *file, void *buf,
				  size_t count, loff_t *pos);
typedef int (*fn_filp_close)(struct file *filp, fl_owner_t id);
typedef unsigned long (*fn_kallsyms_lookup_name)(const char *name);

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
	char *buf;
	loff_t pos = 0;
	ssize_t n;
	int total_lines = 0;
	int hit_lines = 0;
	int chunks = 0;

	pr_info(GHOST_TAG ": ==== loaded (v0.3.0) ====\n");

	if (!maps_path || !maps_path[0]) {
		pr_err(GHOST_TAG ": 需要 maps_path\n");
		return 0;
	}

	kln = (fn_kallsyms_lookup_name)ghost_lookup_func("kallsyms_lookup_name");
	if (!kln) {
		pr_err(GHOST_TAG ": 拿不到 kallsyms_lookup_name\n");
		return 0;
	}
	f_filp_open = (fn_filp_open)kln("filp_open");
	f_kernel_read = (fn_kernel_read)kln("__kernel_read");
	f_filp_close = (fn_filp_close)kln("filp_close");

	pr_info(GHOST_TAG ": sym open=%px read=%px close=%px\n",
		(void *)f_filp_open, (void *)f_kernel_read, (void *)f_filp_close);

	if (!f_filp_open || !f_kernel_read || !f_filp_close) {
		pr_err(GHOST_TAG ": 符号缺失\n");
		return 0;
	}

	pr_info(GHOST_TAG ": 读取 %s\n", maps_path);

	f = f_filp_open(maps_path, O_RDONLY, 0);
	if (IS_ERR(f)) {
		pr_err(GHOST_TAG ": filp_open 失败: %ld\n", PTR_ERR(f));
		return 0;
	}
	pr_info(GHOST_TAG ": filp_open = %px\n", f);

	buf = kmalloc(GHOST_CHUNK, GFP_KERNEL);
	if (!buf) {
		pr_err(GHOST_TAG ": kmalloc 失败\n");
		f_filp_close(f, NULL);
		return 0;
	}

	pr_info(GHOST_TAG ": ---- ART 相关映射 ----");
	while (1) {
		char *p;

		n = f_kernel_read(f, buf, GHOST_CHUNK - 1, &pos);
		chunks++;
		if (chunks <= 2)
			pr_info(GHOST_TAG ": chunk %d: read=%ld pos=%lld\n",
				chunks, (long)n, (long long)pos);
		if (n <= 0)
			break;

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

	pr_info(GHOST_TAG ": ---- %d 块，共 %d 行，命中 %d 行 ----",
		chunks, total_lines, hit_lines);
	if (total_lines == 0)
		pr_warn(GHOST_TAG ": 没解析到任何行，检查文件内容\n");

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
MODULE_DESCRIPTION("ghost P4-1: locate ART memory regions from a maps dump");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.3.0");
