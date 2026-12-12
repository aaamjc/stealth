// ghost/kernel/ghost_p8.c —— 精确定位 + 加载 payload + 改 entry_point
//
// 前面各阶段已实测确认的事实：
//   P7    vm_mmap(file, PROT_READ|PROT_EXEC, MAP_PRIVATE) 在目标进程里成功
//         （匿名 RWX 被 execmem 拒，文件映射不受此限）
//   P2c   access_process_vm + FOLL_WRITE 能写穿 r-xp 代码段
//   P5    扫 LinearAlloc 能定位 ArtMethod（sc 在 0x75c2fce000 找到 8 个）
//   P6    改写 ArtMethod.entry_point 成功（mode=1 写回相同值）
//   dexdump  classes3.dex 里
//             MainActivity.checkHookStatus -> method@007b = 123
//             MainActivity.ghostOverride   -> method@007f = 127
//
// 本模块把上面这些接起来：
//   1) 按 dex_method_index 精确定位目标 ArtMethod（不再是盲试）
//   2) 把 payload blob 以 r-xp 映射进目标进程
//   3) 把目标 ArtMethod 的 entry_point 指向 blob 里的 ghost_entry
//
// 之后目标进程调用那个方法时，执行的就是我们写的机器码。
//
// 参数：
//   target_pid   目标进程
//   scan_addr    开始扫描的 LinearAlloc 地址
//   scan_size    扫描长度
//   want_dex     目标方法的 dex_method_index（123 = checkHookStatus）
//   blob_path    payload.bin 的路径
//   mode         0 = 只定位并报告（不动任何东西）
//                1 = 加载 blob 并改写 entry_point
//
// 用法：
//   insmod ghost_p8.ko target_pid=<pid> scan_addr=0x75c2fce000 \
//          scan_size=0x20000 want_dex=123 mode=0

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/mman.h>
#include <linux/err.h>
#include <linux/version.h>

#define GHOST_TAG "ghost_p8"
#define CHUNK 65536
#define ART_METHOD_SIZE 32
#define OFF_DEX_INDEX 0x08
#define OFF_ENTRY 0x18

static int target_pid;
static unsigned long scan_addr;
static unsigned long scan_size = 0x20000;
static int want_dex = -1;
static char *blob_path = "/data/local/tmp/ghost_payload.bin";
static int mode;

module_param(target_pid, int, 0444);
module_param(scan_addr, ulong, 0444);
module_param(scan_size, ulong, 0444);
module_param(want_dex, int, 0444);
module_param(blob_path, charp, 0444);
module_param(mode, int, 0444);

typedef struct pid *(*fn_find_vpid)(int nr);
typedef struct task_struct *(*fn_pid_task)(struct pid *pid, enum pid_type type);
typedef struct mm_struct *(*fn_get_task_mm)(struct task_struct *task);
typedef void (*fn_mmput)(struct mm_struct *mm);
typedef int (*fn_apvm)(struct task_struct *tsk, unsigned long addr,
		       void *buf, int len, unsigned int gup_flags);
typedef void (*fn_use_mm)(struct mm_struct *mm);
typedef void (*fn_unuse_mm)(struct mm_struct *mm);
typedef unsigned long (*fn_vm_mmap)(struct file *file, unsigned long addr,
				    unsigned long len, unsigned long prot,
				    unsigned long flag, unsigned long offset);
typedef struct file *(*fn_filp_open)(const char *filename, int flags,
				     umode_t mode);
typedef void (*fn_fput)(struct file *file);
typedef bool (*fn_queue_work_on)(int cpu, struct workqueue_struct *wq,
				 struct work_struct *work);
typedef bool (*fn_flush_work)(struct work_struct *work);
typedef unsigned long (*fn_kallsyms_lookup_name)(const char *name);

static fn_apvm f_apvm;
static fn_use_mm f_use_mm;
static fn_unuse_mm f_unuse_mm;
static fn_vm_mmap f_vm_mmap;
static fn_filp_open f_filp_open;
static fn_fput f_fput;
static fn_queue_work_on f_queue_work_on;
static fn_flush_work f_flush_work;

static struct work_struct ghost_work;
static struct mm_struct *gw_mm;
static struct file *gw_file;
static unsigned long gw_addr;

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

/* 在内核线程上下文里把 blob 以 r-xp 映射进目标进程 */
static void ghost_map_fn(struct work_struct *work)
{
	f_use_mm(gw_mm);
	gw_addr = f_vm_mmap(gw_file, 0, PAGE_SIZE,
			    PROT_READ | PROT_EXEC,
			    MAP_PRIVATE, 0);
	f_unuse_mm(gw_mm);
}

static int __init ghost_p8_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	fn_kallsyms_lookup_name kln;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned char *buf;
	unsigned long off;
	int found = 0;
	int rv;
	unsigned long target_am = 0;
	unsigned long target_ep = 0;
	unsigned char new_ep[8];
	unsigned long long v;

	pr_info(GHOST_TAG ": ==== loaded (mode=%d, want_dex=%d) ====\n",
		mode, want_dex);

	if (target_pid <= 0 || !scan_addr) {
		pr_err(GHOST_TAG ": 需要 target_pid 和 scan_addr\n");
		return 0;
	}

	kln = (fn_kallsyms_lookup_name)ghost_lookup_func("kallsyms_lookup_name");
	if (!kln) {
		pr_err(GHOST_TAG ": 拿不到 kallsyms_lookup_name\n");
		return 0;
	}
	f_find_vpid = (fn_find_vpid)kln("find_vpid");
	f_pid_task = (fn_pid_task)kln("pid_task");
	f_get_task_mm = (fn_get_task_mm)kln("get_task_mm");
	f_mmput = (fn_mmput)kln("mmput");
	f_apvm = (fn_apvm)kln("access_process_vm");
	f_use_mm = (fn_use_mm)kln("kthread_use_mm");
	f_unuse_mm = (fn_unuse_mm)kln("kthread_unuse_mm");
	f_vm_mmap = (fn_vm_mmap)kln("vm_mmap");
	f_filp_open = (fn_filp_open)kln("filp_open");
	f_fput = (fn_fput)kln("fput");
	f_queue_work_on = (fn_queue_work_on)kln("queue_work_on");
	f_flush_work = (fn_flush_work)kln("flush_work");

	if (!f_find_vpid || !f_pid_task || !f_get_task_mm || !f_mmput ||
	    !f_apvm || !f_use_mm || !f_unuse_mm || !f_vm_mmap ||
	    !f_filp_open || !f_fput || !f_queue_work_on || !f_flush_work) {
		pr_err(GHOST_TAG ": 符号缺失\n");
		return 0;
	}

	p = f_find_vpid(target_pid);
	if (!p) {
		pr_err(GHOST_TAG ": 进程 %d 不存在\n", target_pid);
		return 0;
	}
	task = f_pid_task(p, PIDTYPE_PID);
	if (!task) {
		pr_err(GHOST_TAG ": pid_task 空\n");
		return 0;
	}
	mm = f_get_task_mm(task);
	if (!mm) {
		pr_err(GHOST_TAG ": 无 mm\n");
		return 0;
	}
	gw_mm = mm;

	pr_info(GHOST_TAG ": 目标 %s(%d)  扫描 %px + %lu\n",
		task->comm, task->pid, (void *)scan_addr, scan_size);

	buf = kmalloc(CHUNK, GFP_KERNEL);
	if (!buf) {
		f_mmput(mm);
		return 0;
	}

	/* ---- 按 dex_method_index 精确定位 ---- */
	for (off = 0; off < scan_size && !found; off += CHUNK) {
		int len = (scan_size - off < CHUNK) ? (int)(scan_size - off) : CHUNK;
		int i;

		rv = f_apvm(task, scan_addr + off, buf, len, FOLL_FORCE);
		if (rv <= 0)
			continue;

		for (i = 0; i + ART_METHOD_SIZE <= rv; i += 8) {
			int dex;
			unsigned long ep;

			memcpy(&dex, buf + i + OFF_DEX_INDEX, 4);
			if (dex != want_dex)
				continue;

			memcpy(&ep, buf + i + OFF_ENTRY, 8);

			target_am = scan_addr + off + i;
			target_ep = ep;
			found = 1;
			pr_info(GHOST_TAG ": 命中 dex_index=%d\n", dex);
			pr_info(GHOST_TAG ":   artMethod = %px\n", (void *)target_am);
			pr_info(GHOST_TAG ":   entry     = %px\n", (void *)target_ep);
			break;
		}
	}

	if (!found) {
		pr_warn(GHOST_TAG ": 扫描区内没找到 dex_index=%d\n", want_dex);
		kfree(buf);
		f_mmput(mm);
		return 0;
	}

	if (mode == 0) {
		pr_info(GHOST_TAG ": mode=0 只定位，未做改动\n");
		kfree(buf);
		f_mmput(mm);
		return 0;
	}

	if (mode == 1) {
		/* 加载 blob */
		gw_file = f_filp_open(blob_path, O_RDONLY, 0);
		if (IS_ERR(gw_file)) {
			pr_err(GHOST_TAG ": filp_open(%s) 失败: %ld\n",
			       blob_path, PTR_ERR(gw_file));
			gw_file = NULL;
			kfree(buf);
			f_mmput(mm);
			return 0;
		}

		INIT_WORK(&ghost_work, ghost_map_fn);
		f_queue_work_on(WORK_CPU_UNBOUND, system_wq, &ghost_work);
		f_flush_work(&ghost_work);

		if (IS_ERR_VALUE(gw_addr) || !gw_addr) {
			pr_err(GHOST_TAG ": blob 映射失败 (%ld)\n", (long)gw_addr);
		} else {
			pr_info(GHOST_TAG ": blob 已映射到 %px (r-x)\n",
				(void *)gw_addr);

			/* 把 entry_point 指向 blob 起点（ghost_entry 在偏移 0） */
			v = (unsigned long long)gw_addr;
			memcpy(new_ep, &v, 8);

			rv = f_apvm(task, target_am + OFF_ENTRY, new_ep, 8,
				    FOLL_WRITE | FOLL_FORCE);
			if (rv == 8) {
				unsigned char chk[8];
				int cr = f_apvm(task, target_am + OFF_ENTRY, chk, 8,
						FOLL_FORCE);
				pr_info(GHOST_TAG ": entry_point 已改写 读回=%*phN(%d)\n",
					cr > 0 ? cr : 0, chk, cr);
				pr_info(GHOST_TAG ": 现在调用该方法会执行我们的 blob\n");
			} else {
				pr_err(GHOST_TAG ": 改写 entry_point 失败: %d\n", rv);
			}
		}

		f_fput(gw_file);
		gw_file = NULL;
	}

	kfree(buf);
	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p8_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p8_init);
module_exit(ghost_p8_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P8: locate ArtMethod by dex index, map payload, patch entry_point");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
