// ghost/kernel/ghost_p11.c —— 完整注入：写环境槽 + 改写 entry_point
//
// 前面各阶段已验证：
//   P7   file RX 映射成功（标签必须是 system_lib_file，shell_data_file/app_data_file 都被拒）
//   P9   ArtMethod 布局：+0x08 dex_method_index / +0x18 entry_point
//   P10  按 app 报告的地址改写 entry_point 成功
//        —— 实测弹窗从「未检测到 hook」变成 null，证明代码被接管
//
// 本版做乙-2：payload 里加 JNI 调用。
//
// blob 布局（链接后实测）：
//   +0x000  "JNI OK\0\0" 等只读常量
//   +0x008  ghost_entry         <- 入口，内核跳转用 base+0x8
//   +0x150  g_env   [8 x u64]   <- 环境槽，内核写 JNI 函数地址
//   +0x190  g_result[8 x u64]   <- 诊断槽，payload 执行后写结果
//
// JNI 函数地址的来历（在电脑上算好，内核只做加法）：
//   libart.so 的 JNI_GetCreatedJavaVMs 在动态符号表偏移 0xad8560
//   libart 基址 = r-xp 段起点 - 0x400000（因为 r-xp 的 file offset 就是 0x400000）
//   所以 jni_addr = libart_base + 0xad8560
//
// 参数：
//   target_pid  目标进程
//   am_addr     ArtMethod 地址（app 报告）
//   blob_path   payload.bin 路径（SELinux 标签必须是 system_lib_file）
//   jni_addr    JNI_GetCreatedJavaVMs 的实际地址
//   mode        0 = 只读校验
//               1 = 写 g_env + 改写 entry_point
//
// 用法：
//   insmod ghost_p11.ko target_pid=<pid> am_addr=0x... \
//          blob_path=/data/data/ztm.jc.sc/ghost_payload.bin \
//          jni_addr=0x... mode=1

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

#define GHOST_TAG "ghost_p11"

#define OFF_ENTRY    0x18     /* ArtMethod.entry_point */
#define OFF_ENV      0x150    /* blob 里 g_env 的偏移 */
#define OFF_ENTRY_FN 0x08     /* blob 里 ghost_entry 的偏移 */
#define OFF_RESULT   0x190    /* blob 里 g_result 的偏移 */

static int target_pid;
static unsigned long am_addr;
static char *blob_path = "/data/data/ztm.jc.sc/ghost_payload.bin";
static unsigned long jni_addr;
static int mode;

module_param(target_pid, int, 0444);
module_param(am_addr, ulong, 0444);
module_param(blob_path, charp, 0444);
module_param(jni_addr, ulong, 0444);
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

static void ghost_map_fn(struct work_struct *work)
{
	f_use_mm(gw_mm);
	gw_addr = f_vm_mmap(gw_file, 0, PAGE_SIZE,
			    PROT_READ | PROT_EXEC,
			    MAP_PRIVATE, 0);
	f_unuse_mm(gw_mm);
}

static int __init ghost_p11_init(void)
{
	fn_find_vpid f_find_vpid;
	fn_pid_task f_pid_task;
	fn_get_task_mm f_get_task_mm;
	fn_mmput f_mmput;
	fn_kallsyms_lookup_name kln;
	struct pid *p;
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned char cur[8];
	unsigned char buf[8];
	unsigned long long v;
	int rv;

	pr_info(GHOST_TAG ": ==== loaded (mode=%d) ====\n", mode);

	if (target_pid <= 0 || !am_addr) {
		pr_err(GHOST_TAG ": 需要 target_pid 和 am_addr\n");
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

	pr_info(GHOST_TAG ": 目标 %s(%d)\n", task->comm, task->pid);
	pr_info(GHOST_TAG ": ArtMethod = %px\n", (void *)am_addr);

	/* 读当前 entry_point 和 g_result（诊断用） */
	memset(cur, 0, sizeof(cur));
	rv = f_apvm(task, am_addr + OFF_ENTRY, cur, 8, FOLL_FORCE);
	if (rv != 8) {
		pr_err(GHOST_TAG ": 读 entry_point 失败 rv=%d\n", rv);
		f_mmput(mm);
		return 0;
	}
	memcpy(&v, cur, 8);
	pr_info(GHOST_TAG ": 当前 entry_point = 0x%llx\n", v);

	if (mode == 0) {
		pr_info(GHOST_TAG ": mode=0 只读\n");
		f_mmput(mm);
		return 0;
	}

	/* 映射 blob */
	gw_file = f_filp_open(blob_path, O_RDONLY, 0);
	if (IS_ERR(gw_file)) {
		pr_err(GHOST_TAG ": filp_open(%s) 失败: %ld\n",
		       blob_path, PTR_ERR(gw_file));
		gw_file = NULL;
		f_mmput(mm);
		return 0;
	}

	INIT_WORK(&ghost_work, ghost_map_fn);
	f_queue_work_on(WORK_CPU_UNBOUND, system_wq, &ghost_work);
	f_flush_work(&ghost_work);

	if (IS_ERR_VALUE(gw_addr) || !gw_addr) {
		pr_err(GHOST_TAG ": blob 映射失败 (%ld)\n", (long)gw_addr);
		f_fput(gw_file);
		f_mmput(mm);
		return 0;
	}
	pr_info(GHOST_TAG ": blob @ %px (r-x)\n", (void *)gw_addr);

	/* ---- 写环境槽：把 JNI 函数地址塞进 g_env[0] ---- */
	if (jni_addr) {
		unsigned long long jv = (unsigned long long)jni_addr;

		memcpy(buf, &jv, 8);
		rv = f_apvm(task, gw_addr + OFF_ENV, buf, 8,
			    FOLL_WRITE | FOLL_FORCE);
		if (rv == 8)
			pr_info(GHOST_TAG ": g_env[0] <- JNI_GetCreatedJavaVMs %px OK\n",
				(void *)jni_addr);
		else
			pr_err(GHOST_TAG ": 写 g_env 失败 rv=%d\n", rv);
	} else {
		pr_warn(GHOST_TAG ": 没给 jni_addr，payload 会返回 0xE001\n");
	}

	/* ---- 改写 entry_point 指向 blob 里的 ghost_entry ---- */
	v = (unsigned long long)(gw_addr + OFF_ENTRY_FN);
	memcpy(buf, &v, 8);

	rv = f_apvm(task, am_addr + OFF_ENTRY, buf, 8,
		    FOLL_WRITE | FOLL_FORCE);
	if (rv != 8) {
		pr_err(GHOST_TAG ": 改写 entry_point 失败 rv=%d\n", rv);
	} else {
		unsigned char chk[8];
		int cr;

		memset(chk, 0, sizeof(chk));
		cr = f_apvm(task, am_addr + OFF_ENTRY, chk, 8, FOLL_FORCE);
		if (cr == 8) {
			unsigned long long nv;
			memcpy(&nv, chk, 8);
			pr_info(GHOST_TAG ": entry_point -> 0x%llx %s\n",
				nv, nv == v ? "OK" : "MISMATCH");
		}
	}

	pr_info(GHOST_TAG ": 结果槽在 %px，payload 执行后可读回诊断\n",
		(void *)(gw_addr + OFF_RESULT));

	f_fput(gw_file);
	gw_file = NULL;
	f_mmput(mm);
	pr_info(GHOST_TAG ": ==== done ====\n");
	return 0;
}

static void __exit ghost_p11_exit(void)
{
	pr_info(GHOST_TAG ": bye\n");
}

module_init(ghost_p11_init);
module_exit(ghost_p11_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P11: inject payload with JNI env slot");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.1.0");
