// ghost/kernel/ghost_hello.c
//
// P0 探针模块。一次 insmod 验证四件事：
//   1. vermagic / CRC / ELF 校验（模块能加载本身）
//   2. kprobe 能注册
//   3. kallsyms_lookup_name 能取到地址（5.7+ 不 EXPORT）
//   4. 注入所需的关键符号是否可见
//
// ★ 只对 kallsyms_lookup_name 注册一次 kprobe。
//   绝不能对 vfs_read / seq_read 这类高频函数逐个注册 —— kprobe 是往函数入口
//   插 BRK，每次调用都异常进内核，注册到热函数会让系统立刻卡死。
//   标准做法：用一次 kprobe 拿到 kallsyms_lookup_name 的地址，再用它查其余符号。
//
// 关于 vermagic：linux/vermagic.h 有
//     #ifndef MODULE
//     #error "This header can be included from kernel/module.c or *.mod.c only"
// 外部模块的 .c 里 MODULE 没定义，所以拿不到 VERMAGIC_STRING。
// 完整 vermagic 由 CI 从 .modinfo 段读出。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/version.h>
#include <linux/stddef.h>
#include <generated/utsrelease.h>	// UTS_RELEASE

/*
 * 布局指纹。
 *
 * sizeof/offsetof 是编译期常量，塞进数组长度后符号表里就能读出来：
 *     llvm-nm -S ghost_hello.ko | grep ghost_lp_
 *
 * 用途：在 insmod 之前确认编译用的 struct module 和真机的差距。
 * 注意：这个值在真机上是 1088，我们编出来是 1024 —— 所以 CI 会用
 * tools/rebuild_this_module.py 按真机 BTF 的偏移重建 .gnu.linkonce.this_module 段。
 */
__used char ghost_lp_sizeof_module[sizeof(struct module)];
__used char ghost_lp_off_name[offsetof(struct module, name)];
__used char ghost_lp_off_mkobj[offsetof(struct module, mkobj)];
__used char ghost_lp_off_kp[offsetof(struct module, kp)];
__used char ghost_lp_off_init[offsetof(struct module, init)];
__used char ghost_lp_off_sect_attrs[offsetof(struct module, sect_attrs)];
__used char ghost_lp_off_notes_attrs[offsetof(struct module, notes_attrs)];
__used char ghost_lp_off_core_layout[offsetof(struct module, core_layout)];
__used char ghost_lp_off_arch[offsetof(struct module, arch)];
#ifdef CONFIG_MODULE_UNLOAD
__used char ghost_lp_off_exit[offsetof(struct module, exit)];
#endif
#ifdef CONFIG_MODULE_SIG
__used char ghost_lp_off_sig_ok[offsetof(struct module, sig_ok)];
#endif

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
static kallsyms_lookup_name_t ghost_kln;

/* 取 kallsyms_lookup_name 的地址：注册一个 kprobe，kp.addr 就是目标符号地址 */
static unsigned long resolve_kln(void)
{
	struct kprobe kp = {
		.symbol_name = "kallsyms_lookup_name",
	};
	unsigned long addr = 0;
	int err;

	err = register_kprobe(&kp);
	if (err) {
		pr_err("ghost_hello: register_kprobe(kallsyms_lookup_name) failed: %d\n", err);
		return 0;
	}
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

static const char *const probe_syms[] = {
	"__arm64_sys_setresuid",
	"__arm64_sys_setresgid",
	"kthread_use_mm",
	"vm_mmap",
	"access_process_vm",
	"vfs_read",
	"seq_read",
	"register_kprobe",
};

static int __init ghost_hello_init(void)
{
	int i;

	pr_info("ghost_hello: ==== loaded ====\n");
	pr_info("ghost_hello: built-for  = %s\n", UTS_RELEASE);
	pr_info("ghost_hello: sizeof(struct module) = %zu\n", sizeof(struct module));

	ghost_kln = (kallsyms_lookup_name_t)resolve_kln();
	if (!ghost_kln) {
		pr_err("ghost_hello: 无法解析 kallsyms_lookup_name，后续符号跳过\n");
		return 0;
	}
	pr_info("ghost_hello: sym %-28s = %px OK\n", "kallsyms_lookup_name", (void *)ghost_kln);

	for (i = 0; i < ARRAY_SIZE(probe_syms); i++) {
		unsigned long a = ghost_kln(probe_syms[i]);

		pr_info("ghost_hello: sym %-28s = %px %s\n",
			probe_syms[i], (void *)a, a ? "OK" : "MISS");
	}

	pr_info("ghost_hello: ==== done ====\n");
	return 0;
}

static void __exit ghost_hello_exit(void)
{
	pr_info("ghost_hello: unloaded\n");
}

module_init(ghost_hello_init);
module_exit(ghost_hello_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost P0 probe: verify vermagic + kprobe + symbol lookup");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.0.2");
