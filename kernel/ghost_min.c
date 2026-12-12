// ghost_min.c —— 最小可加载模块
//
// 目的：把「struct module 布局问题」和「我们自己的代码问题」分开。
//
//   ghost_min 只有 module_init/module_exit + 一句 printk，不碰 kprobe。
//   - 如果 ghost_min 能加载 → 布局没问题，是 ghost_hello 里的逻辑（很可能是
//     register_kprobe 注册到高频函数）导致崩溃
//   - 如果 ghost_min 也崩在同一处 → 就是 struct module 布局 / 段结构问题
//
// 两个模块一起编，一次 insmod 就能分辨。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/stddef.h>

static int __init ghost_min_init(void)
{
	pr_info("ghost_min: ==== hello ====\n");
	pr_info("ghost_min: sizeof(struct module) = %zu\n", sizeof(struct module));
	return 0;
}

static void __exit ghost_min_exit(void)
{
	pr_info("ghost_min: ==== bye ====\n");
}

module_init(ghost_min_init);
module_exit(ghost_min_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ghost minimal loadable module");
MODULE_AUTHOR("ghost");
MODULE_VERSION("0.0.1");
