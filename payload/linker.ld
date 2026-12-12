/* payload/linker.ld
 *
 * 目标：让 blob 的内部布局完全确定，内核可以硬编码偏移。
 *
 * 两条必须守住的约束：
 *
 * 1) .text 和 .data 之间不能有空洞。
 *    payload 用 PC 相对寻址访问 g_env / g_result。如果两段之间有对齐空隙，
 *    objcopy 出来的镜像和代码里算出的偏移就对不上。
 *
 * 2) .data 里 g_env 必须在 g_result 之前。
 *    否则链接器会按它自己的顺序排（实测两者位置会对调），内核里硬编码的
 *    OFF_ENV / OFF_RESULT 就失效了。
 */

ENTRY(ghost_entry)

SECTIONS
{
    . = 0;

    .text : {
        *(.text.ghost_entry)
        *(.text*)
    }

    . = ALIGN(8);

    .data : {
        /* 顺序固定：g_env 先，g_result 后 */
        *(.data.ghost_env)
        *(.data.ghost_result)
        *(.data*)
        *(.rodata*)
    }

    . = ALIGN(8);

    .bss : {
        *(.bss*)
        *(COMMON)
    }

    /DISCARD/ : {
        *(.comment)
        *(.note*)
        *(.eh_frame*)
        *(.ARM.exidx*)
        *(.rela*)
        *(.got*)
    }
}
