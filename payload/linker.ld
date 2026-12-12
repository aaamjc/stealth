/* payload/linker.ld
 *
 * 把 .text 和 .data 紧挨着排，中间不留空隙。
 *
 * 为什么需要这个：
 *   payload 里通过 PC 相对寻址访问 g_env / g_result。如果 .text 和 .data
 *   之间有间隙（正常的 ELF 对齐会产生），那么把两段 objcopy 出来再拼接，
 *   代码里算出的偏移就和数据实际位置对不上了。
 *
 *   这个脚本强制 .data 紧跟 .text，链接器因此能算出正确的相对偏移，
 *   重定位也就被真正应用了。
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
        *(.data*)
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
    }
}
