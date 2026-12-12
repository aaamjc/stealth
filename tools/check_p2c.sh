#!/system/bin/sh
# P2c 需要的：改写目标代码段 + TLB 刷新
for s in access_process_vm access_remote_vm follow_page_pte \
         flush_tlb_mm_range flush_tlb_page flush_tlb_all \
         tlb_flush_mmu set_pte_at get_user_pages_remote \
         invalidate_icache_all flush_icache_range \
         flush_icache_user_page local_flush_icache_range \
         wrap_direct_io text_poke; do
  n=$(grep -c " $s\$" /proc/kallsyms 2>/dev/null)
  if [ "$n" -gt 0 ]; then echo "OK   $s"; else echo "MISS $s"; fi
done
