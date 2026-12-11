#!/system/bin/sh
# 从分区镜像里抠出内核真实的 vermagic 字符串
for p in boot_a init_boot_a vendor_boot_a; do
  echo "=== $p ==="
  dd if=/dev/block/by-name/$p bs=1M count=64 2>/dev/null \
    | strings -a \
    | grep -m3 'android14-11-o-gc2dad16af736 SMP' || echo "  (未命中，可能被压缩)"
done

echo
echo "=== 任何含 vermagic 的串 ==="
for p in boot_a init_boot_a vendor_boot_a; do
  dd if=/dev/block/by-name/$p bs=1M count=64 2>/dev/null \
    | strings -a | grep -m3 '^vermagic=' && echo "  ^ 来自 $p"
done
