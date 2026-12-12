#!/system/bin/sh
# 找出 maps 里含指定特征串的进程
# 用法：sh find_traced.sh lspd
NEEDLE=${1:-lspd}

echo "=== 扫描 /proc/*/maps 中含 \"$NEEDLE\" 的进程 ==="
found=0
for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
  maps=/proc/$pid/maps
  [ -r "$maps" ] || continue
  if grep -q "$NEEDLE" "$maps" 2>/dev/null; then
    cmd=$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null)
    [ -z "$cmd" ] && cmd=$(cat /proc/$pid/comm 2>/dev/null)
    n=$(grep -c "$NEEDLE" "$maps" 2>/dev/null)
    echo "  pid=$pid  hits=$n  $cmd"
    found=$((found+1))
  fi
done

if [ "$found" -eq 0 ]; then
  echo "  （没有进程的 maps 含 \"$NEEDLE\"）"
fi
echo "=== 共 $found 个进程 ==="
