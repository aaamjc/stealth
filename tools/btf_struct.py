#!/usr/bin/env python3
"""从 /sys/kernel/btf/vmlinux 里读出指定 struct 的布局。

用来验证编译用的内核头文件和真机内核是否一致 —— 这是外部模块能否加载的
隐藏前提：.gnu.linkonce.this_module 段是编译期按 struct module 布局生成的，
内核按自己的布局去读，差一个字段就会读到垃圾指针。

用法：
  python btf_struct.py <vmlinux.btf> module
  python btf_struct.py <vmlinux.btf> module --json
"""
import json
import struct
import sys

KIND = {
    1: "INT", 2: "PTR", 3: "ARRAY", 4: "STRUCT", 5: "UNION", 6: "ENUM",
    7: "FWD", 8: "TYPEDEF", 9: "VOLATILE", 10: "CONST", 11: "RESTRICT",
    12: "FUNC", 13: "FUNC_PROTO", 14: "VAR", 15: "DATASEC", 16: "FLOAT",
    17: "DECL_TAG", 18: "TYPE_TAG", 19: "ENUM64",
}

# kind -> 每个成员条目额外字节数（不含 btf_type 本身 12 字节）
EXTRA = {
    1: lambda vlen: 4,              # INT
    3: lambda vlen: 12,             # ARRAY
    4: lambda vlen: vlen * 12,      # STRUCT (btf_member)
    5: lambda vlen: vlen * 12,      # UNION
    6: lambda vlen: vlen * 8,       # ENUM
    13: lambda vlen: vlen * 8,      # FUNC_PROTO
    14: lambda vlen: 4,             # VAR
    15: lambda vlen: vlen * 12,     # DATASEC
    17: lambda vlen: 4,             # DECL_TAG
    19: lambda vlen: vlen * 12,     # ENUM64
}


def load(path):
    data = open(path, "rb").read()
    magic, version, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(
        "<HBBIIIII", data, 0
    )
    if magic != 0xEB9F:
        raise SystemExit(f"bad BTF magic 0x{magic:04x}")
    base = hdr_len
    types = data[base + type_off : base + type_off + type_len]
    strs = data[base + str_off : base + str_off + str_len]
    return types, strs


def getstr(strs, off):
    if off == 0:
        return ""
    end = strs.find(b"\x00", off)
    return strs[off:end].decode(errors="replace")


def parse(types, strs):
    """返回 {type_id: dict}"""
    out = {}
    tid = 1
    i = 0
    n = len(types)
    while i < n:
        name_off, info, size_or_type = struct.unpack_from("<III", types, i)
        vlen = info & 0xFFFF
        kind = (info >> 24) & 0x1F
        kflag = (info >> 31) & 1
        rec = {
            "id": tid,
            "name": getstr(strs, name_off),
            "kind": kind,
            "kind_name": KIND.get(kind, f"?{kind}"),
            "vlen": vlen,
            "size": size_or_type,
            "members": [],
        }
        body = i + 12

        if kind in (4, 5):
            for m in range(vlen):
                mo = body + m * 12
                m_name_off, m_type, m_off = struct.unpack_from("<III", types, mo)
                bit_off = m_off & 0xFFFFFF if kflag else m_off
                bf_size = (m_off >> 24) & 0xFF if kflag else 0
                rec["members"].append(
                    {
                        "name": getstr(strs, m_name_off),
                        "type": m_type,
                        "bit_offset": bit_off,
                        "byte_offset": bit_off // 8,
                        "bitfield_size": bf_size,
                    }
                )
        elif kind == 6:
            rec["enums"] = []
            for m in range(vlen):
                eo = body + m * 8
                e_name_off, e_val = struct.unpack_from("<Ii", types, eo)
                rec["enums"].append({"name": getstr(strs, e_name_off), "value": e_val})
        elif kind == 13:
            rec["params"] = []
            for m in range(vlen):
                po = body + m * 8
                p_name_off, p_type = struct.unpack_from("<II", types, po)
                rec["params"].append({"name": getstr(strs, p_name_off), "type": p_type})

        out[tid] = rec

        extra = EXTRA.get(kind, lambda v: 0)(vlen)
        i = body + extra
        tid += 1
    return out


def main():
    if len(sys.argv) < 3:
        print("usage: btf_struct.py <vmlinux.btf> <struct_name> [--json]")
        return 2
    path, want = sys.argv[1], sys.argv[2]
    as_json = "--json" in sys.argv

    types, strs = load(path)
    tmap = parse(types, strs)

    hits = [
        r for r in tmap.values()
        if r["kind"] in (4, 5) and r["name"] == want
    ]
    if not hits:
        print(f"找不到 struct {want}（可能被 BTF 裁剪了）")
        return 1

    # 同名可能有多个（不同编译单元），取成员最多的那个
    r = max(hits, key=lambda x: len(x["members"]))

    if as_json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
        return 0

    print(f"struct {r['name']}  (type_id={r['id']})")
    print(f"  size = {r['size']} bytes")
    print(f"  members = {len(r['members'])}")
    print()
    print(f"  {'offset':>8}  {'size':>5}  name")
    for m in r["members"]:
        t = tmap.get(m["type"])
        tname = t["name"] if t and t["name"] else (t["kind_name"] if t else "?")
        tsize = t["size"] if t and t["kind"] in (4, 5, 1, 16) else 8
        print(f"  {m['byte_offset']:>8}  {tsize:>5}  {m['name']}  : {tname}")

    # 关键字段速查
    keys = ["name", "mkobj", "kp", "init", "exit", "sect_attrs",
            "notes_attrs", "core_layout", "arch", "sig_ok"]
    print()
    print("  关键偏移:")
    for k in keys:
        for m in r["members"]:
            if m["name"] == k:
                print(f"    {k:14s} = {m['byte_offset']}")
                break
        else:
            print(f"    {k:14s} = (不存在)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
