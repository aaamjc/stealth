import sys
sys.path.insert(0, r'D:\xm\ghost\tools')
from btf_struct import load, parse
types, strs = load(r'D:\xm\ghost\out\vmlinux.btf')
tmap = parse(types, strs)
hits = [r for r in tmap.values() if r['kind'] == 4 and r['name'] == 'mm_struct']
r = max(hits, key=lambda x: len(x['members']))
out = ['mm_struct size=%d members=%d' % (r['size'], len(r['members']))]
for m in r['members']:
    out.append('  %5d  %s' % (m['byte_offset'], m['name']))
open(r'D:\xm\ghost\out\mmstruct.txt', 'w', encoding='utf-8').write('\n'.join(out))
print('written', len(r['members']), 'members')
