# Broken and large upload files for shell.mjs, made from one real .nessus into a scratch folder (never the repo).
# usage: python3 -I mkbad.py <file.nessus> <outDir>
import sys, re, os
src, out = sys.argv[1], sys.argv[2]
t = open(src, encoding='utf-8', errors='replace').read()
__import__('os').makedirs(out, exist_ok=True)
open(out + '/truncated.nessus', 'w').write(t[:len(t)//2])
open(out + '/empty.nessus', 'w').close()
open(out + '/picture.nessus', 'wb').write(b'\x89PNG\r\n\x1a\n' + os.urandom(20000))
open(out + '/shopping.csv', 'w').write('item,qty,price\napples,3,2\nmilk,1,4\n')
open(out + '/noreport.xml', 'w').write('<?xml version="1.0"?><catalog><book id="1">hello</book></catalog>')
# a large derived copy: the real hosts repeated under new addresses (scratch only)
hosts = re.findall(r'<ReportHost .*?</ReportHost>', t, re.S)
head, tail = t[:t.index('<ReportHost ')], t[t.rindex('</ReportHost>') + len('</ReportHost>'):]
with open(out + '/big.nessus', 'w') as f:
    f.write(head)
    for i in range(400):
        h = hosts[i % len(hosts)]
        ip = '10.%d.%d.%d' % (20 + i // 62500, i // 250, i % 250 + 1)
        f.write(re.sub(r'<ReportHost name="[^"]*"', '<ReportHost name="%s"' % ip, h).replace('name="host-ip">', 'name="host-ip-old">'))
    f.write(tail)
