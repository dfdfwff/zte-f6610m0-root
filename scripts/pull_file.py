import sys, re, time, base64, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from tel import T

REMOTE = sys.argv[1]
OUT = sys.argv[2]
CHUNK = 24000  # bytes per hexdump pass

t = T("192.168.1.1", timeout=15)
assert t.login("root", ["Zte521"])
print(t.run("/bin/busybox ls -la " + REMOTE))
total = int(re.search(r"root\s+root\s+(\d+)", t.buf).group(1))
blob = bytearray()
skip = 0
while skip < total:
    n = min(CHUNK, total - skip)
    t.buf = ""
    cmd = '/bin/busybox hexdump -v -e \'/1 "%02x"\' -s ' + str(int(skip)) + ' -n ' + str(int(n)) + ' ' + REMOTE
    t.send(cmd)
    time.sleep(0.3)
    t.send("echo __QQ__")
    t.read_until(["__QQ__"], 120)
    tail = t.buf.split(REMOTE)[-1].split("__QQ__")[0]
    hexs = re.sub(r"[^0-9a-f]", "", tail)
    chunk = bytes.fromhex(hexs)
    blob += chunk
    print("chunk skip=%d n=%d got=%d total=%d" % (skip, n, len(chunk), len(blob)))
    skip += n
open(OUT, "wb").write(bytes(blob))
print("saved", OUT, len(blob))
