import sys, re, time, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
from tel import T

REMOTE = sys.argv[1]
OUT = sys.argv[2]

t = T("192.168.1.1", timeout=15)
assert t.login("root", ["Zte521"])
print(t.run('/bin/busybox hexdump -v -e \'/1 "%02x"\' ' + REMOTE + ' > /tmp/pull.hex'))
print(t.run("/bin/busybox wc -c /tmp/pull.hex"))
t.buf = ""
t.send("/bin/busybox tail -c +1 /tmp/pull.hex")
t.read_for(20)
hexs = re.sub(r"[^0-9a-f]", "", t.buf.split("/tmp/pull.hex")[-1])
blob = bytes.fromhex(hexs)
open(OUT, "wb").write(blob)
print("saved", OUT, len(blob), "bytes")
