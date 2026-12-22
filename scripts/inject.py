import json, os, sys, time
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("ONT_HOST", "192.168.1.1")
from coapcli import request, raw_payload

def inject(cmd, timeout=6):
    payload = json.dumps({"LinuxOrder": cmd}).encode()
    r = request("post", "qlink/wlantest", payload, timeout=timeout)
    if r is None:
        return "<NO RESPONSE>"
    return raw_payload(r).strip()

def read_file(path, max_seg=60, seg=400):
    out = []
    for i in range(max_seg):
        chunk = inject("/bin/busybox dd if=%s bs=%d skip=%d count=1 2>/dev/null" % (path, seg, i))
        if not chunk or chunk == "<NO RESPONSE>":
            break
        out.append(chunk)
        if len(chunk) < seg:
            break
    return "".join(out)

if __name__ == "__main__":
    if sys.argv[1] == "read":
        print(read_file(sys.argv[2]))
    else:
        print(inject(" ".join(sys.argv[1:])))
