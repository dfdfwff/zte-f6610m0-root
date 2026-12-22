import socket, sys, time
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

def parse(buf):
    out, rep, i = bytearray(), bytearray(), 0
    while i < len(buf):
        b = buf[i]
        if b == IAC and i + 1 < len(buf):
            cmd = buf[i + 1]
            if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(buf):
                rep += bytes([IAC, WONT if cmd == DO else DONT, buf[i + 2]])
                i += 3
                continue
            if cmd == SB:
                j = buf.find(bytes([IAC, SE]), i + 2)
                i = (j + 2) if j != -1 else len(buf)
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return bytes(out).decode("utf-8", "replace"), bytes(rep)

class T:
    def __init__(self, host, port=23, timeout=8):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.setblocking(False)
        self.buf = ""
    def _recv(self, wait=0.3):
        import select
        r, _, _ = select.select([self.s], [], [], wait)
        if not r: return False
        try: data = self.s.recv(8192)
        except BlockingIOError: return False
        if not data: return False
        txt, rep = parse(data)
        if rep: self.s.sendall(rep)
        self.buf += txt
        return True
    def read_until(self, tokens, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            for t in tokens:
                if t in self.buf: return t
            self._recv(0.25)
        return None
    def read_for(self, sec=2):
        end = time.time() + sec
        while time.time() < end: self._recv(0.2)
        return self.buf
    def send(self, line): self.s.sendall(line.encode() + b"\r\n")
    def run(self, cmd, timeout=12):
        self.buf = ""
        self.send(cmd)
        time.sleep(0.3)
        self.send("echo __X__")
        self.read_until(["__X__"], timeout)
        out = self.buf.split("__X__")[0]
        lines = [l.rstrip() for l in out.splitlines() if l.strip() and not l.strip().startswith("/ #") and l.strip() != "echo"]
        return "\n".join(lines).strip()
    def login(self, user, passwords):
        self.read_until(["login:", "Login:"], 8)
        for pw in passwords:
            self.buf = ""
            self.send(user)
            got = self.read_until(["assword:", "incorrect", "Login:"], 6)
            if got != "assword:":
                print("  no password prompt:", self.buf[:100]); continue
            self.buf = ""
            self.send(pw)
            got = self.read_until(["/ #", "$", "#", "incorrect", "Login:"], 6)
            if got in ("/ #", "#", "$"):
                return True
            print("  login failed:", self.buf[:120])
        return False

if __name__ == "__main__":
    t = T("192.168.1.1")
    creds = [("root", ["Zte521"]), ("factorymode", ["nE%jA@5b"]), ("telecomadmin", ["nE7jA%5m"]), ("CMCCAdmin", ["aDm8H%MdA"])]
    ok = False
    for u, pws in creds:
        print("try", u)
        if t.login(u, pws):
            print("LOGIN OK:", u)
            ok = True
            break
    if not ok:
        sys.exit(1)
    for cmd in sys.argv[1:] or ["id", "uname -a"]:
        print("$", cmd)
        print(t.run(cmd))
    t.read_for(1)
