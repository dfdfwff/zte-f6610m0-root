import sys, re
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
try:
    from Crypto.Cipher import AES
except ImportError:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    class AES:
        MODE_ECB = "ecb"; MODE_CBC = "cbc"
        @staticmethod
        def new(key, mode, iv=None):
            c = Cipher(algorithms.AES(key), modes.ECB() if mode == "ecb" else modes.CBC(iv)).decryptor()
            class _D:
                def decrypt(self, data):
                    if len(data) % 16: data += b"\x00" * (16 - len(data) % 16)
                    return c.update(data)
            return _D()

def strings(b, minlen=5):
    return re.findall(rb"[\x20-\x7e]{%d,}" % minlen, b)

KEYS = [b"nXkzj3E4cd1artzH", b"Zte521\x00\x00\x00\x00\x00\x00\x00", b"zte521\x00\x00\x00\x00\x00\x00\x00",
        b"\x00"*16, b"saUsXjSqtez8XuyF", b"20240101ZTEF6610", b"F6610M0\x00\x00\x00\x00\x00\x00\x00"]
IVS = [b"\x00"*16, b"nXkzj3E4cd1artzH", b"saUsXjSqtez8XuyF", b"ZTEBaidu1234567"]

for name in ["work/db_user_cfg.bin", "work/webpri.bin"]:
    data = open(name, "rb").read()
    print("="*20, name, len(data))
    print("raw strings:", [s[:60] for s in strings(data)][:10])
    # XOR single byte
    for k in range(256):
        d = bytes(b ^ k for b in data)
        ss = strings(d, 8)
        if any(x in d for x in [b"WebRepKey", b"DevAuthInfo", b"Pass", b"User", b"<?xml", b"<Tbl"]):
            print("XOR", hex(k), "->", [s[:50] for s in ss][:6])
    for key in KEYS:
        for mode, iv in [("ECB", None), ("CBC", b"\x00"*16), ("CBC", key), ("CBC", b"saUsXjSqtez8XuyF")]:
            try:
                if mode == "ECB":
                    pt = AES.new(key, AES.MODE_ECB).decrypt(data[:len(data)//16*16])
                else:
                    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(data[:len(data)//16*16])
                ss = strings(pt, 8)
                if ss:
                    print("AES", key, mode, iv[:4], "->", [s[:60] for s in ss][:8])
            except Exception:
                pass
