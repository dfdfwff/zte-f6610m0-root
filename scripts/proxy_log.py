import socket, threading, sys, time, os
OUTBIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxy_capture.bin")
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

LISTEN = ("0.0.0.0", 8888)
TARGET = ("192.168.1.1", 80)

def pipe(src, dst, tag):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if tag.startswith("REQ"):
                data = data.replace(b"Host: 192.168.1.9:8888", b"Host: 192.168.1.1")
            with open(OUTBIN, "ab") as f:
                f.write(("=== %s ===\n" % tag).encode())
                f.write(data)
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try: dst.shutdown(socket.SHUT_WR)
        except OSError: pass

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(LISTEN)
srv.listen(5)
print("proxy 8888 -> 192.168.1.1:80 logging to work/proxy_capture.bin")
n = 0
while True:
    cli, addr = srv.accept()
    n += 1
    tgt = socket.create_connection(TARGET)
    threading.Thread(target=pipe, args=(cli, tgt, "REQ%d %s" % (n, addr)), daemon=True).start()
    threading.Thread(target=pipe, args=(tgt, cli, "RESP%d" % n), daemon=True).start()
