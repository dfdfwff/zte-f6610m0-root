#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""极简 CoAP 客户端（GET/POST，仅用 Python 标准库）。

安全边界：仅用于你自己拥有或已获明确授权的设备。
所有目标相关值均通过环境变量提供，本文件不含任何设备标识。

用法:
    export ONT_HOST=<你的设备IP>          # 例如 192.168.1.1
    export ONT_HOST='[fe80::1%eth0]'      # IPv6 链路本地地址（需带作用域）
    python3 coapcli.py get .well-known/core
    python3 coapcli.py post qlink/wlantest '{"LinuxOrder":"id"}'
"""
import os
import random
import socket
import sys

# TEST-NET-1（RFC 5737）占位地址：必须自行设置 ONT_HOST 才会指向真实设备
HOST = os.environ.get("ONT_HOST", "192.0.2.1")
PORT = int(os.environ.get("ONT_COAP_PORT", "5683"))


def _is_ipv6(host: str) -> bool:
    return ":" in host.strip("[]")


def encode_opt(num, val):
    """编码一个 CoAP 选项（本脚本只需 Uri-Path，num<=12 / val<269 场景）。"""
    d = num
    b = b""
    if d < 13:
        head = d << 4
    else:
        head = 13 << 4
        b += bytes([d - 13])
    if len(val) < 13:
        head |= len(val)
    else:
        head |= 13
        b += bytes([len(val) - 13])
    return bytes([head]) + b + val


def build(code, path, payload=b"", token=None, mid=None):
    token = token or bytes([random.randint(1, 255)])
    mid = mid or random.randint(1000, 60000)
    out = bytes([0x41, code, mid >> 8, mid & 0xFF]) + token
    prev = 0
    for seg in path.strip("/").split("/"):
        if not seg:
            continue
        out += encode_opt(11 - prev, seg.encode())  # 11 = Uri-Path
        prev = 11
    if payload:
        out += b"\xff" + payload  # 0xFF = Payload marker
    return out


def parse(data):
    if len(data) < 4:
        return None
    tkl, code = data[0] & 15, data[1]
    mid = (data[2] << 8) | data[3]
    i = 4 + tkl
    prev = 0
    opts = {}
    while i < len(data) and data[i] != 0xFF:
        b = data[i]
        i += 1
        d, l = b >> 4, b & 15
        if d == 13:
            d = data[i] + 13
            i += 1
        elif d == 14:
            d = ((data[i] << 8) | data[i + 1]) + 269
            i += 2
        if l == 13:
            l = data[i] + 13
            i += 1
        elif l == 14:
            l = ((data[i] << 8) | data[i + 1]) + 269
            i += 2
        prev += d
        opts.setdefault(prev, []).append(data[i:i + l])
        i += l
    payload = data[i + 1:] if i < len(data) and data[i] == 0xFF else b""
    return dict(code=code, mid=mid, opts=opts, payload=payload)


def request(method, path, payload=b"", timeout=4):
    code = 0x01 if method == "get" else (0x02 if method == "post" else 0x03)
    host = HOST.strip("[]")
    family = socket.AF_INET6 if _is_ipv6(HOST) else socket.AF_INET
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        if family == socket.AF_INET6:
            # 链路本地地址需要作用域索引，例如 fe80::1%eth0
            if "%" in host:
                addr, iface = host.split("%", 1)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                 iface.encode())
                except OSError:
                    pass
                host = addr
        s.sendto(build(code, path, payload), (host, PORT))
        data, _ = s.recvfrom(4096)
        return parse(data)
    except socket.timeout:
        return None
    finally:
        s.close()


def fmt(r):
    if not r:
        return "no response"
    code = f"{r['code'] >> 5}.{r['code'] & 31}"
    text = r["payload"].decode("utf-8", "replace")
    return f"code={code} payload={text[:400]!r}"


def raw_payload(r):
    """返回解码后的 payload 文本（不含 code），供脚本化处理。"""
    if not r:
        return ""
    return r["payload"].decode("utf-8", "replace")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    method = sys.argv[1].lower()
    for p in sys.argv[2:]:
        payload = b""
        if "=" in p and method == "post":
            p, val = p.split("=", 1)
            payload = val.encode()
        r = request(method, p, payload)
        print(f"  {method.upper():4} /{p:28} => {fmt(r)}")
