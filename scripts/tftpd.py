import socket, sys, os, struct
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

OUT = sys.argv[1] if len(sys.argv) > 1 else "work/tftp_out.bin"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 69))
s.settimeout(120)
print("TFTP listening on :69, writing to", OUT)
data, addr = s.recvfrom(2048)
opcode = struct.unpack("!H", data[:2])[0]
if opcode != 2:
    print("not WRQ, opcode", opcode); sys.exit(1)
parts = data[2:].split(b"\x00")
fname = parts[0].decode()
print("WRQ from", addr, "file:", fname, "mode:", parts[1])
# ACK block 0
s.sendto(struct.pack("!HH", 0, 0), addr)
out = open(OUT, "wb")
expect = 1
while True:
    pkt, addr = s.recvfrom(2048)
    op, blk = struct.unpack("!HH", pkt[:4])
    if op == 3:  # ERROR
        print("device error:", pkt[4:].decode(errors="replace")); break
    if op == 4:  # DATA
        payload = pkt[4:]
        if blk != expect:
            print("block mismatch", blk, "expect", expect)
        out.write(payload)
        s.sendto(struct.pack("!HH", 0, blk), addr)
        if len(payload) < 512:
            break
        expect += 1
out.close()
print("saved", OUT, os.path.getsize(OUT), "bytes")
