import zlib
import struct
from collections import defaultdict
from scapy.all import rdpcap

pkts = rdpcap("capture-2_task2.pcap")

CMD_HANDLE = 0x0015
CHALLENGE_HANDLE = 0x0012
STATUS_HANDLE = 0x0017

READ_RESPONSE = 0x0b
WRITE_REQUEST = 0x12
NOTIFICATION = 0x1b

cycles = defaultdict(dict)

for pkt in pkts:
    if not pkt.haslayer("BT4LE") or not pkt.haslayer("ATT_Hdr"):
        continue
    aa = pkt["BT4LE"].access_addr
    att = pkt["ATT_Hdr"]
    opcode = att.opcode
    payload = bytes(att.payload)

    if opcode == READ_RESPONSE:
        cycles[aa]["counter"] = payload

    elif opcode == WRITE_REQUEST:
        handle = int.from_bytes(payload[:2], "little")
        value = payload[2:]
        if handle == CMD_HANDLE:
            cycles[aa]["command"] = value

    elif opcode == NOTIFICATION:
        handle = int.from_bytes(payload[:2], "little")
        value = payload[2:]
        if handle == CHALLENGE_HANDLE:
            cycles[aa]["challenge"] = value
        elif handle == STATUS_HANDLE:
            cycles[aa]["status"] = value

KEY = bytes.fromhex("cbdde7f43002919ae455a5")

ok = 0
for aa, c in cycles.items():
    if not all(k in c for k in ("counter", "challenge", "command", "status")):
        continue

    ctr_lo, ctr_hi = c["counter"][0], c["counter"][1]
    challenge = c["challenge"]
    cmd = c["command"]
    status = c["status"]

    ctr_used = (ctr_lo + 1) & 0xFF
    opcode_plain = cmd[0] ^ KEY[0]
    plain = bytes([opcode_plain, ctr_used, ctr_hi]) + challenge
    crc_expected = struct.pack("<I", zlib.crc32(plain) & 0xFFFFFFFF)

    cmd_plain = bytes(x ^ k for x, k in zip(cmd, KEY))
    assert cmd_plain == plain + crc_expected, f"AA {aa:#x}: inconsistent command"

    status_plain = bytes(x ^ k for x, k in zip(status, KEY))
    assert status_plain[0] == 0x00, f"AA {aa:#x}: status is not success"
    assert status_plain[1:7] == plain[1:7], f"AA {aa:#x}: counter/challenge mismatch between command and status"

    ok += 1

print(f"Key verified on {ok} cycles with no exceptions: {KEY.hex()}")