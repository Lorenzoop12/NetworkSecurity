import socket
import struct
import zlib

HOST = "0.0.0.0"
PORT = 9101

KEY = bytes.fromhex("cbdde7f43002919ae455a5")
assert len(KEY) == 11

CMD_HANDLE = 0x0015
UNLOCK_OPCODE = 0x01
CTR_HI_FIXED = 0x01

counter = 0x30


def build_frame(opcode: int, counter_val: int, challenge: bytes) -> bytes:
    """Build the 11-byte command frame and XOR it with the deduced key."""
    ctr_lo = counter_val & 0xFF
    ctr_hi = CTR_HI_FIXED
    plain = bytes([opcode, ctr_lo, ctr_hi]) + challenge
    crc = struct.pack("<I", zlib.crc32(plain) & 0xFFFFFFFF)
    plain_full = plain + crc
    cipher = bytes(p ^ k for p, k in zip(plain_full, KEY))
    return cipher


def handle_connection(conn: socket.socket, addr) -> None:
    """Handle one connection from the lock by reading its NOTIFY line with the
    challenge, building the matching command frame, and sending it back as WRITE."""
    global counter
    f = conn.makefile("rwb", buffering=0)

    line = f.readline()
    if not line:
        print(f"[{addr}] connection closed")
        return

    text = line.decode().strip()

    parts = text.split()
    if len(parts) != 3 or parts[0] != "NOTIFY":
        print(f"[{addr}] unexpected line, ignoring")
        return

    challenge = bytes.fromhex(parts[2])

    counter += 1
    frame = build_frame(UNLOCK_OPCODE, counter, challenge)

    out_line = f"WRITE 0x{CMD_HANDLE:04x} {frame.hex()}\n"
    f.write(out_line.encode())


def main():
    """Listen on port 9101/tcp and handle each connection from the lock."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(5)

    while True:
        conn, addr = s.accept()
        try:
            handle_connection(conn, addr)
        except Exception as e:
            print(f"[{addr}] error: {e}")
        finally:
            conn.close()


if __name__ == "__main__":
    main()