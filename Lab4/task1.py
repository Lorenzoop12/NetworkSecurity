from scapy.all import rdpcap
import pandas as pd

pkts = rdpcap("capture-2_task1.pcap")

results = []
for i, pkt in enumerate(pkts, start=1):
    if pkt.haslayer("BT4LE") and pkt["BT4LE"].access_addr == 0xdcba2dc9:
        if pkt.haslayer("ATT_Hdr") and pkt["ATT_Hdr"].opcode == 0x1b:
            notif = pkt["Handle Value Notification"]
            handle = notif.gatt_handle
            raw = bytes(notif.value)
            seq = int.from_bytes(raw[:2], "little")
            text = raw[2:]
            results.append((i, handle, seq, text))

df = pd.DataFrame(results, columns=["frame", "handle", "seq", "text"])
df = df[df["handle"] == 46].drop_duplicates(subset="seq").sort_values("seq")

full_text = b"".join(df["text"])
print(full_text.decode(errors="replace"))