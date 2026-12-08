# How to run the tasks

The file names (`task1.py`, `task2.py`, `task2_key_check.py`) are placeholders, so replace them with the real ones.

## Dependencies

```bash
pip install pandas scapy
```

## Task 1 - GATT log

**Wireshark filters used**
- `btcommon.eir_ad.entry.device_name == "ENV-MeetingRoom"` to find the ADV_IND packets of the target sensor.
- `btle.advertising_address == <AdvA>` to find the matching CONNECT_IND and read the new access address of the connection.
- `btle.access_address == <AA>` to isolate the ATT/GATT exchange of that connection.

The access address and the handle of the Log Data characteristic (0x002e) were found by inspecting the CONNECT_IND packet and confirming, in a single notification, that its handle matches the UUID `6e400001-b5a3-f393-e0a9-e50e24dc4179` given in the assignment.

**Run**

```bash
python task1.py
```

The script reads `capture-2_task1.pcap` with scapy, filters the notifications on the connection's access address and on handle 0x002e (the Log Data characteristic; a second characteristic on the same connection, handle 0x002a, is excluded), deduplicates and sorts them by sequence number, then reassembles and prints the log text.

## Task 2 - Smart lock

**Wireshark filters used**
- `btle.access_address == <AA> && btatt` to isolate the ATT/GATT exchange of a single lock/unlock cycle.
- Manual inspection of each ATT packet's opcode and handle (`btatt.opcode`, `btatt.handle`) to map the role of each attribute: the command counter (Read Request/Response), the random challenge (Handle Value Notification), the command frame (Write Request) and the status frame (Handle Value Notification).

Comparing several lock/unlock cycles in the capture allowed deducing the 11-byte XOR key, the frame layout and the fixed high byte of the counter. Which of the two observed opcodes means "unlock" could not be determined from the capture alone and was confirmed empirically against the live bridge.

**Verify the deduced key**

```bash
python task2_key_check.py
```

This separate script reads `capture-2_task2.pcap` with scapy, groups the ATT packets by access address to reconstruct each lock/unlock cycle (counter, challenge, command, status), and checks the deduced key against all of them, raising an assertion error if any cycle is inconsistent.

**Run the live server**

```bash
python task2.py
```

The script listens on port 9101/tcp, reads the `NOTIFY` line with the challenge on each connection, builds a new command frame with the deduced key and layout, keeping a counter in memory that only increases across connections, and sends it back as a `WRITE` line. The counter starts from a value chosen with margin above the highest one seen in the capture, rather than being read from the lock on each connection as the real app does.
