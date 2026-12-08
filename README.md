# Network Security

Solutions to the Network Security course labs with capture analysis, exploitation scripts and small reference servers used across the assignments.

## Structure

```
Lab1/   TCP: line-based server / HTTP: mini API / HTTPS: TLS, session and mTLS / HTTP/3: QUIC / Onion: hidden service
Lab2/   Who is behind the NAT? / Which app is calling home?
Lab3/   Crack the office Wi-Fi / Key reinstallation
Lab4/   GATT log / Smart lock
```

Each `LabN/solve.md` lists the Wireshark filters used, the commands to export the capture data with `tshark`, and how to run the scripts. The write-up for each task, like method, findings and flag, is submitted separately as the lab report.

## Lab1 - TCP: line-based server / HTTP: mini API / HTTPS: TLS, session and mTLS / HTTP/3: QUIC / Onion: hidden service

Five standalone servers used as the target of the other labs' captures:

- `task1.py` - line-based TCP server on port 9001
- `task2.py` - HTTP mini API on port 8080
- `task3.py` - HTTPS with sessions and mTLS on ports 8443/8444
- `task4.py` - HTTP/1.1, HTTP/2 and HTTP/3 over the same port 4433
- `task5.py` - Tor onion hidden service on ports 8081/8090

See `Lab1/solve.md` for setup and run instructions.

## Lab2 - Who is behind the NAT? / Which app is calling home?

- `task1.py` isolates the admin's PC behind a NAT router from its TCP SYN signature and reconstructs a token from HTTP headers.
- `task2.py` fingerprints a C2 connection's TLS ClientHello with JA4 and finds the malware's other connections among legitimate browser traffic.

## Lab3 - Crack the office Wi-Fi / Key reinstallation

- The first task covers a WPA2-PSK passphrase with a mask attack, decrypts the traffic and finds the flag. It doesn't have a script.
- `task2.py` exploits a KRACK nonce reuse to recover a login password via keystream reuse and crib dragging.

## Lab4 - GATT log / Smart lock

- `task1.py` reassembles a BLE sensor's log from GATT notifications, deduplicating and reordering out-of-order pieces.
- `task2_key_check.py` reverse-engineers a BLE smart lock's command format and XOR key from several lock/unlock cycles, then `task2.py` builds a live TCP bridge that unlocks the door on demand.

## Dependencies

```bash
pip install pandas scapy cryptography "hypercorn[h3]"
```

`tshark` (bundled with Wireshark) is used throughout to inspect captures and export data to CSV. `hashcat` and `hcxpcapngtool` (or `aircrack-ng`) are needed for Lab3's Wi-Fi cracking task. Lab1's task5 also needs Tor installed.
