# How to run the tasks

The file names (`capture-2_task1.pcap`, `capture-2_task2.pcap`, `expense-form.txt`, `task2.py`) are placeholders, so replace them with the real ones.

On Windows, if `tshark` or `hashcat` are not in PATH, call it with its full path, e.g. `C:\Program Files\Wireshark\tshark.exe`, and, in the case of `tshark`, redirect its output with `| Out-File -Encoding ascii <file>.csv` instead of `>`, otherwise PowerShell saves the file in UTF-16 and Python fails to read it.

## Dependencies

```bash
pip install pandas scapy
```

`tshark` (bundled with Wireshark) is used to inspect the capture and export the CSV file. `hashcat` and `hcxpcapngtool` (or `aircrack-ng`) are used to recover the Wi-Fi passphrase.

## Task 1 - Crack the office Wi-Fi

**Wireshark filters used**
- `wlan.bssid == <BSSID>` to compare the beacons and the EAPOL exchange of each access point.
- `eapol` to list the handshakes.
- `wlan.fc.protected == 1 && wlan.bssid == <BSSID>` to compare the amount of encrypted data traffic per network.
- `wlan.addr == <MAC> && wlan.fc.protected == 1` to check which station generated real traffic after its handshake.

**Recover the passphrase**

Convert the capture to hashcat format (via `hcxpcapngtool` or the online converter at hashcat.net/cap2hashcat), then run a mask attack with the known passphrase pattern:

```bash
hashcat -m 22000 -a 3 target.22000 "Acme?d?d?d?d?d?d"
hashcat -m 22000 target.22000 --show
```

**Decrypt and find the flag**

In Wireshark, add a decryption key under Preferences → Protocols → IEEE 802.11 → Decryption keys, type `wpa-pwd`, value `<passphrase>:Acme-WiFi`, then filter:

```
http contains "netsec{"
```

## Task 2 - Key reinstallation

**Wireshark filters used**
- `eapol && wlan.bssid == <BSSID>` to find the retransmitted message 3 and identify the KRACK victim.
- `wlan.ta == <MAC_phone> && wlan.fc.protected == 1` to list only the data frames transmitted by the victim, since the CCMP nonce depends on the transmitter address.

**Export the data frames transmitted by the victim**

```bash
tshark -r capture-2_task2.pcap -Y "wlan.ta == dc:a6:32:12:e2:0b && wlan.fc.protected == 1" -T fields -E header=y -E separator=";" -e frame.number -e wlan.ccmp.extiv -e frame.len | Out-File -Encoding ascii krack.csv
```

**Run**

```bash
python task2.py
```

The script reads `krack.csv`, `capture-2_task2.pcap` and `expense-form.txt` from the working directory. It first merges the frames before and after the key reinstallation (frame 325, the retransmitted message 3) on their shared CCMP packet number, which identifies frame 245 (the upload of the expense form) and frame 422 (the login request) as the only valid pair, both transmitted by the victim. It then extracts and XORs their encrypted bodies to recover the login request.
