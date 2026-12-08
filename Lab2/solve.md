# How to run the tasks

The file names (`capture-2_task1.pcap`, `capture-2_task2.pcap`, `task1.py`, `task2.py`) are placeholders, so replace them with the real ones. Each task needs its own capture exported to CSV before running the script.

On Windows, if `tshark` is not in PATH, call it with its full path, e.g. `C:\Program Files\Wireshark\tshark.exe`, and redirect its output with `| Out-File -Encoding ascii <file>.csv` instead of `>`, otherwise PowerShell saves the file in UTF-16 and pandas fails to read it.

## Dependencies

```bash
pip install pandas scapy
```

`tshark` (bundled with Wireshark) is required to export the CSV files.

## Task 1 - Who is behind the NAT

**Wireshark filters used**
- `http.request.method == "POST" && http.request.uri contains "login"` to find the anchor.
- `tcp.flags.syn==1 && tcp.flags.ack==0` to list every client SYN.

**Export the SYN signatures**

```bash
tshark -r capture-2_task1.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0" -T fields -E header=y -E separator=";" -e tcp.stream -e frame.time_relative -e ip.ttl -e tcp.window_size_value -e tcp.options.mss_val -e tcp.options.wscale.shift -e tcp.options.timestamp.tsval | Out-File -Encoding ascii syn.csv
```

**Export the HTTP requests**

```bash
tshark -r capture-2_task1.pcap -Y "http.request" -T fields -E separator=";" -e tcp.stream -e http.request.line | Out-File -Encoding ascii http.csv
```

**Run**

```bash
python task1.py
```

## Task 2 - Which app is calling home

**Wireshark filters used**
- `tls.handshake.extensions_server_name contains "syncbridge"` to find the anchor connection.
- `tls.handshake.type == 1` to list every ClientHello.

**Export the ClientHellos**

```bash
tshark -r capture-2_task2.pcap -Y "tls.handshake.type == 1" -T fields -E header=y -E separator=";" -e tcp.stream -e frame.time_relative -e tls.handshake.extensions_server_name -e tls.handshake.ja4 | Out-File -Encoding ascii hello.csv
```

**Run**

```bash
python task2.py
```
