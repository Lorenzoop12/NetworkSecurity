# How to run the tasks

The file names (`task1.py`, ..., `task5.py`) are placeholders, so replace them with the real ones.
Run the tasks one at a time. Tasks 3 and 4 each generate their own `server.crt`, so keep them in separate folders.

## Dependencies

```bash
pip install cryptography "hypercorn[h3]"
```

Task 5 also needs Tor (`tor`) installed.

## Task 1 - TCP line-based server (port 9001)

```bash
python task1.py
```

## Task 2 - HTTP mini API (port 8080)

```bash
python task2.py
```

## Task 3 - HTTPS, session and mTLS (ports 8443 and 8444)

Put `ca.crt` in the same folder as the script, then:

```bash
python task3.py
```

On the first run it generates `server.crt` and `server.key`. To regenerate them, delete both files and restart.

## Task 4 - HTTP/3 with QUIC (port 4433 TCP and UDP)

Open the port in the firewall (example with ufw):

```bash
sudo ufw allow 4433/udp
sudo ufw allow 4433/tcp
```

Start the server:

```bash
python task4.py
```

## Task 5 - Onion hidden service (ports 8081 and 8090)

Put `netsec.auth` in the same folder as the script.

1. The first run creates `torrc` and copies the key into `authorized_clients`.

```bash
python task5.py
```

2. In another terminal, start Tor and wait for it to generate `hostname`:

```bash
tor -f torrc
```

3. Stop and restart the script, that will print the `.onion` address to enter in the form.

```bash
python task5.py
```

Keep both Tor and the script running for a few minutes before the test.
