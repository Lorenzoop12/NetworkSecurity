import pandas as pd

# Anchor SYN
df = pd.read_csv("syn.csv", sep=";")
anchor = df[(df["ip.ttl"] == 63) &
            (df["tcp.window_size_value"] == 65535) &
            (df["tcp.options.mss_val"] == 1400) &
            (df["tcp.options.wscale.shift"] == 10)]
print(f"Anchor lenght: {len(anchor)}")

# HTTP requests
df_http = pd.read_csv("http.csv", sep=";", header=None, names=["tcp.stream", "line"])
df_http[["n", "hex"]] = df_http["line"].str.extract(r"X-Trace:\s*(\d)-([0-9a-f]{6})")

anchor_stream = df_http[df_http["tcp.stream"].isin(anchor["tcp.stream"])]
print(f"Number of requests: {len(anchor_stream)}")

anchor_stream = anchor_stream.sort_values("n")
print(f"TCP stream, n and header of each request:\n{anchor_stream[["n", "hex"]]}")

pieces = anchor_stream.drop_duplicates("n").sort_values("n")["hex"]
print(f"Headers sorted by n and without duplicates: {pieces.tolist()}")
token = "".join(pieces)

print(f"Token: netsec{{{token}}}")