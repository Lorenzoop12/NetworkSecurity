import pandas as pd

# ClientHello
hello = pd.read_csv("hello.csv", sep=";")
print(f"Number of ClientHellos: {len(hello)}")

print(f"Distinct JA4s and number of connections for each:\n{hello.groupby("tls.handshake.ja4").size()}")

anchor_ja4 = "t13d1516h2_8daaf6152771_9829734ff3cf"
mal = hello[hello["tls.handshake.ja4"] == anchor_ja4].sort_values("frame.time_relative")
print(f"Number of malware connections: {len(mal)}")
print(f"TCP stream, capture interval and SNI of each connection, sorted by capture order:\n{mal[["frame.time_relative", "tls.handshake.extensions_server_name"]]}")

labels = mal["tls.handshake.extensions_server_name"].str.split(".").str[0]
print(f"First label of SNIs: {labels.tolist()}")
token = "".join(labels.tolist())

print(f"Token: netsec{{{token}}}")