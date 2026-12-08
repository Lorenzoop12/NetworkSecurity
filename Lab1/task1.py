import asyncio

HOST, PORT = None, 9001

store: dict[str, str] = {}


def process(line: bytes) -> str:
    """Decode one line and dispatch it to the matching command,
    returning the response as a string."""
    text = line.decode("ascii")
    cmd, sep, rest = text.partition(" ")

    if cmd == "PING":
        return "PONG"

    if cmd == "ECHO":
        return rest

    if cmd == "SET":
        key, sep2, value = rest.partition(" ")
        if not sep or not key or not sep2 or value == "":
            return "ERR"
        store[key] = value
        return "OK"

    if cmd == "GET":
        if not sep or not rest:
            return "ERR"
        return store.get(rest, "NOT_FOUND")

    return "ERR"


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    """Read one line at a time from the client, process each one and
    write back its response, keeping the connection open until the
    client disconnects."""
    try:
        while True:
            try:
                raw = await reader.readuntil(b"\n")
            except asyncio.IncompleteReadError:
                break
            writer.write(process(raw[:-1]).encode("ascii") + b"\n")
    finally:
        writer.close()


async def main():
    """Start the TCP server on port 9001 and serve forever."""
    server = await asyncio.start_server(handle, HOST, PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())