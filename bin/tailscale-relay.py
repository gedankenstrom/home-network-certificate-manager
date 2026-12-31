#!/usr/bin/env python3
"""Fixed TCP relay. Runs unprivileged in the managed node's network namespace."""
import asyncio
import ssl
import sys


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        if writer.can_write_eof():
            writer.write_eof()


async def connect_upstream(args):
    if args[0] == "network":
        _, address, port, scheme, tls_name = args
        options = {}
        if scheme == "https":
            options = {"ssl": ssl.create_default_context(), "server_hostname": tls_name}
        return await asyncio.open_connection(address, int(port), **options)
    return await asyncio.open_connection("hnc-target", int(args[0]))


async def handle(reader, writer):
    upstream = None
    try:
        remote, upstream = await asyncio.wait_for(connect_upstream(sys.argv[1:]), 10)
        await asyncio.gather(pipe(reader, upstream), pipe(remote, writer))
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
        if upstream:
            upstream.close()


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", 18080)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
