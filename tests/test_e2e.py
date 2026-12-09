import asyncio
import socket
import struct

from global_vpn.client import start_client
from global_vpn.common.config import ClientConfig, ServerConfig
from global_vpn.server import start_server


async def _start_echo_server():
    async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def test_end_to_end_socks_tunnel():
    async def scenario() -> None:
        password = "e2e-test-secret"
        echo_server, echo_port = await _start_echo_server()
        vpn_server = await start_server(
            ServerConfig(listen_host="127.0.0.1", listen_port=0, password=password)
        )
        vpn_port = vpn_server.sockets[0].getsockname()[1]
        socks_server = await start_client(
            ClientConfig(
                server_host="127.0.0.1",
                server_port=vpn_port,
                password=password,
                socks_host="127.0.0.1",
                socks_port=0,
            )
        )
        socks_port = socks_server.sockets[0].getsockname()[1]

        reader, writer = await asyncio.open_connection("127.0.0.1", socks_port)
        writer.write(b"\x05\x01\x00")  # SOCKS5 greeting: no auth
        await writer.drain()
        assert await reader.readexactly(2) == b"\x05\x00"

        request = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", echo_port)
        writer.write(request)
        await writer.drain()
        reply = await reader.readexactly(10)
        assert reply[1] == 0x00, f"SOCKS5 connect failed: {reply!r}"

        writer.write(b"vpn-e2e-ok")
        await writer.drain()
        assert await reader.readexactly(10) == b"vpn-e2e-ok"

        writer.close()
        await writer.wait_closed()

        socks_server.close()
        vpn_server.close()
        echo_server.close()
        await asyncio.gather(
            socks_server.wait_closed(), vpn_server.wait_closed(), echo_server.wait_closed()
        )

    asyncio.run(scenario())
