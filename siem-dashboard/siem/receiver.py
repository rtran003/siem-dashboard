"""Asyncio syslog receivers: UDP datagrams and TCP streams (newline-delimited or RFC 6587 octet-counted)."""
from __future__ import annotations
import asyncio
import re

_OCTET = re.compile(rb"^(\d{1,6}) ")


def drain(buf: bytes, emit) -> bytes:
    """Extract complete messages from a TCP buffer; return the unconsumed remainder."""
    while buf:
        m = _OCTET.match(buf)
        if m:
            n, start = int(m[1]), m.end()
            if len(buf) < start + n:
                break
            emit(buf[start:start + n].decode(errors="replace")); buf = buf[start + n:]
        else:
            i = buf.find(b"\n")
            if i < 0:
                break
            line, buf = buf[:i], buf[i + 1:]
            if line.strip():
                emit(line.decode(errors="replace"))
    return buf


class _UDP(asyncio.DatagramProtocol):
    def __init__(self, sink): self.sink = sink
    def datagram_received(self, data, addr):
        for line in data.decode(errors="replace").splitlines():
            if line.strip():
                self.sink(line, addr[0])


async def start_syslog(sink, host="0.0.0.0", udp_port=5514, tcp_port=5514):
    """sink(line, peer_ip). Returns handles to close on shutdown."""
    loop = asyncio.get_running_loop()
    handles = {}
    if udp_port:
        handles["udp"], _ = await loop.create_datagram_endpoint(lambda: _UDP(sink), local_addr=(host, udp_port))

    async def on_conn(reader, writer):
        peer = (writer.get_extra_info("peername") or ("unknown",))[0]
        buf = b""
        try:
            while data := await reader.read(65536):
                buf = drain(buf + data, lambda m: sink(m, peer))
                if len(buf) > (1 << 20):      # guard against a peer that never sends a delimiter
                    buf = b""
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    if tcp_port:
        handles["tcp"] = await asyncio.start_server(on_conn, host, tcp_port)
    return handles


async def stop_syslog(handles):
    if "udp" in handles: handles["udp"].close()
    if "tcp" in handles:
        handles["tcp"].close(); await handles["tcp"].wait_closed()
