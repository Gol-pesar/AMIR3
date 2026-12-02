import asyncio
import base64
import hashlib
import hmac
import json
import os
import struct
import urllib.request
import uuid

SCRIPT_ENDPOINT = "https://script.google.com/macros/s/YOUR_DEPLOYMENT_ID/exec"
SHARED_KEY = b"1234"
PROXY_ADDR = ""
BIND_HOST = "127.0.0.1"
BIND_PORT = 1080


def xor_stream(buf: bytes, key: bytes) -> bytes:
    if not buf:
        return b""
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(buf))


def pack_handshake(host: str, port: int, first_payload: bytes = b"", proxy_addr: str = PROXY_ADDR):
    iv = os.urandom(16)
    session_key = bytes(SHARED_KEY[i % len(SHARED_KEY)] ^ iv[i] for i in range(16))

    host_raw = host.encode("utf-8")
    proxy_raw = proxy_addr.strip().encode("utf-8")

    clear = (
        b"\x01"
        + struct.pack("!H", port)
        + b"\x02"
        + bytes([len(host_raw)])
        + host_raw
        + struct.pack("!H", len(proxy_raw))
        + proxy_raw
        + first_payload
    )
    cipher = xor_stream(clear, session_key)
    return iv + cipher, session_key


def send_relay_sync(sid: str, action: str, payload: bytes) -> dict:
    body = json.dumps({
        "sid": sid,
        "action": action,
        "data": base64.b64encode(payload).decode("ascii") if payload else "",
    }).encode("utf-8")

    request = urllib.request.Request(
        SCRIPT_ENDPOINT,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=25) as response:
        return json.loads(response.read().decode("utf-8"))


async def call_relay(loop, gate: asyncio.Lock, sid: str, action: str, payload: bytes) -> dict:
    async with gate:
        return await loop.run_in_executor(None, send_relay_sync, sid, action, payload)


async def serve_socks5(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    sid = str(uuid.uuid4())
    gate = asyncio.Lock()
    loop = asyncio.get_running_loop()
    opened = False

    try:
        hello = await reader.read(262)
        if not hello or hello[0] != 0x05:
            return
        writer.write(b"\x05\x00")
        await writer.drain()

        cmd_hdr = await reader.readexactly(4)
        if cmd_hdr[1] != 0x01:
            return

        atyp = cmd_hdr[3]
        if atyp == 1:
            host = ".".join(str(b) for b in await reader.readexactly(4))
        elif atyp == 3:
            n = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(n)).decode("utf-8")
        elif atyp == 4:
            host = ":".join(f"{w:x}" for w in struct.unpack("!8H", await reader.readexactly(16)))
        else:
            return

        port = struct.unpack("!H", await reader.readexactly(2))[0]

        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()

        try:
            initial = await asyncio.wait_for(reader.read(8192), timeout=0.2)
        except asyncio.TimeoutError:
            initial = b""

        hs_packet, session_key = pack_handshake(host, port, initial, PROXY_ADDR)
        res = await call_relay(loop, gate, sid, "init", hs_packet)

        if res.get("status") != 200:
            return

        down_raw = base64.b64decode(res.get("data", ""))
        if len(down_raw) < 16:
            return

        expected_tag = hmac.new(session_key, b"OK", hashlib.sha256).digest()[:16]
        if xor_stream(down_raw[:16], session_key) != expected_tag:
            return

        opened = True

        if len(down_raw) > 16:
            writer.write(xor_stream(down_raw[16:], session_key))
            await writer.drain()

        quiet_cycles = 0
        while True:
            poll_wait = 0.08 if quiet_cycles < 5 else 0.35
            try:
                up_data = await asyncio.wait_for(reader.read(32768), timeout=poll_wait)
                if up_data == b"":
                    break
            except asyncio.TimeoutError:
                up_data = b""

            enc_up = xor_stream(up_data, session_key) if up_data else b""
            res = await call_relay(loop, gate, sid, "push", enc_up)

            if res.get("status") != 200:
                break

            b64_chunk = res.get("data", "")
            if b64_chunk:
                enc_down = base64.b64decode(b64_chunk)
                if enc_down:
                    quiet_cycles = 0
                    writer.write(xor_stream(enc_down, session_key))
                    await writer.drain()
            else:
                quiet_cycles = 0 if up_data else quiet_cycles + 1

            if res.get("alive") == "0":
                break

    except Exception:
        pass
    finally:
        if opened:
            try:
                await call_relay(loop, gate, sid, "close", b"")
            except Exception:
                pass
        try:
            writer.close()
        except Exception:
            pass


async def run_proxy():
    server = await asyncio.start_server(serve_socks5, BIND_HOST, BIND_PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(run_proxy())
