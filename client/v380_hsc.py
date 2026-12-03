"""Authenticated HSC protocol subset from the 2026-10-29 public snapshot."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
import secrets
import select
import socket
import struct
import time
from typing import Any
import urllib.error
import urllib.request

DEFAULT_DISPATCH = "http://dispatch.av380.net:8001"
DEFAULT_API = "https://mapi.av380.net"
DEFAULT_SECRET = "http://secret.av380.net"
DISPATCH_SALT = "hsdata2022"
CHANNEL_SALT = "2021Mr"


class V380Error(RuntimeError):
    pass


class KeyExchangeError(V380Error):
    """Structured rejection, so callers can discard credentials without parsing logs."""
    def __init__(self, outer_code, device_code):
        self.outer_code, self.device_code = outer_code, device_code
        super().__init__(f'HTTPS key exchange rejected: outer={outer_code} tr={device_code}')


def _aes_cipher(key: bytes, iv: bytes | None, encrypt: bool):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise V380Error("python package 'cryptography' is required for AES") from exc
    mode = modes.ECB() if iv is None else modes.CBC(iv)
    context = Cipher(algorithms.AES(key), mode)
    return context.encryptor() if encrypt else context.decryptor()


def _pkcs7(data: bytes) -> bytes:
    amount = 16 - len(data) % 16
    return data + bytes([amount]) * amount


def _unpkcs7(data: bytes) -> bytes:
    if not data or data[-1] < 1 or data[-1] > 16 or data[-data[-1]:] != bytes([data[-1]]) * data[-1]:
        raise V380Error("invalid AES padding in camera response")
    return data[:-data[-1]]


def _compact_json(value: Any) -> str:
    # Android JSONObject.toString() is compact and preserves insertion order.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _post_json(url: str, body: dict[str, Any], headers: dict[str, str] | None = None,
               timeout: float = 15.0) -> dict[str, Any]:
    raw = _compact_json(body).encode("utf-8")
    request_headers = {"Content-Type": "application/json; charset=utf-8"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, data=raw, headers=request_headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read(2 * 1024 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise V380Error(f"HTTP {exc.code} from {url}") from None
    except OSError as exc:
        raise V380Error(f"request to {url} failed: {exc}") from exc
    if len(payload) > 2 * 1024 * 1024:
        raise V380Error(f"oversize response from {url}")
    try:
        result = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError):
        raise V380Error(f"non-JSON response from {url}") from None
    if not isinstance(result, dict):
        raise V380Error(f"unexpected response format from {url}")
    return result


@dataclass(frozen=True)
class Relay:
    host: str
    call_port: int
    trans_port: int


def discover_relays(device_id: int, dispatch_base: str = DEFAULT_DISPATCH,
                    timeout: float = 15.0) -> tuple[dict[str, Any], list[Relay]]:
    timestamp = int(time.time())
    signing_text = (
        f"dev_id={device_id}&platform=20001&timestamp={timestamp}{DISPATCH_SALT}"
    )
    body = {
        "dev_id": device_id,
        "platform": 20001,
        "timestamp": timestamp,
        "sign": hashlib.sha1(signing_text.encode("utf-8")).hexdigest(),
    }
    response = _post_json(
        dispatch_base.rstrip("/") + "/api/v1/get_stream_server", body, timeout=timeout
    )
    relays: list[Relay] = []
    for item in response.get("data") or []:
        if not isinstance(item, dict):
            continue
        tp = item.get("tp") or {}
        host = item.get("domain") or item.get("ip")
        if host and tp.get("call_port"):
            relays.append(
                Relay(str(host), int(tp["call_port"]), int(tp.get("trans_port") or 0))
            )
    return response, relays


def call_channel(relay: Relay, device_id: int, access_token: str = "",
                 call_type: int = 2, timeout: float = 30.0) -> dict[str, Any]:
    """Ask the relay to wake a device. APK constant 2 means live preview."""
    timestamp = int(time.time())
    body = {
        "mr": {
            "params": {
                "access_token": access_token,
                "device_id": device_id,
                "call": call_type,
            }
        },
        "timestamp": timestamp,
    }
    body_text = _compact_json(body)
    inner = hashlib.md5((body_text + str(timestamp)).encode("utf-8")).hexdigest()
    signature = hashlib.md5((inner + CHANNEL_SALT).encode("utf-8")).hexdigest()
    url = f"http://{relay.host}:{relay.call_port}/v1/app/call"
    return _post_json(url, body, {"Signature": signature}, timeout=timeout)


def fetch_device_list(access_token: str, api_base: str = DEFAULT_API,
                      timeout: float = 15.0) -> dict[str, Any]:
    """Account device list request reconstructed from OkHttpUtil.updateUserDeviceList."""
    timestamp = int(time.time())
    fields = (
        f"accesstoken={access_token}&from_app=V380Pro&get_sub_server=20"
        f"&language=en&registrationid=&timestamp={timestamp}"
        "&type=all&ver=1008hsshop2016"
    )
    body = {
        "accesstoken": access_token,
        "from_app": "V380Pro",
        "get_sub_server": 20,
        "language": "en",
        "registrationid": "",
        "sign": hashlib.md5(fields.encode("utf-8")).hexdigest(),
        "timestamp": timestamp,
        "type": "all",
        "ver": 1008,
    }
    return _post_json(api_base.rstrip("/") + "/device/list", body, timeout=timeout)


def fetch_device_public_key(access_token: str, device_id: int,
                            api_base: str = DEFAULT_API,
                            timeout: float = 15.0) -> dict[str, Any]:
    """Request the current public key exactly as SDK getDevicePKey()."""
    timestamp = int(time.time())
    signing_text = (
        f"accesstoken={access_token}&deviceid={device_id}"
        f"&timestamp={timestamp}hsshop2016"
    )
    body = {
        "accesstoken": access_token,
        "deviceid": device_id,
        "timestamp": timestamp,
        "sign": hashlib.md5(signing_text.encode("utf-8")).hexdigest(),
    }
    return _post_json(api_base.rstrip("/") + "/device/renew-public-key",
                      body, timeout=timeout)


def account_login(username: str, password: str, api_base: str = DEFAULT_API,
                  timeout: float = 15.0) -> dict[str, Any]:
    """Log in exactly as V380 Pro's OkHttpUtil.accountLogin()."""
    encrypted = _aes_cipher(b"1234567890123456", None, True).update(
        _pkcs7(password.encode("utf-8"))
    ).hex()
    timestamp = int(time.time())
    signing_text = (
        f"password={encrypted}&phonetoken=100&timestamp={timestamp}"
        f"&username={username}hsshop2016"
    )
    body = {
        "username": username,
        "password": encrypted,
        "phonetoken": "100",
        "sign": hashlib.md5(signing_text.encode("utf-8")).hexdigest(),
        "timestamp": timestamp,
    }
    return _post_json(api_base.rstrip("/") + "/user/login", body, timeout=timeout)


def _find_device(value: Any, device_id: int) -> dict[str, Any] | None:
    if isinstance(value, dict):
        identifiers = (value.get("deviceid"), value.get("device_id"), value.get("dev_id"),
                       value.get("did"), value.get("id"))
        if any(str(item) == str(device_id) for item in identifiers if item is not None):
            return value
        for item in value.values():
            found = _find_device(item, device_id)
            if found is not None:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_device(item, device_id)
            if found is not None:
                return found
    return None


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _x25519(private_key: bytes, peer_u: bytes) -> bytes:
    """Dependency-free RFC 7748 X25519 scalar multiplication."""
    if len(private_key) != 32 or len(peer_u) != 32:
        raise V380Error("X25519 keys must contain exactly 32 bytes")
    scalar = bytearray(private_key)
    scalar[0] &= 248
    scalar[31] &= 127
    scalar[31] |= 64
    k = int.from_bytes(scalar, "little")
    p = 2**255 - 19
    x1 = int.from_bytes(peer_u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for bit_index in range(254, -1, -1):
        bit = (k >> bit_index) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = x1 * ((da - cb) ** 2 % p) % p
        x2 = aa * bb % p
        z2 = e * (aa + 121665 * e) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def https_key_exchange(access_token: str, device_id: int, channel: int,
                       device_public_key: str, secret_base: str = DEFAULT_SECRET,
                       timeout: float = 15.0) -> dict[str, Any]:
    """Obtain sid/expiry while deriving the same X25519 secret as the APK."""
    try:
        device_public = base64.b64decode(device_public_key, validate=True)
    except Exception as exc:
        raise V380Error("device public_key is not valid base64") from exc
    if len(device_public) != 32:
        raise V380Error(f"device public_key has {len(device_public)} bytes, expected 32")
    private = os.urandom(32)
    public = _x25519(private, (9).to_bytes(32, "little"))
    shared = _x25519(private, device_public)
    if shared == bytes(32):
        raise V380Error("invalid X25519 shared key")
    verify = _xor(hashlib.md5(public).digest(), hashlib.md5(device_public).digest())
    request_id = secrets.randbelow(100_000_000) + 10
    timestamp = int(time.time())
    tr = {
        "id": request_id,
        "method_id": 196866,
        "chn": channel,
        "ts": timestamp,
        "params": {
            "cKM": base64.b64encode(public).decode("ascii"),
            "dS": base64.b64encode(verify).decode("ascii"),
        },
    }
    body = {
        "mr": {"params": {"access_token": access_token, "device_id": device_id}},
        "tr": tr,
        "timestamp": timestamp,
    }
    inner = hashlib.md5((_compact_json(body) + str(timestamp)).encode("utf-8")).hexdigest()
    signature = hashlib.md5((inner + CHANNEL_SALT).encode("utf-8")).hexdigest()
    response = _post_json(
        secret_base.rstrip("/") + "/v1/app/exch", body,
        {"Signature": signature}, timeout=timeout,
    )
    tr_response = response.get("tr") or {}
    result = tr_response.get("result") or {}
    data = tr_response.get("data") or {}
    if response.get("code") != 1000 or result.get("code") != 1000:
        raise KeyExchangeError(response.get('code'), result.get('code'))
    return {
        "sid": int(data["sid"]),
        "exp": int(data.get("exp") or 0),
        "shared_key": shared,
        "response": response,
    }


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise V380Error(f"relay closed connection after {size - remaining}/{size} bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def open_forward_socket(device_id: int, channel_response: dict[str, Any],
                        timeout: float = 15.0) -> tuple[socket.socket, dict[str, Any]]:
    try:
        result = channel_response["mr"]["result"]
        host = result.get("app_trs_ip") or result["trs_ip"]
        port = int(result.get("app_trs_port") or result["trs_port"])
        handle = int(result["channel_handle"])
        token = str(result["channel_token"]).encode("utf-8")[:36]
    except (KeyError, TypeError, ValueError) as exc:
        raise V380Error("live-call response has no usable channel") from exc
    # Protocol.createForwardRequestBuffer(): LE cmd, device id, handle, token;
    # the remaining bytes of the fixed 1500-byte request are zero.
    request = bytearray(1500)
    struct.pack_into("<III", request, 0, 1100, device_id, handle)
    request[12:12 + len(token)] = token
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(request)
        response = _recv_exact(sock, 64)
    except (OSError, V380Error) as exc:
        if sock is not None:
            sock.close()
        raise V380Error(f"forward relay {host}:{port} failed: {exc}") from exc
    cmd, relay_result = struct.unpack_from("<II", response)
    details = {
        "relay": f"{host}:{port}",
        "command": cmd,
        "result": relay_result,
        "accepted": cmd == 1101 and relay_result == 1000,
    }
    if not details["accepted"]:
        sock.close()
        raise V380Error(f"relay rejected forward request: {details}")
    sock.settimeout(None)
    return sock, details


def _iotc_request(method_id: int, params: dict[str, Any], sid: int,
                  shared_key: bytes, channel: int = 1, request_id: int | None = None) -> bytes:
    body = {
        "id": request_id if request_id is not None else secrets.randbelow(100_000_000) + 10,
        "chn": channel,
        "method_id": method_id,
        "ts": int(time.time()),
        "params": params,
    }
    plaintext = _compact_json(body).encode("utf-8")
    encrypted = _aes_cipher(shared_key[:16], shared_key[16:32], True).update(
        _pkcs7(plaintext)
    )
    iotc = bytearray(16 + len(encrypted))
    struct.pack_into("<I", iotc, 0, 0x38030818)
    iotc[4] = 1
    iotc[5] = 2
    iotc[6] = sid & 0xff
    struct.pack_into("<I", iotc, 12, len(encrypted))
    iotc[16:] = encrypted
    transport = bytearray(64 + len(iotc))
    struct.pack_into("<II", transport, 0, 1200, len(iotc))
    transport[64:] = iotc
    return bytes(transport)


def _recv_iotc(sock: socket.socket) -> tuple[int, int, int, bytes]:
    header = _recv_exact(sock, 16)
    command = struct.unpack_from("<I", header, 0)[0]
    secure_type = header[5]
    sid = header[6]
    size = struct.unpack_from("<I", header, 12)[0]
    if size > 16 * 1024 * 1024:
        raise V380Error(f"implausible IOTC packet size: {size}")
    return command, secure_type, sid, _recv_exact(sock, size)


def _decrypt_json(payload: bytes, secure_type: int, shared_key: bytes) -> dict[str, Any]:
    if secure_type == 0:
        plaintext = payload
    elif secure_type == 1:
        plaintext = _unpkcs7(_aes_cipher(shared_key[:16], None, False).update(payload))
    elif secure_type == 2:
        plaintext = _unpkcs7(
            _aes_cipher(shared_key[:16], shared_key[16:32], False).update(payload)
        )
    else:
        raise V380Error(f"unsupported JSON secure type {secure_type}")
    try:
        value = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise V380Error("camera returned invalid encrypted JSON") from exc
    if not isinstance(value, dict):
        raise V380Error("camera returned a non-object JSON response")
    return value


def _decrypt_media(payload: bytes, secure_type: int,
                   shared_key: bytes) -> tuple[dict[str, int], bytes]:
    if len(payload) < 32:
        raise V380Error("short media frame header")
    if secure_type == 0:
        header = payload[:32]
        data = bytearray(payload[32:])
        decryptor = None
    elif secure_type in (1, 2):
        iv = None if secure_type == 1 else shared_key[16:32]
        decryptor = _aes_cipher(shared_key[:16], iv, False)
        header = decryptor.update(payload[:32])
        data = bytearray(payload[32:])
    else:
        raise V380Error(f"unsupported media secure type {secure_type}")
    quality = header[0]
    frame_type = header[1]
    sequence, length = struct.unpack_from("<II", header, 2)
    timestamp = struct.unpack_from("<q", header, 10)[0]
    offset, block_align, skip = struct.unpack_from("<III", header, 18)
    stream = header[30]
    if length > len(data):
        raise V380Error(f"media length {length} exceeds packet payload {len(data)}")
    if decryptor is not None and block_align:
        if block_align % 16:
            raise V380Error(f"encrypted media block alignment is not AES aligned: {block_align}")
        if frame_type == 4:
            amount = min(block_align, length)
            if amount % 16:
                raise V380Error("encrypted audio length is not AES aligned")
            data[:amount] = decryptor.update(bytes(data[:amount]))
        else:
            position = min(offset, length)
            while position + block_align <= length:
                end = position + block_align
                data[position:end] = decryptor.update(bytes(data[position:end]))
                position = min(end + skip, length)
    info = {
        "quality": quality,
        "type": frame_type,
        "sequence": sequence,
        "length": length,
        "timestamp": timestamp,
        "offset": offset,
        "block_align": block_align,
        "skip": skip,
        "stream": stream,
    }
    return info, bytes(data[:length])


def record_live(device_id: int, access_token: str, device_public_key: str,
                output_path: str, duration: float, quality: int = 0,
                audio: bool = False, timeout: float = 30.0,
                secret_base: str = DEFAULT_SECRET) -> dict[str, Any]:
    exchange = https_key_exchange(
        access_token, device_id, 1, device_public_key, secret_base, timeout
    )
    _, relays = discover_relays(device_id, timeout=timeout)
    if not relays:
        raise V380Error("dispatch returned no relay servers")
    last_error: Exception | None = None
    sock: socket.socket | None = None
    forward: dict[str, Any] | None = None
    for relay in relays:
        try:
            channel = call_channel(relay, device_id, access_token, 2, timeout)
            if channel.get("code") != 1000:
                raise V380Error(f"live call failed with code {channel.get('code')}")
            sock, forward = open_forward_socket(device_id, channel, timeout)
            break
        except (OSError, V380Error) as exc:
            last_error = exc
    if sock is None:
        raise V380Error(f"unable to open relay: {last_error}")
    shared = exchange["shared_key"]
    sid = exchange["sid"]
    request = _iotc_request(
        197122,
        {"up": {"quality": quality, "video": 1, "audio": int(audio), "IDRreq": 1}},
        sid, shared,
    )
    deadline = time.monotonic() + duration
    frames = video_frames = audio_frames = bytes_written = 0
    media_info: dict[str, Any] | None = None
    next_keepalive = time.monotonic() + 4.0
    sock.settimeout(timeout)
    try:
        sock.sendall(request)
        with open(output_path, "xb") as output:
            while time.monotonic() < deadline:
                now = time.monotonic()
                if now >= next_keepalive:
                    sock.sendall(_iotc_request(
                        197120, {"flag": 2, "tms1": 0, "decode_tms": 0}, sid, shared
                    ))
                    next_keepalive = now + 4.0
                readable, _, _ = select.select([sock], [], [], min(1.0, max(0.0, deadline - now)))
                if not readable:
                    continue
                command, secure_type, response_sid, payload = _recv_iotc(sock)
                if response_sid not in (0, sid & 0xff):
                    continue
                if command in (0x38030818, 0x38030822):
                    message = _decrypt_json(payload, secure_type, shared)
                    method = int(message.get("method_id") or 0)
                    result = message.get("result") or {}
                    if isinstance(result, dict) and result.get("code") not in (None, 1000):
                        raise V380Error(f"camera rejected method {method}: {result.get('code')}")
                    if method == 197124:
                        media_info = message.get("params") or {}
                elif command == 0x38030820:
                    info, frame = _decrypt_media(payload, secure_type, shared)
                    frames += 1
                    if info["type"] == 4:
                        audio_frames += 1
                    else:
                        output.write(frame)
                        bytes_written += len(frame)
                        video_frames += 1
    finally:
        sock.close()
    return {
        "forward": forward,
        "sid": sid,
        "expires": exchange["exp"],
        "media_info": media_info,
        "frames": frames,
        "video_frames": video_frames,
        "audio_frames": audio_frames,
        "bytes_written": bytes_written,
        "output": output_path,
    }
