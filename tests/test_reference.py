from contextlib import contextmanager
from pathlib import Path
import socket
import struct
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import MagicMock, patch

from client import v380_hsc as hsc
from client.__main__ import select_camera
from client.v380_audio import decode_adpcm
from client.v380_sd import CameraSD


class HscTests(unittest.TestCase):
    def test_request_header_and_encrypted_json(self):
        key = bytes(range(32))
        with patch.object(hsc.time, "time", return_value=123):
            packet = hsc._iotc_request(197122, {"up": {"video": 1}}, 0x101, key, request_id=42)
        self.assertEqual(struct.unpack_from("<II", packet), (1200, len(packet) - 64))
        self.assertEqual(packet[64:71], bytes.fromhex("18080338010201"))
        self.assertEqual(struct.unpack_from("<I", packet, 76)[0], len(packet) - 80)
        self.assertEqual(hsc._decrypt_json(packet[80:], 2, key),
                         {"id": 42, "chn": 1, "method_id": 197122, "ts": 123,
                          "params": {"up": {"video": 1}}})

    def test_x25519_rfc_7748_bob_public_key(self):
        bob = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        public = hsc._x25519(bob, bytes([9]) + bytes(31))
        self.assertEqual(public.hex(),
                         "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

    def test_plain_media_and_truncated_payload(self):
        fixture = Path(__file__).resolve().parents[1] / "fixtures/plain-media.hex"
        raw = bytes.fromhex(fixture.read_text())
        frame, payload = hsc._decrypt_media(raw, 0, b"")
        self.assertEqual((frame["type"], frame["sequence"], frame["timestamp"]), (1, 2, 1000))
        self.assertEqual(payload, bytes.fromhex("0000000167"))
        with self.assertRaises(hsc.V380Error):
            hsc._decrypt_media(raw[:-1], 0, b"")

    def test_split_iotc_and_oversized_header(self):
        header = struct.pack("<IBBB5xI", 0x38030820, 1, 2, 8, 4)
        sock = MagicMock()
        sock.recv.side_effect = [header[:4], header[4:], b"ab", b"cd"]
        self.assertEqual(hsc._recv_iotc(sock), (0x38030820, 2, 8, b"abcd"))
        sock.reset_mock()
        sock.recv.side_effect = [header[:-4] + bytes.fromhex("ffffffff")]
        with self.assertRaises(hsc.V380Error):
            hsc._recv_iotc(sock)
        sock.recv.assert_called_once_with(16)

    def test_selective_cbc_does_not_feed_clear_bytes_to_cipher(self):
        key = bytes(range(32))
        header = struct.pack("<BBIIqIIIBB", 0, 1, 2, 40, 1000, 1, 16, 3, 0, 0)
        frame = bytes(range(40))
        cipher = hsc._aes_cipher(key[:16], key[16:], True)
        sealed = (cipher.update(header) + frame[:1] + cipher.update(frame[1:17])
                  + frame[17:20] + cipher.update(frame[20:36]) + frame[36:])
        self.assertEqual(hsc._decrypt_media(sealed, 2, key)[1], frame)

    def test_relay_forward_live_start_and_fragmented_media(self):
        key = bytes(range(32))
        fixture = Path(__file__).resolve().parents[1] / "fixtures/plain-media.hex"
        payload = bytes.fromhex(fixture.read_text())
        media = struct.pack("<IBBB5xI", 0x38030820, 1, 0, 42, len(payload)) + payload
        relay = hsc.Relay("relay.example.test", 8000, 0)
        reply = {"code": 1000, "mr": {"result": {"trs_ip": relay.host,
                 "trs_port": 8001, "channel_handle": 7, "channel_token": "test-token"}}}

        def emulate(peer):
            with peer:
                peer.settimeout(5)
                forward = hsc._recv_exact(peer, 1500)
                self.assertEqual(struct.unpack_from("<III", forward), (1100, 1, 7))
                self.assertEqual(forward[12:22], b"test-token")
                peer.sendall(struct.pack("<II56x", 1101, 1000))
                envelope = hsc._recv_exact(peer, 64)
                tag, size = struct.unpack_from("<II", envelope)
                self.assertEqual(tag, 1200)
                request = hsc._recv_exact(peer, size)
                message = hsc._decrypt_json(request[16:], 2, key)
                self.assertEqual(message["method_id"], 197122)
                self.assertEqual(message["params"]["up"]["IDRreq"], 1)
                peer.sendall(media[:7])
                peer.sendall(media[7:])
                self.assertEqual(peer.recv(1), b"")

        client, peer = socket.socketpair()
        with client, TemporaryDirectory() as directory, ThreadPoolExecutor(max_workers=1) as worker:
            future = worker.submit(emulate, peer)
            output = Path(directory) / "synthetic.es"
            with patch.object(hsc, "https_key_exchange", return_value={
                "shared_key": key, "sid": 42, "exp": 0
            }), patch.object(hsc, "discover_relays", return_value=({}, [relay])), \
                 patch.object(hsc, "call_channel", return_value=reply), \
                 patch.object(hsc.socket, "create_connection", return_value=client):
                result = hsc.record_live(1, "test-token", "test-key", output, 1)
            future.result(timeout=5)
            self.assertEqual(result["video_frames"], 1)
            self.assertEqual(output.read_bytes(), bytes.fromhex("0000000167"))

    def test_adpcm_low_nibble_first_and_invalid_step(self):
        self.assertEqual(struct.unpack("<hhh", decode_adpcm(bytes.fromhex("0000000017"))),
                         (0, 11, 17))
        with self.assertRaises(ValueError):
            decode_adpcm(bytes.fromhex("00005900"))

    def test_account_selection_rejects_unlisted_camera(self):
        with patch.object(hsc, "account_login", return_value={"data": {"access_token": "fixture"}}), \
             patch.object(hsc, "fetch_device_list", return_value={"data": [{"device_id": 2, "pKey": "key"}]}):
            self.assertEqual(select_camera("owner", "synthetic", 2), ("fixture", "key"))
            with self.assertRaises(hsc.V380Error):
                select_camera("owner", "synthetic", 3)

    def test_sd_query_day_obeys_dst_and_preserves_late_recordings(self):
        sd = CameraSD({"device_id": 1, "timezone": "America/New_York"})
        sock = MagicMock()

        @contextmanager
        def channel(_):
            yield sock, 42, bytes(range(32))

        message = {"id": 77, "result": {"code": 1000},
                   "data": {"slice": 1, "flag": 0,
                            "list": [{"s": 24 * 3600000 + 1000, "d": 1000, "t": 1}]}}
        with patch.object(sd, "channel", channel), patch.object(sd, "messages", return_value=[message]), \
             patch.object(hsc.secrets, "randbelow", return_value=67), \
             patch.object(hsc, "_iotc_request", return_value=b"fixture") as request:
            entry, = sd.segments("2026-11-01")
            params = request.call_args.args[1]
            self.assertEqual(params["end"] - params["start"] + 1, 25 * 3600000)
            self.assertEqual(entry["wire_start"], params["start"] + 24 * 3600000 + 1000)
