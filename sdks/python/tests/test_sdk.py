"""ZEP v4.0 Python SDK verification: Golden Binary Vectors + Native libzep FFI."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SDK_ROOT.parents[1]
VECTORS_DIR = REPO_ROOT / "spec" / "vectors"

if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from zep_protocol import (  # noqa: E402
    ApprovalReqPayload,
    ApprovalRespPayload,
    CapIndexEntry,
    CapIndexPayload,
    CapSchemaResponse,
    ContentPart,
    DagStep,
    ErrorCode,
    EventPayload,
    ExecDagRequest,
    ExecRequest,
    Flags,
    FrameHeader,
    Lane,
    MediaType,
    Opcode,
    ProgressPayload,
    ResultPayload,
    SubscribePayload,
    TypedResultPayload,
    ZepFfiError,
    ZepNativeWorker,
    ZepWireError,
    discover_well_known,
    exchange_token,
    find_libzep,
)


class TestGoldenVectors(unittest.TestCase):
    def _vec(self, name: str) -> bytes:
        p = VECTORS_DIR / name
        self.assertTrue(p.exists(), f"missing golden vector: {p}")
        return p.read_bytes()

    def test_frame_header_and_bad_crc(self) -> None:
        hdr = FrameHeader(
            opcode=Opcode.EXEC,
            flags=Flags.E2EE | Flags.END_STREAM | Flags.CODEC_CANON,
            lane=Lane.TOOL_CALL,
            stream_id=7,
            payload_len=512,
            seq=42,
            epoch=3,
        )
        expected = self._vec("header_exec.bin")
        self.assertEqual(hdr.encode(), expected)
        self.assertEqual(FrameHeader.decode(expected), hdr)

        bad = self._vec("header_bad_crc.bin")
        with self.assertRaises(ZepWireError) as ctx:
            FrameHeader.decode(bad)
        self.assertEqual(ctx.exception.code, ErrorCode.BAD_CRC)

    def test_all_zep_canon_payload_vectors_byte_for_byte(self) -> None:
        cases = [
            (
                "cap_index_canon.bin",
                CapIndexPayload(
                    entries=[
                        CapIndexEntry(1, "ping", "health,core", bytes([0x11]) * 32),
                        CapIndexEntry(2, "read_file", "fs,read", bytes([0x22]) * 32),
                    ]
                ),
                CapIndexPayload.decode_canon,
            ),
            (
                "cap_schema_canon.bin",
                CapSchemaResponse(2, bytes([0x22]) * 32, b'{"type":"object"}'),
                CapSchemaResponse.decode_canon,
            ),
            (
                "exec_canon.bin",
                ExecRequest(
                    2,
                    bytes([0x22]) * 32,
                    0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10,
                    b"README.md",
                ),
                ExecRequest.decode_canon,
            ),
            (
                "exec_dag_canon.bin",
                ExecDagRequest(
                    0xFEED_FACE_CAFE_BABE_0000_0000_0000_0001,
                    [
                        DagStep(2, bytes([0x22]) * 32, b"Cargo.toml"),
                        DagStep(5, bytes([0x55]) * 32, b"$PREV"),
                    ],
                ),
                ExecDagRequest.decode_canon,
            ),
            (
                "result_canon.bin",
                ResultPayload(0, b"pong"),
                ResultPayload.decode_canon,
            ),
            (
                "typed_result_canon.bin",
                TypedResultPayload(
                    0,
                    [
                        ContentPart(MediaType.UTF8_TEXT, False, b"captured 1920x1080"),
                        ContentPart(
                            MediaType.IMAGE_PNG,
                            False,
                            bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
                        ),
                    ],
                ),
                TypedResultPayload.decode_canon,
            ),
            (
                "progress_canon.bin",
                ProgressPayload(7, 75, 100, "indexing"),
                ProgressPayload.decode_canon,
            ),
            (
                "subscribe_canon.bin",
                SubscribePayload(11, False, "file:///workspace/*"),
                SubscribePayload.decode_canon,
            ),
            (
                "event_canon.bin",
                EventPayload(
                    11,
                    4,
                    MediaType.JSON,
                    "file:///workspace/a.rs",
                    b'{"event":"modified"}',
                ),
                EventPayload.decode_canon,
            ),
            (
                "approval_req_canon.bin",
                ApprovalReqPayload(9001, 6, bytes([0xAB]) * 32, "write_file Cargo.toml"),
                ApprovalReqPayload.decode_canon,
            ),
            (
                "approval_resp_canon.bin",
                ApprovalRespPayload(
                    9001,
                    True,
                    1_900_000_000,
                    bytes([0x33]) * 32,
                    bytes([0x44]) * 64,
                ),
                ApprovalRespPayload.decode_canon,
            ),
        ]

        for filename, obj, decoder in cases:
            with self.subTest(vector=filename):
                expected = self._vec(filename)
                self.assertEqual(obj.encode_canon(), expected)
                self.assertEqual(decoder(expected), obj)


class TestNativeLibZepFfi(unittest.TestCase):
    def test_native_worker_cap_index_exec_dag_and_schema_drift(self) -> None:
        lib_path = find_libzep()
        if lib_path is None:
            if os.environ.get("ZEP_REQUIRE_FFI") == "1":
                self.fail("ZEP_REQUIRE_FFI=1 set, but libzep was not found")
            self.skipTest("libzep not built yet")

        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "hello.txt"
            sample.write_text("zep-python-ffi-verified", encoding="utf-8")
            png = Path(tmp) / "pixel.png"
            png_bytes = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01])
            png.write_bytes(png_bytes)

            with ZepNativeWorker(tmp, str(lib_path)) as worker:
                self.assertEqual(worker.lib.abi_version(), 4)
                # BLAKE3 empty string official KAT: af1349b9...
                empty_hash = worker.lib.blake3(b"")
                self.assertEqual(empty_hash.hex()[:16], "af1349b9f5f9a1a6")

                idx = worker.cap_index()
                by_name = {e.name: e for e in idx.entries}
                self.assertIn("ping", by_name)
                self.assertIn("pc_read", by_name)
                self.assertGreaterEqual(len(idx.entries), 14)

                # 1. EXEC ping
                ping = by_name["ping"]
                res = worker.exec(ping.cap_id, ping.schema_blake3, b"")
                self.assertEqual(res.status, 0)
                self.assertEqual(res.parts[0].media_type, MediaType.UTF8_TEXT)
                self.assertIn("pong", res.parts[0].text())

                # 2. EXEC pc_read (UTF-8 text)
                rf = by_name["pc_read"]
                res_rf = worker.exec(rf.cap_id, rf.schema_blake3, b"hello.txt")
                self.assertEqual(res_rf.status, 0)
                self.assertIn("zep-python-ffi-verified", res_rf.parts[0].text())

                # 3. EXEC pc_read (typed multimodal binary PNG — zero Base64!)
                res_png = worker.exec(rf.cap_id, rf.schema_blake3, b"pixel.png")
                self.assertEqual(res_png.status, 0)
                self.assertEqual(res_png.parts[0].media_type, MediaType.IMAGE_PNG)
                self.assertEqual(res_png.parts[0].data, png_bytes)

                # 4. Rug-pull / SchemaDrift rejection (1-bit pin flip)
                tampered_pin = bytearray(rf.schema_blake3)
                tampered_pin[0] ^= 0x01
                with self.assertRaises(ZepFfiError) as ctx:
                    worker.exec(rf.cap_id, bytes(tampered_pin), b"hello.txt")
                self.assertEqual(ctx.exception.code, int(ErrorCode.SCHEMA_DRIFT))

                # 5. Server-side EXEC_DAG
                dag_res = worker.exec_dag(
                    [
                        DagStep(ping.cap_id, ping.schema_blake3, b""),
                        DagStep(rf.cap_id, rf.schema_blake3, b"hello.txt"),
                    ],
                    idempotency_key=4242,
                )
                self.assertEqual(dag_res.status, 0)
                self.assertIn("zep-python-ffi-verified", dag_res.parts[0].text())


class TestLiveZepdInterop(unittest.TestCase):
    def test_live_zepd_well_known_discovery_and_token_exchange(self) -> None:
        exe = "zepd.exe" if sys.platform in ("win32", "cygwin") else "zepd"
        zepd_bin = REPO_ROOT / "target" / "release" / exe
        if not zepd_bin.exists():
            if os.environ.get("ZEP_REQUIRE_FFI") == "1":
                self.fail(f"ZEP_REQUIRE_FFI=1 set, but {zepd_bin} not found")
            self.skipTest("zepd release binary not built yet")

        env = os.environ.copy()
        env["ZEP_OWNER_GRANT"] = "py-live-test-grant"
        proc = subprocess.Popen(
            [
                str(zepd_bin),
                "--id",
                "py-test-zepd",
                "--root",
                str(REPO_ROOT),
                "--http",
                "127.0.0.1:0",
                "--quic",
                "127.0.0.1:0",
                "--wss",
                "127.0.0.1:0",
                "--no-local-reg",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            assert proc.stdout is not None
            discovery_url = None
            for _ in range(10):
                line = proc.stdout.readline()
                if not line:
                    break
                if "Discovery :" in line:
                    discovery_url = line.split("Discovery :", 1)[1].strip()
                    break
            self.assertIsNotNone(discovery_url, "zepd did not emit discovery URL")
            base_url = discovery_url.removesuffix("/.well-known/zep.json")

            manifest = discover_well_known(base_url)
            self.assertEqual(manifest["server_id"], "py-test-zepd")
            self.assertEqual(manifest["wire_version"], 1)
            self.assertIn("zep-canon", manifest["codecs"])
            self.assertGreaterEqual(len(manifest["transports"]), 2)

            tok_resp = exchange_token(
                base_url,
                credential="py-live-test-grant",
                subject_pubkey_hex="22" * 32,
                requested_caps=[1, 2, 3],
                ttl_secs=120,
            )
            tok_bytes = bytes.fromhex(tok_resp["token_hex"])
            self.assertEqual(tok_bytes[:4], b"ZCAP")
            self.assertEqual(
                tok_resp["noise_static_pubkey"], manifest["noise_static_pubkey"]
            )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
