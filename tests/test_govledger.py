"""Unit and live HTTP integration tests for GovLedger-MFS real-time consortium prototype."""

from __future__ import annotations

import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

import requests
import uvicorn

from app.consortium_ledger import GovLedgerConsortium
from app.crypto_engine import (
    KeyIdentity,
    build_merkle_tree,
    get_merkle_proof,
    sha256_hex,
    verify_ecdsa_signature,
    verify_merkle_proof,
)
from app.dataset_adapter import ensure_sample_dataset, stream_paysim_records
from app.server import app


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestGovLedgerMFS(unittest.TestCase):
    def test_ecdsa_p256_sign_and_tamper_rejection(self) -> None:
        ident = KeyIdentity.generate("bKashMSP.peer")
        msg = b"Tx|sender=C01|receiver=M01|amount=1500.00"
        sig = ident.sign(msg)
        self.assertTrue(verify_ecdsa_signature(ident.public_key_pem, msg, sig))
        self.assertFalse(verify_ecdsa_signature(ident.public_key_pem, b"Tx|amount=9999.00", sig))

    def test_merkle_inclusion_and_tamper_failure(self) -> None:
        leaves = [sha256_hex(f"tx-{i}".encode("utf-8")) for i in range(7)]
        root, levels = build_merkle_tree(leaves)
        proof = get_merkle_proof(levels, 3)
        self.assertTrue(verify_merkle_proof(leaves[3], proof, root))
        self.assertFalse(verify_merkle_proof(sha256_hex(b"tampered"), proof, root))

    def test_smart_contract_daily_limit_and_solvency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = GovLedgerConsortium(db_path=Path(tmp) / "test.db", batch_size=10)
            try:
                r1 = engine.process_transaction(
                    {
                        "step": 1,
                        "tx_type": "TRANSFER",
                        "amount": 30000.0,
                        "sender": "C_TEST_1",
                        "receiver": "C_TEST_2",
                        "oldbalance_org": 80000.0,
                        "oldbalance_dest": 1000.0,
                        "operator": "bKash",
                        "channel": "Mobile App",
                    },
                    auto_commit_block=False,
                )
                self.assertEqual(r1["transaction"]["status"], "PENDING_BLOCK")

                r2 = engine.process_transaction(
                    {
                        "step": 2,
                        "tx_type": "TRANSFER",
                        "amount": 25000.0,
                        "sender": "C_TEST_1",
                        "receiver": "C_TEST_2",
                        "operator": "bKash",
                        "channel": "USSD (*247#)",
                    },
                    auto_commit_block=False,
                )
                self.assertEqual(r2["transaction"]["status"], "REJECTED")
                self.assertIn("DAILY_LIMIT_EXCEEDED", r2["transaction"]["reason"])

                blk = engine.commit_pending_block()
                self.assertIsNotNone(blk)
                self.assertEqual(blk["tx_count"], 1)

                receipt_ok = engine.verify_receipt(r1["transaction"]["tx_id"])
                self.assertTrue(receipt_ok["verified"])

                receipt_tampered = engine.verify_receipt(r1["transaction"]["tx_id"], tampered_amount=30001.0)
                self.assertFalse(receipt_tampered["verified"])
            finally:
                engine.close()

    def test_paysim_dataset_streaming(self) -> None:
        csv_path = ensure_sample_dataset()
        rows = list(stream_paysim_records(csv_path, max_rows=50))
        self.assertEqual(len(rows), 50)
        self.assertIn(rows[0]["operator"], ("bKash", "Nagad", "Rocket"))

    def test_live_server_endpoints_end_to_end(self) -> None:
        port = _free_port()
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(30):
                try:
                    if requests.get(f"{base}/api/status", timeout=1).status_code == 200:
                        break
                except Exception:
                    time.sleep(0.1)

            r_home = requests.get(f"{base}/", timeout=3)
            self.assertEqual(r_home.status_code, 200)
            self.assertIn("GovLedger-MFS", r_home.text)

            r_ds = requests.get(f"{base}/api/datasets", timeout=3)
            self.assertEqual(r_ds.status_code, 200)
            self.assertTrue(len(r_ds.json()["datasets"]) >= 1)

            self.assertEqual(requests.post(f"{base}/api/reset", timeout=3).status_code, 200)

            r_sub = requests.post(
                f"{base}/api/tx/submit",
                json={
                    "sender": "C8801799001",
                    "receiver": "M8801899001",
                    "amount": 1250.0,
                    "tx_type": "TRANSFER",
                    "operator": "bKash",
                    "channel": "USSD (*247#)",
                },
                timeout=3,
            )
            self.assertEqual(r_sub.status_code, 200)
            payload = r_sub.json()
            self.assertEqual(payload["transaction"]["status"], "COMMITTED")
            self.assertTrue(payload["merkle_receipt"]["verified"])

            tx_id = payload["transaction"]["tx_id"]
            r_tamper = requests.post(
                f"{base}/api/verify-merkle",
                json={"tx_id": tx_id, "tampered_amount": 9999.0},
                timeout=3,
            )
            self.assertEqual(r_tamper.status_code, 200)
            self.assertFalse(r_tamper.json()["verified"])

            r_bench = requests.post(f"{base}/api/benchmark", json={"batch_sizes": [100]}, timeout=10)
            self.assertEqual(r_bench.status_code, 200)
            self.assertEqual(r_bench.json()["results"][0]["batch_size"], 100)
        finally:
            server.should_exit = True
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
