"""
GovLedger-MFS Consortium Ledger & Execute-Order-Validate Engine.

Implements:
- Client / USSD HSM Bridge ECDSA P-256 signing
- Smart Contract validation: solvency check, KYC, daily cumulative limit L_max = BDT 50,000,
  and anomaly/fraud flagging on PaySim-streamed records
- Endorsement policy: AND('BangladeshBankMSP.peer', OR('bKashMSP.peer', 'RocketMSP.peer', 'NagadMSP.peer', 'CommercialBankMSP.peer'))
- Binary Merkle tree batching + Bangladesh Bank Supervisory Validator block sealing (Sig_BB)
- Persistent SQLite World State & Block Storage + Telemetry/Latency metrics
"""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from app.crypto_engine import (
    KeyIdentity,
    build_merkle_tree,
    build_tx_signing_payload,
    compute_block_header_hash,
    get_merkle_proof,
    hash_transaction,
    verify_ecdsa_signature,
    verify_merkle_proof,
)

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "govledger_mfs.db"
DAILY_LIMIT_BDT = 50000.0
SINGLE_AML_FLAG_BDT = 50000.0


class GovLedgerConsortium:
    """Thread-safe three-layer consortium blockchain engine backed by SQLite."""

    def __init__(self, db_path: Path = DB_PATH, batch_size: int = 100) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.batch_size = max(10, int(batch_size))
        self.lock = threading.RLock()

        # Consortium cryptographic identities (NIST P-256)
        self.nodes: Dict[str, KeyIdentity] = {
            "BangladeshBankMSP.peer": KeyIdentity.generate("BangladeshBankMSP.peer"),
            "bKashMSP.peer": KeyIdentity.generate("bKashMSP.peer"),
            "RocketMSP.peer": KeyIdentity.generate("RocketMSP.peer"),
            "NagadMSP.peer": KeyIdentity.generate("NagadMSP.peer"),
            "CommercialBankMSP.peer": KeyIdentity.generate("CommercialBankMSP.peer"),
        }
        # Shared HSM Bridge wallet key & per-client keys
        self.client_keys: Dict[str, KeyIdentity] = {}
        self.default_hsm_key = KeyIdentity.generate("USSD-HSM-Gateway")

        # In-memory active mempool (endorsed tx awaiting block seal) & rolling telemetry
        self.pending_endorsed: List[Dict[str, Any]] = []
        self.recent_txs: Deque[Dict[str, Any]] = deque(maxlen=120)
        self.tps_history: Deque[Dict[str, Any]] = deque(maxlen=60)
        self.crypto_latencies_ms: Deque[float] = deque(maxlen=5000)
        self.e2e_latencies_ms: Deque[float] = deque(maxlen=5000)

        # Cumulative run counters
        self.total_processed = 0
        self.total_committed = 0
        self.total_rejected = 0
        self.total_aml_limit_caught = 0
        self.total_fraud_labels_caught = 0
        self.total_insolvent_caught = 0
        self.operator_counts: Dict[str, int] = {"bKash": 0, "Nagad": 0, "Rocket": 0}
        self.rejection_reasons: Dict[str, int] = {}

        # Per-simulated-day cumulative outgoing spend per wallet (wallet, step_day) -> spent BDT
        self.daily_spend: Dict[str, float] = {}
        self.nonces: Dict[str, int] = {}

        self._conn = self._open_persistent_conn()
        self._init_db()

    def _open_persistent_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _connect(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        with self.lock:
            self._conn.close()

    def _init_db(self) -> None:
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS wallets (
                    wallet_id TEXT PRIMARY KEY,
                    operator TEXT NOT NULL,
                    kyc_verified INTEGER NOT NULL DEFAULT 1,
                    balance REAL NOT NULL DEFAULT 0.0,
                    nonce INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS blocks (
                    height INTEGER PRIMARY KEY,
                    h_prev TEXT NOT NULL,
                    merkle_root TEXT NOT NULL,
                    tx_count INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    sig_bb TEXT NOT NULL,
                    h_block TEXT NOT NULL,
                    seal_time_ms REAL NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS transactions (
                    tx_id TEXT PRIMARY KEY,
                    block_height INTEGER,
                    tx_index INTEGER,
                    step INTEGER NOT NULL,
                    operator TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    tx_type TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    receiver TEXT NOT NULL,
                    amount REAL NOT NULL,
                    nonce INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    sig_sender TEXT NOT NULL,
                    tx_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT,
                    is_fraud_label INTEGER NOT NULL DEFAULT 0,
                    endorsements_json TEXT,
                    merkle_path_json TEXT,
                    crypto_ms REAL NOT NULL,
                    e2e_ms REAL NOT NULL
                )
                """
            )
            cur.execute("SELECT COUNT(*) FROM blocks")
            if cur.fetchone()[0] == 0:
                gen_ts = datetime.now(timezone.utc).isoformat()
                gen_root = "0" * 64
                gen_sig = self.nodes["BangladeshBankMSP.peer"].sign(b"GENESIS_GOVLEDGER_MFS")
                gen_hash = compute_block_header_hash(0, "0" * 64, gen_root, gen_ts, gen_sig)
                cur.execute(
                    """
                    INSERT INTO blocks (height, h_prev, merkle_root, tx_count, timestamp, sig_bb, h_block, seal_time_ms)
                    VALUES (0, ?, ?, 0, ?, ?, ?, 0.0)
                    """,
                    ("0" * 64, gen_root, gen_ts, gen_sig, gen_hash),
                )
            conn.commit()

    def reset(self) -> None:
        """Reset World State, blocks, and counters cleanly."""
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            cur.execute("DELETE FROM transactions")
            cur.execute("DELETE FROM blocks")
            cur.execute("DELETE FROM wallets")
            conn.commit()

            self.pending_endorsed.clear()
            self.recent_txs.clear()
            self.tps_history.clear()
            self.crypto_latencies_ms.clear()
            self.e2e_latencies_ms.clear()
            self.total_processed = 0
            self.total_committed = 0
            self.total_rejected = 0
            self.total_aml_limit_caught = 0
            self.total_fraud_labels_caught = 0
            self.total_insolvent_caught = 0
            self.operator_counts = {"bKash": 0, "Nagad": 0, "Rocket": 0}
            self.rejection_reasons.clear()
            self.daily_spend.clear()
            self.nonces.clear()
            self._init_db()

    def _wallet_key(self, wallet_id: str) -> KeyIdentity:
        if wallet_id not in self.client_keys:
            if len(self.client_keys) < 2000:
                self.client_keys[wallet_id] = KeyIdentity.generate(wallet_id)
            else:
                return self.default_hsm_key
        return self.client_keys[wallet_id]

    def _operator_peer_for(self, operator: str) -> str:
        mapping = {
            "bKash": "bKashMSP.peer",
            "Rocket": "RocketMSP.peer",
            "Nagad": "NagadMSP.peer",
        }
        return mapping.get(operator, "CommercialBankMSP.peer")

    def _check_endorsement_policy(self, endorsers: List[str]) -> bool:
        """
        Enforce Eq. (3.3):
        AND('BangladeshBankMSP.peer', OR('bKashMSP.peer', 'RocketMSP.peer', 'NagadMSP.peer', 'CommercialBankMSP.peer'))
        """
        has_bb = "BangladeshBankMSP.peer" in endorsers
        has_operator_or_bank = any(
            p in endorsers
            for p in ("bKashMSP.peer", "RocketMSP.peer", "NagadMSP.peer", "CommercialBankMSP.peer")
        )
        return has_bb and has_operator_or_bank

    def process_transaction(self, event: Dict[str, Any], auto_commit_block: bool = True) -> Dict[str, Any]:
        """
        Execute one real-time MFS transaction through all 3 GovLedger-MFS layers:
        1) Client / USSD HSM ECDSA P-256 signing
        2) Smart Contract check (ECDSA verify, KYC, balance solvency, daily limit L_max = 50,000 BDT)
        3) Consortium endorsement & mempool append (commit block when batch_size reached)
        """
        t_e2e_start = time.perf_counter()
        with self.lock:
            sender = str(event["sender"])
            receiver = str(event["receiver"])
            amount = round(float(event["amount"]), 2)
            step = int(event.get("step", 1))
            tx_type = str(event.get("tx_type", "TRANSFER")).upper()
            operator = str(event.get("operator", "bKash"))
            channel = str(event.get("channel", "Mobile App"))
            is_fraud_label = int(event.get("is_fraud_label", 0))

            nonce = self.nonces.get(sender, 0) + 1
            self.nonces[sender] = nonce
            seq = self.total_processed + 1
            tx_id = str(event.get("tx_id") or f"GLTX-{step:02d}-{seq:07d}")
            ts = datetime.now(timezone.utc).isoformat()

            tx_core = {
                "tx_id": tx_id,
                "sender": sender,
                "receiver": receiver,
                "amount": amount,
                "timestamp": ts,
                "nonce": nonce,
                "operator": operator,
                "tx_type": tx_type,
                "channel": channel,
            }

            # --- Phase I (Cryptographic Signing & Peer Verification) ---
            t_crypto_start = time.perf_counter()
            signer_key = self._wallet_key(sender)
            signing_bytes = build_tx_signing_payload(tx_core)
            sig_sender = signer_key.sign(signing_bytes)
            sig_ok = verify_ecdsa_signature(signer_key.public_key_pem, signing_bytes, sig_sender)
            crypto_ms = (time.perf_counter() - t_crypto_start) * 1000.0

            tx_record = {**tx_core, "sig_sender": sig_sender}
            tx_hash = hash_transaction(tx_record)

            conn = self._connect()
            cur = conn.cursor()
            cur.execute("SELECT balance, kyc_verified FROM wallets WHERE wallet_id = ?", (sender,))
            s_row = cur.fetchone()
            if s_row is None:
                sender_bal = float(event.get("oldbalance_org", 100000.0))
                if "oldbalance_org" not in event:
                    sender_bal = 100000.0
                kyc_ok = True
                cur.execute(
                    "INSERT INTO wallets (wallet_id, operator, kyc_verified, balance, nonce) VALUES (?, ?, 1, ?, ?)",
                    (sender, operator, sender_bal, nonce),
                )
            else:
                sender_bal = float(s_row["balance"])
                kyc_ok = bool(s_row["kyc_verified"])

            cur.execute("SELECT balance FROM wallets WHERE wallet_id = ?", (receiver,))
            r_row = cur.fetchone()
            if r_row is None:
                recv_bal = float(event.get("oldbalance_dest", 25000.0))
                cur.execute(
                    "INSERT INTO wallets (wallet_id, operator, kyc_verified, balance, nonce) VALUES (?, ?, 1, ?, 0)",
                    (receiver, operator, recv_bal),
                )
            else:
                recv_bal = float(r_row["balance"])

            # --- Smart Contract Validation Rules ---
            day_bucket = (step - 1) // 24
            spend_key = f"{sender}:{day_bucket}"
            prior_daily = self.daily_spend.get(spend_key, 0.0)

            status = "ENDORSED"
            reason = "OK"
            if not sig_ok:
                status = "REJECTED"
                reason = "INVALID_ECDSA_SIGNATURE"
            elif not kyc_ok:
                status = "REJECTED"
                reason = "KYC_UNVERIFIED"
            elif amount <= 0:
                status = "REJECTED"
                reason = "INVALID_AMOUNT"
            elif tx_type != "CASH-IN" and (prior_daily + amount) > DAILY_LIMIT_BDT:
                status = "REJECTED"
                reason = f"DAILY_LIMIT_EXCEEDED (>{int(DAILY_LIMIT_BDT)} BDT)"
            elif tx_type != "CASH-IN" and sender_bal < amount:
                status = "REJECTED"
                reason = "INSUFFICIENT_BALANCE"

            endorsements: List[str] = []
            if status == "ENDORSED":
                peer_op = self._operator_peer_for(operator)
                endorsements = [peer_op, "CommercialBankMSP.peer", "BangladeshBankMSP.peer"]
                if not self._check_endorsement_policy(endorsements):
                    status = "REJECTED"
                    reason = "ENDORSEMENT_POLICY_FAILED"

            # Update World State balances & metrics
            if status == "ENDORSED":
                if tx_type == "CASH-IN":
                    new_sender_bal = round(sender_bal + amount, 2)
                    new_recv_bal = round(max(0.0, recv_bal - amount), 2)
                else:
                    new_sender_bal = round(sender_bal - amount, 2)
                    new_recv_bal = round(recv_bal + amount, 2)
                    self.daily_spend[spend_key] = round(prior_daily + amount, 2)

                cur.execute("UPDATE wallets SET balance = ?, nonce = ? WHERE wallet_id = ?", (new_sender_bal, nonce, sender))
                cur.execute("UPDATE wallets SET balance = ? WHERE wallet_id = ?", (new_recv_bal, receiver))
            else:
                self.total_rejected += 1
                reason_cat = reason.split(" ")[0]
                self.rejection_reasons[reason_cat] = self.rejection_reasons.get(reason_cat, 0) + 1
                if "DAILY_LIMIT" in reason:
                    self.total_aml_limit_caught += 1
                if "INSUFFICIENT_BALANCE" in reason:
                    self.total_insolvent_caught += 1
                if is_fraud_label == 1:
                    self.total_fraud_labels_caught += 1

            e2e_ms = (time.perf_counter() - t_e2e_start) * 1000.0
            self.total_processed += 1
            self.operator_counts[operator] = self.operator_counts.get(operator, 0) + 1
            self.crypto_latencies_ms.append(crypto_ms)
            self.e2e_latencies_ms.append(e2e_ms)

            item = {
                "tx_id": tx_id,
                "block_height": None,
                "tx_index": None,
                "step": step,
                "operator": operator,
                "channel": channel,
                "tx_type": tx_type,
                "sender": sender,
                "receiver": receiver,
                "amount": amount,
                "nonce": nonce,
                "timestamp": ts,
                "sig_sender": sig_sender,
                "tx_hash": tx_hash,
                "status": "REJECTED" if status == "REJECTED" else "PENDING_BLOCK",
                "reason": reason,
                "is_fraud_label": is_fraud_label,
                "endorsements": endorsements,
                "merkle_path": [],
                "crypto_ms": round(crypto_ms, 4),
                "e2e_ms": round(e2e_ms, 4),
            }

            cur.execute(
                """
                INSERT INTO transactions (
                    tx_id, block_height, tx_index, step, operator, channel, tx_type,
                    sender, receiver, amount, nonce, timestamp, sig_sender, tx_hash,
                    status, reason, is_fraud_label, endorsements_json, merkle_path_json,
                    crypto_ms, e2e_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["tx_id"],
                    None,
                    None,
                    step,
                    operator,
                    channel,
                    tx_type,
                    sender,
                    receiver,
                    amount,
                    nonce,
                    ts,
                    sig_sender,
                    tx_hash,
                    item["status"],
                    reason,
                    is_fraud_label,
                    json.dumps(endorsements),
                    "[]",
                    item["crypto_ms"],
                    item["e2e_ms"],
                ),
            )
            if not auto_commit_block or status == "REJECTED":
                conn.commit()

            sealed_block = None
            if status == "ENDORSED":
                self.pending_endorsed.append(item)
                if auto_commit_block and len(self.pending_endorsed) >= self.batch_size:
                    sealed_block = self.commit_pending_block()
            else:
                self.recent_txs.appendleft(item)

            return {"transaction": item, "sealed_block": sealed_block}

    def commit_pending_block(self) -> Optional[Dict[str, Any]]:
        """
        Phase II & III: Order endorsed transactions into a binary Merkle tree,
        seal with Bangladesh Bank Supervisory Validator signature (Sig_BB),
        hash-chain onto H_prev, and persist Merkle inclusion paths.
        """
        with self.lock:
            if not self.pending_endorsed:
                return None

            t_seal_start = time.perf_counter()
            batch = list(self.pending_endorsed)
            self.pending_endorsed.clear()

            conn = self._connect()
            cur = conn.cursor()
            cur.execute("SELECT height, h_block FROM blocks ORDER BY height DESC LIMIT 1")
            last = cur.fetchone()
            next_height = int(last["height"]) + 1
            h_prev = str(last["h_block"])

            leaf_hashes = [tx["tx_hash"] for tx in batch]
            merkle_root, levels = build_merkle_tree(leaf_hashes)
            ts = datetime.now(timezone.utc).isoformat()
            sig_bb = self.nodes["BangladeshBankMSP.peer"].sign(
                f"{next_height}:{h_prev}:{merkle_root}:{ts}".encode("utf-8")
            )
            h_block = compute_block_header_hash(next_height, h_prev, merkle_root, ts, sig_bb)
            seal_time_ms = round((time.perf_counter() - t_seal_start) * 1000.0, 4)

            cur.execute(
                """
                INSERT INTO blocks (height, h_prev, merkle_root, tx_count, timestamp, sig_bb, h_block, seal_time_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (next_height, h_prev, merkle_root, len(batch), ts, sig_bb, h_block, seal_time_ms),
            )

            updates = []
            for idx, tx in enumerate(batch):
                proof = get_merkle_proof(levels, idx)
                tx["block_height"] = next_height
                tx["tx_index"] = idx
                tx["status"] = "COMMITTED"
                tx["merkle_path"] = proof
                updates.append((next_height, idx, json.dumps(proof), tx["tx_id"]))
                self.recent_txs.appendleft(tx)

            cur.executemany(
                """
                UPDATE transactions
                SET block_height = ?, tx_index = ?, status = 'COMMITTED', merkle_path_json = ?
                WHERE tx_id = ?
                """,
                updates,
            )
            conn.commit()
            self.total_committed += len(batch)

            return {
                "height": next_height,
                "h_prev": h_prev,
                "merkle_root": merkle_root,
                "tx_count": len(batch),
                "timestamp": ts,
                "sig_bb": sig_bb,
                "h_block": h_block,
                "seal_time_ms": seal_time_ms,
            }

    def verify_receipt(self, tx_id: str, tampered_amount: Optional[float] = None) -> Dict[str, Any]:
        """Verify client-side Merkle inclusion proof O(log2 n) for a committed transaction."""
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            cur.execute("SELECT * FROM transactions WHERE tx_id = ?", (tx_id,))
            row = cur.fetchone()
            if row is None:
                return {"found": False, "error": f"Transaction {tx_id} not found"}
            if row["status"] != "COMMITTED":
                return {
                    "found": True,
                    "tx_id": tx_id,
                    "status": row["status"],
                    "reason": row["reason"],
                    "verified": False,
                    "detail": "Transaction was rejected or is still pending block seal.",
                }
            cur.execute("SELECT * FROM blocks WHERE height = ?", (row["block_height"],))
            blk = cur.fetchone()

            tx_payload = {
                "tx_id": row["tx_id"],
                "sender": row["sender"],
                "receiver": row["receiver"],
                "amount": float(tampered_amount if tampered_amount is not None else row["amount"]),
                "timestamp": row["timestamp"],
                "nonce": int(row["nonce"]),
                "operator": row["operator"],
                "tx_type": row["tx_type"],
                "channel": row["channel"],
                "sig_sender": row["sig_sender"],
            }
            computed_leaf = hash_transaction(tx_payload)
            merkle_path = json.loads(row["merkle_path_json"] or "[]")
            verified = verify_merkle_proof(computed_leaf, merkle_path, str(blk["merkle_root"]))

            return {
                "found": True,
                "tx_id": tx_id,
                "block_height": int(blk["height"]),
                "h_block": blk["h_block"],
                "merkle_root": blk["merkle_root"],
                "sig_bb": blk["sig_bb"],
                "original_tx_hash": row["tx_hash"],
                "computed_tx_hash": computed_leaf,
                "merkle_path": merkle_path,
                "path_length_log2": len(merkle_path),
                "tamper_simulated": tampered_amount is not None,
                "verified": verified,
            }

    def get_blocks(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            cur.execute("SELECT * FROM blocks ORDER BY height DESC LIMIT ?", (int(limit),))
            return [dict(r) for r in cur.fetchall()]

    def get_transactions(self, status_filter: Optional[str] = None, limit: int = 60) -> List[Dict[str, Any]]:
        with self.lock:
            conn = self._connect()
            cur = conn.cursor()
            if status_filter and status_filter != "ALL":
                cur.execute(
                    "SELECT * FROM transactions WHERE status = ? ORDER BY rowid DESC LIMIT ?",
                    (status_filter, int(limit)),
                )
            else:
                cur.execute("SELECT * FROM transactions ORDER BY rowid DESC LIMIT ?", (int(limit),))
            rows = []
            for r in cur.fetchall():
                d = dict(r)
                d["endorsements"] = json.loads(d.pop("endorsements_json") or "[]")
                d["merkle_path"] = json.loads(d.pop("merkle_path_json") or "[]")
                rows.append(d)
            return rows

    def get_metrics(self, current_tps: float = 0.0) -> Dict[str, Any]:
        with self.lock:
            crypto_list = sorted(self.crypto_latencies_ms)
            e2e_list = sorted(self.e2e_latencies_ms)

            def _avg(xs: List[float]) -> float:
                return round(sum(xs) / len(xs), 4) if xs else 0.0

            def _p95(xs: List[float]) -> float:
                if not xs:
                    return 0.0
                idx = min(len(xs) - 1, int(math.ceil(0.95 * len(xs))) - 1)
                return round(xs[idx], 4)

            blocks = self.get_blocks(limit=1)
            latest_block = blocks[0] if blocks else None

            return {
                "total_processed": self.total_processed,
                "total_committed": self.total_committed,
                "total_rejected": self.total_rejected,
                "pending_mempool": len(self.pending_endorsed),
                "total_aml_limit_caught": self.total_aml_limit_caught,
                "total_insolvent_caught": self.total_insolvent_caught,
                "total_fraud_labels_caught": self.total_fraud_labels_caught,
                "avg_crypto_latency_ms": _avg(crypto_list),
                "p95_crypto_latency_ms": _p95(crypto_list),
                "avg_e2e_latency_ms": _avg(e2e_list),
                "p95_e2e_latency_ms": _p95(e2e_list),
                "live_tps": round(current_tps, 2),
                "operator_counts": dict(self.operator_counts),
                "rejection_reasons": dict(self.rejection_reasons),
                "latest_block": latest_block,
                "daily_limit_bdt": DAILY_LIMIT_BDT,
                "batch_size": self.batch_size,
            }
