"""
Cryptographic primitives for GovLedger-MFS:
- NIST P-256 (SECP256R1) ECDSA signing and verification
- Canonical SHA-256 transaction and block header hashing
- Binary Merkle tree construction and O(log2 n) inclusion proof verification
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def sha256_hex(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj: Dict[str, Any]) -> bytes:
    """Serialize dictionary deterministically for hashing and signatures."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


@dataclass
class KeyIdentity:
    """ECDSA P-256 keypair representing a consortium node or wallet HSM."""

    msp_id: str
    private_key: ec.EllipticCurvePrivateKey
    public_key_pem: str

    @classmethod
    def generate(cls, msp_id: str) -> "KeyIdentity":
        priv = ec.generate_private_key(ec.SECP256R1())
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        return cls(msp_id=msp_id, private_key=priv, public_key_pem=pub_pem)

    def sign(self, message: bytes) -> str:
        sig_der = self.private_key.sign(message, ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(sig_der).decode("ascii")


def verify_ecdsa_signature(public_key_pem: str, message: bytes, signature_b64: str) -> bool:
    """Verify a base64-encoded DER ECDSA signature against a PEM public key."""
    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
        sig = base64.b64decode(signature_b64.encode("ascii"))
        pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def build_tx_signing_payload(tx_core: Dict[str, Any]) -> bytes:
    """Build Eq. (3.1) core transaction bytes before Sig_sender is attached."""
    fields = {
        "tx_id": tx_core["tx_id"],
        "sender": tx_core["sender"],
        "receiver": tx_core["receiver"],
        "amount": round(float(tx_core["amount"]), 2),
        "timestamp": tx_core["timestamp"],
        "nonce": int(tx_core["nonce"]),
        "operator": tx_core["operator"],
        "tx_type": tx_core["tx_type"],
        "channel": tx_core["channel"],
    }
    return canonical_json(fields)


def hash_transaction(tx_record: Dict[str, Any]) -> str:
    """Compute SHA-256 leaf hash for a signed transaction payload."""
    leaf_obj = {
        "tx_id": tx_record["tx_id"],
        "sender": tx_record["sender"],
        "receiver": tx_record["receiver"],
        "amount": round(float(tx_record["amount"]), 2),
        "timestamp": tx_record["timestamp"],
        "nonce": int(tx_record["nonce"]),
        "operator": tx_record["operator"],
        "tx_type": tx_record["tx_type"],
        "channel": tx_record["channel"],
        "sig_sender": tx_record["sig_sender"],
    }
    return sha256_hex(canonical_json(leaf_obj))


def _hash_pair(left_hex: str, right_hex: str) -> str:
    return sha256_hex((left_hex + right_hex).encode("ascii"))


def build_merkle_tree(leaf_hashes: List[str]) -> Tuple[str, List[List[str]]]:
    """
    Construct a binary SHA-256 Merkle tree.
    Returns (merkle_root_hex, levels) where levels[0] are leaf hashes.
    """
    if not leaf_hashes:
        empty_root = sha256_hex(b"EMPTY_BLOCK")
        return empty_root, [[empty_root]]

    levels: List[List[str]] = [list(leaf_hashes)]
    current = list(leaf_hashes)
    while len(current) > 1:
        if len(current) % 2 == 1:
            current.append(current[-1])
        next_level: List[str] = []
        for i in range(0, len(current), 2):
            next_level.append(_hash_pair(current[i], current[i + 1]))
        levels.append(next_level)
        current = next_level
    return current[0], levels


def get_merkle_proof(levels: List[List[str]], index: int) -> List[Dict[str, str]]:
    """Extract O(log2 n) sibling authentication path for leaf at `index`."""
    proof: List[Dict[str, str]] = []
    idx = index
    for level in levels[:-1]:
        nodes = list(level)
        if len(nodes) % 2 == 1:
            nodes.append(nodes[-1])
        is_right_sibling = idx % 2 == 0
        sibling_idx = idx + 1 if is_right_sibling else idx - 1
        proof.append(
            {
                "position": "right" if is_right_sibling else "left",
                "hash": nodes[sibling_idx],
            }
        )
        idx //= 2
    return proof


def verify_merkle_proof(leaf_hash: str, merkle_path: List[Dict[str, str]], merkle_root: str) -> bool:
    """Verify VerifyMerkle(SHA-256(Tx), MerklePath, MerkleRoot) == True per Eq. (3.4)."""
    computed = leaf_hash
    for step in merkle_path:
        sibling = step["hash"]
        if step["position"] == "right":
            computed = _hash_pair(computed, sibling)
        else:
            computed = _hash_pair(sibling, computed)
    return computed == merkle_root


def compute_block_header_hash(
    height: int,
    h_prev: str,
    merkle_root: str,
    timestamp: str,
    sig_bb: str,
) -> str:
    """Compute H_block = SHA-256(H_prev || MerkleRoot || Timestamp || Sig_BB) per Eq. (3.2)."""
    header = {
        "height": int(height),
        "h_prev": h_prev,
        "merkle_root": merkle_root,
        "timestamp": timestamp,
        "sig_bb": sig_bb,
    }
    return sha256_hex(canonical_json(header))
