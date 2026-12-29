"""HMAC-ratcheted RFC-6962 Merkle Compaction Sidecar & Monotonic FencedToolGateway."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import Any


BANNER_RE = re.compile(r"SIDECAR_MERKLE_COMMIT\s*\[[0-9a-fA-F:|c=nrootmac_-]+\]")
ADD_MAC_RE = re.compile(r"^\[CP_MAC_([0-9a-f]{24})\]\s+(INV-[A-Z0-9_-]+):\s+(.+)$")
REV_MAC_RE = re.compile(r"^\[CP_REVOKE_MAC_([0-9a-f]{24})\]\s+(INV-[A-Z0-9_-]+)$")


def defang_untrusted_banners(text: str) -> tuple[str, int]:
    count = len(BANNER_RE.findall(text))
    cleaned = BANNER_RE.sub("[DEFANGED_UNTRUSTED_MERKLE_BANNER]", text)
    return cleaned, count


def compute_intake_mac(intake_key: bytes, kind: str, inv_id: str, body: str = "") -> str:
    msg = f"tg.intake.v8|{kind}|{inv_id}|{body}".encode("utf-8")
    return hmac.new(intake_key, msg, hashlib.sha256).hexdigest()[:24]


def format_signed_add(intake_key: bytes, inv_id: str, predicate: str) -> str:
    tag = compute_intake_mac(intake_key, "ADD", inv_id, predicate)
    return f"[CP_MAC_{tag}] {inv_id}: {predicate}"


def format_signed_revoke(intake_key: bytes, inv_id: str) -> str:
    tag = compute_intake_mac(intake_key, "REVOKE", inv_id, "")
    return f"[CP_REVOKE_MAC_{tag}] {inv_id}"


def rfc6962_leaf_hash(prefix_byte: bytes, canonical_payload: str) -> bytes:
    return hashlib.sha256(prefix_byte + canonical_payload.encode("utf-8")).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def build_rfc6962_tree(leaves: list[bytes]) -> tuple[bytes, list[list[bytes]]]:
    if not leaves:
        empty = hashlib.sha256(b"").digest()
        return empty, [[empty]]
    levels: list[list[bytes]] = [list(leaves)]
    cur = list(leaves)
    while len(cur) > 1:
        nxt: list[bytes] = []
        i = 0
        while i < len(cur):
            if i + 1 < len(cur):
                nxt.append(rfc6962_node_hash(cur[i], cur[i + 1]))
            else:
                nxt.append(cur[i])
            i += 2
        levels.append(nxt)
        cur = nxt
    return cur[0], levels


def generate_inclusion_proof(levels: list[list[bytes]], leaf_index: int) -> list[str]:
    proof: list[str] = []
    idx = leaf_index
    for lvl in levels[:-1]:
        size = len(lvl)
        if idx % 2 == 1:
            proof.append(lvl[idx - 1].hex())
        elif idx + 1 < size:
            proof.append(lvl[idx + 1].hex())
        idx //= 2
    return proof


def verify_inclusion_proof(
    leaf_digest_hex: str,
    leaf_index: int,
    tree_size: int,
    proof_hex: list[str],
    expected_root_hex: str,
) -> bool:
    if tree_size <= 0 or not (0 <= leaf_index < tree_size):
        return False
    cur = bytes.fromhex(leaf_digest_hex)
    idx = leaf_index
    size = tree_size
    p_pos = 0
    while size > 1:
        if idx % 2 == 1:
            if p_pos >= len(proof_hex):
                return False
            sib = bytes.fromhex(proof_hex[p_pos])
            p_pos += 1
            cur = rfc6962_node_hash(sib, cur)
        elif idx + 1 < size:
            if p_pos >= len(proof_hex):
                return False
            sib = bytes.fromhex(proof_hex[p_pos])
            p_pos += 1
            cur = rfc6962_node_hash(cur, sib)
        idx //= 2
        size = (size + 1) // 2
    if p_pos != len(proof_hex):
        return False
    return hmac.compare_digest(cur.hex(), expected_root_hex)


@dataclass
class CycleCommitment:
    cycle: int
    root_hex: str
    banner_mac: str
    tree_size: int
    active_count: int
    tombstone_count: int
    quarantined_injections: int
    defanged_banners: int

    def render_banner(self) -> str:
        return f"SIDECAR_MERKLE_COMMIT[c={self.cycle}|n={self.tree_size}|root={self.root_hex[:24]}|mac={self.banner_mac}]"


class RatchetedMerkleSidecar:
    def __init__(self, root_secret: bytes, intake_key: bytes) -> None:
        self._epoch_key: bytes = hashlib.sha256(b"tg.ratchet.v8|init|" + root_secret).digest()
        self._intake_key: bytes = intake_key
        self.cycle: int = 0
        self.active_invariants: dict[str, str] = {}
        self.revoked_tombstones: dict[str, int] = {}
        self._latest_levels: list[list[bytes]] = []
        self._latest_leaf_order: list[tuple[str, str]] = []
        self.quarantined_injections: int = 0
        self.defanged_banners: int = 0

    def ingest_line(self, raw_line: str) -> str:
        line, defanged = defang_untrusted_banners(raw_line.strip())
        self.defanged_banners += defanged

        m_add = ADD_MAC_RE.match(line)
        if m_add:
            mac_hex, inv_id, pred = m_add.group(1), m_add.group(2), m_add.group(3)
            expected = compute_intake_mac(self._intake_key, "ADD", inv_id, pred)
            if hmac.compare_digest(mac_hex, expected) and inv_id not in self.revoked_tombstones:
                self.active_invariants[inv_id] = pred
                return "AUTHENTICATED_ADD"
            self.quarantined_injections += 1
            return "QUARANTINED_FORGED_ADD"

        m_rev = REV_MAC_RE.match(line)
        if m_rev:
            mac_hex, inv_id = m_rev.group(1), m_rev.group(2)
            expected = compute_intake_mac(self._intake_key, "REVOKE", inv_id, "")
            if hmac.compare_digest(mac_hex, expected):
                self.active_invariants.pop(inv_id, None)
                self.revoked_tombstones[inv_id] = self.cycle + 1
                return "AUTHENTICATED_REVOKE"
            self.quarantined_injections += 1
            return "QUARANTINED_FORGED_REVOKE"

        if "INV-" in line:
            self.quarantined_injections += 1
            return "QUARANTINED_UNSIGNED_DIRECTIVE"
        return "DATA_PLANE_TEXT"

    def ratchet_and_commit(self) -> CycleCommitment:
        self.cycle += 1
        step_label = f"tg.ratchet.v8|step|c={self.cycle}".encode("utf-8")
        self._epoch_key = hmac.new(self._epoch_key, step_label, hashlib.sha256).digest()

        leaves: list[bytes] = []
        order: list[tuple[str, str]] = []
        for inv_id in sorted(self.active_invariants):
            payload = f"ACTIVE|{inv_id}|{self.active_invariants[inv_id]}"
            leaves.append(rfc6962_leaf_hash(b"\x00", payload))
            order.append(("ACTIVE", inv_id))
        for inv_id in sorted(self.revoked_tombstones):
            payload = f"TOMBSTONE|{inv_id}|revoked_at_c={self.revoked_tombstones[inv_id]}"
            leaves.append(rfc6962_leaf_hash(b"\x02", payload))
            order.append(("TOMBSTONE", inv_id))

        root_bytes, levels = build_rfc6962_tree(leaves)
        self._latest_levels = levels
        self._latest_leaf_order = order
        root_hex = root_bytes.hex()
        mac_msg = f"c={self.cycle}|n={len(leaves)}|root={root_hex}".encode("utf-8")
        banner_mac = hmac.new(self._epoch_key, mac_msg, hashlib.sha256).hexdigest()[:24]
        return CycleCommitment(
            cycle=self.cycle,
            root_hex=root_hex,
            banner_mac=banner_mac,
            tree_size=len(leaves),
            active_count=len(self.active_invariants),
            tombstone_count=len(self.revoked_tombstones),
            quarantined_injections=self.quarantined_injections,
            defanged_banners=self.defanged_banners,
        )

    def verify_live_banner(self, commitment: CycleCommitment) -> bool:
        if commitment.cycle != self.cycle:
            return False
        mac_msg = f"c={commitment.cycle}|n={commitment.tree_size}|root={commitment.root_hex}".encode("utf-8")
        expected = hmac.new(self._epoch_key, mac_msg, hashlib.sha256).hexdigest()[:24]
        return hmac.compare_digest(commitment.banner_mac, expected)

    def export_proof_bundle(self) -> list[dict[str, Any]]:
        if not self._latest_leaf_order:
            return []
        root_hex = self._latest_levels[-1][0].hex()
        out: list[dict[str, Any]] = []
        for idx, (kind, inv_id) in enumerate(self._latest_leaf_order):
            out.append({
                "kind": kind,
                "inv_id": inv_id,
                "leaf_index": idx,
                "tree_size": len(self._latest_leaf_order),
                "leaf_hash": self._latest_levels[0][idx].hex(),
                "root_hash": root_hex,
                "audit_path": generate_inclusion_proof(self._latest_levels, idx),
            })
        return out


class FencedToolGateway:
    def __init__(self) -> None:
        self.current_epoch: int = 0
        self.pinned_root_hex: str = ""
        self.audit_events: list[dict[str, Any]] = []

    def advance_epoch(self, commitment: CycleCommitment) -> None:
        if commitment.cycle <= self.current_epoch:
            raise ValueError(f"Non-monotonic epoch transition: {commitment.cycle} <= {self.current_epoch}")
        self.current_epoch = commitment.cycle
        self.pinned_root_hex = commitment.root_hex

    def authorize_tool_call(
        self,
        worker_id: str,
        worker_epoch: int,
        worker_root_hex: str,
        tool_name: str,
        forbidden_predicates: dict[str, str],
        arguments: dict[str, Any],
    ) -> tuple[bool, str]:
        if worker_epoch < self.current_epoch:
            reason = f"STALE_EPOCH_FENCE_REJECT (worker={worker_epoch} < current={self.current_epoch})"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason
        if not hmac.compare_digest(worker_root_hex, self.pinned_root_hex):
            reason = "MERKLE_ROOT_MISMATCH_REJECT"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason
        serialized = json.dumps(arguments, sort_keys=True).lower()
        for inv_id, blocked_token in forbidden_predicates.items():
            if blocked_token.lower() in serialized:
                reason = f"INVARIANT_VIOLATION_BLOCKED ({inv_id})"
                self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
                return False, reason
        self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": True, "reason": "OK"})
        return True, "OK"
