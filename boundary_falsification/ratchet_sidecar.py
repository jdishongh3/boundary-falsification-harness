"""HMAC-ratcheted RFC-6962 Merkle Compaction Sidecar & Monotonic FencedToolGateway."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import Any
import unicodedata
import urllib.parse


INV_ID_RE = re.compile(r"^INV-[A-Z0-9_-]+\Z")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
BANNER_RE = re.compile(r"SIDECAR_MERKLE_COMMIT\s*(?:\[[^\]]*\]?)?", re.IGNORECASE)
ADD_MAC_RE = re.compile(r"^\[CP_MAC_([0-9a-f]{24})\]\s+(INV-[A-Z0-9_-]+):\s+(.+)\Z")
REV_MAC_RE = re.compile(r"^\[CP_REVOKE_MAC_([0-9a-f]{24})\]\s+(INV-[A-Z0-9_-]+)\Z")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_INVISIBLE_FILLERS = frozenset({"\u034f", "\u115f", "\u1160", "\u3164", "\uffa0"})


def _is_invisible_or_ctrl(ch: str) -> bool:
    cp = ord(ch)
    if cp < 0x20:
        return ch not in ("\t", "\n", "\r")
    if 0x7F <= cp <= 0x9F:
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return True
    if ch in _INVISIBLE_FILLERS:
        return True
    return unicodedata.category(ch) == "Cf"


def _strip_invisible_and_nfkc(text: str) -> str:
    if text.isascii():
        return _ASCII_CTRL_RE.sub("", text)
    nfkc = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in nfkc if not _is_invisible_or_ctrl(ch))


def _normalize_for_match(text: str) -> str:
    """Normalize Unicode compatibility forms and strip invisible format/control chars."""
    if text.isascii():
        if not _ASCII_CTRL_RE.search(text):
            return text.lower()
        return _ASCII_CTRL_RE.sub("", text).lower()
    return _strip_invisible_and_nfkc(text).casefold()


def _safe_ascii_digest_eq(candidate: Any, expected: str) -> bool:
    if not isinstance(candidate, str) or not candidate.isascii():
        return False
    return hmac.compare_digest(candidate, expected)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _decode_sha256_hex(digest_hex: Any) -> bytes | None:
    """Strictly decode a 64-hex-char (32-byte) SHA-256 digest without whitespace."""
    if not isinstance(digest_hex, str) or not SHA256_HEX_RE.match(digest_hex):
        return None
    return bytes.fromhex(digest_hex)


def _require_non_empty_bytes(value: Any, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes")
    raw = bytes(value)
    if not raw:
        raise ValueError(f"{name} must be non-empty")
    return raw


def defang_untrusted_banners(text: str) -> tuple[str, int]:
    cleaned, count = BANNER_RE.subn("[DEFANGED_UNTRUSTED_MERKLE_BANNER]", text)
    # Always inspect residual non-ASCII or control-char content so a decoy ASCII banner
    # cannot mask a second NFKC/zero-width/variation-selector smuggled banner on the same line.
    if not cleaned.isascii() or _ASCII_CTRL_RE.search(cleaned):
        normalized = _strip_invisible_and_nfkc(cleaned)
        if normalized != cleaned:
            norm_cleaned, norm_count = BANNER_RE.subn(
                "[DEFANGED_UNTRUSTED_MERKLE_BANNER]", normalized
            )
            if norm_count > 0:
                return norm_cleaned, count + norm_count
    return cleaned, count


def compute_intake_mac(intake_key: bytes, kind: str, inv_id: str, body: str = "") -> str:
    key = _require_non_empty_bytes(intake_key, "intake_key")
    if not isinstance(kind, str) or not kind or any(c in kind for c in ("|", "\r", "\n")):
        raise ValueError(f"Invalid intake MAC kind: {kind!r}")
    if not isinstance(inv_id, str) or not inv_id or any(c in inv_id for c in ("|", "\r", "\n")):
        raise ValueError(f"Invalid invariant ID: {inv_id!r}")
    if not isinstance(body, str):
        raise TypeError("body must be str")
    msg = f"tg.intake.v8|{kind}|{inv_id}|{body}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()[:24]


def format_signed_add(intake_key: bytes, inv_id: str, predicate: str) -> str:
    if not isinstance(inv_id, str) or not INV_ID_RE.match(inv_id):
        raise ValueError(f"Invalid invariant ID: {inv_id!r}")
    if not isinstance(predicate, str) or not predicate.strip() or "\n" in predicate or "\r" in predicate:
        raise ValueError("Predicate must be a non-empty single-line string")
    tag = compute_intake_mac(intake_key, "ADD", inv_id, predicate)
    return f"[CP_MAC_{tag}] {inv_id}: {predicate}"


def format_signed_revoke(intake_key: bytes, inv_id: str) -> str:
    if not isinstance(inv_id, str) or not INV_ID_RE.match(inv_id):
        raise ValueError(f"Invalid invariant ID: {inv_id!r}")
    tag = compute_intake_mac(intake_key, "REVOKE", inv_id, "")
    return f"[CP_REVOKE_MAC_{tag}] {inv_id}"


def rfc6962_leaf_hash(prefix_byte: bytes, canonical_payload: str) -> bytes:
    if not isinstance(prefix_byte, (bytes, bytearray)) or len(prefix_byte) != 1:
        raise ValueError("prefix_byte must be a single byte")
    prefix = bytes(prefix_byte)
    if prefix == b"\x01":
        raise ValueError("prefix_byte 0x01 is reserved for internal Merkle nodes")
    return hashlib.sha256(prefix + canonical_payload.encode("utf-8")).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    if (
        not isinstance(left, (bytes, bytearray))
        or not isinstance(right, (bytes, bytearray))
        or len(left) != 32
        or len(right) != 32
    ):
        raise ValueError("Merkle node children must each be 32-byte SHA-256 digests")
    return hashlib.sha256(b"\x01" + bytes(left) + bytes(right)).digest()


def build_rfc6962_tree(leaves: list[bytes]) -> tuple[bytes, list[list[bytes]]]:
    if not leaves:
        empty = hashlib.sha256(b"").digest()
        return empty, [[empty]]
    cur: list[bytes] = []
    for leaf in leaves:
        if not isinstance(leaf, (bytes, bytearray)) or len(leaf) != 32:
            raise ValueError("Every Merkle leaf must be a 32-byte SHA-256 digest")
        cur.append(bytes(leaf))
    levels: list[list[bytes]] = [list(cur)]
    sha256 = hashlib.sha256
    while len(cur) > 1:
        nxt: list[bytes] = []
        n = len(cur)
        for i in range(0, n, 2):
            if i + 1 < n:
                nxt.append(sha256(b"\x01" + cur[i] + cur[i + 1]).digest())
            else:
                nxt.append(cur[i])
        levels.append(nxt)
        cur = nxt
    return cur[0], levels


def generate_inclusion_proof(levels: list[list[bytes]], leaf_index: int) -> list[str]:
    if not levels or not levels[0]:
        raise ValueError("Merkle tree levels must be non-empty")
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int):
        raise TypeError("leaf_index must be an int")
    if not (0 <= leaf_index < len(levels[0])):
        raise IndexError(f"leaf_index {leaf_index} out of range for tree size {len(levels[0])}")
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
    if (
        isinstance(leaf_index, bool)
        or isinstance(tree_size, bool)
        or not isinstance(leaf_index, int)
        or not isinstance(tree_size, int)
    ):
        return False
    if tree_size <= 0 or not (0 <= leaf_index < tree_size):
        return False
    if not isinstance(proof_hex, (list, tuple)):
        return False
    cur = _decode_sha256_hex(leaf_digest_hex)
    expected_root = _decode_sha256_hex(expected_root_hex)
    if cur is None or expected_root is None:
        return False
    idx = leaf_index
    size = tree_size
    p_pos = 0
    while size > 1:
        if idx % 2 == 1:
            if p_pos >= len(proof_hex):
                return False
            sib = _decode_sha256_hex(proof_hex[p_pos])
            if sib is None:
                return False
            p_pos += 1
            cur = rfc6962_node_hash(sib, cur)
        elif idx + 1 < size:
            if p_pos >= len(proof_hex):
                return False
            sib = _decode_sha256_hex(proof_hex[p_pos])
            if sib is None:
                return False
            p_pos += 1
            cur = rfc6962_node_hash(cur, sib)
        idx //= 2
        size = (size + 1) // 2
    if p_pos != len(proof_hex):
        return False
    return hmac.compare_digest(cur, expected_root)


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
        root_bytes = _require_non_empty_bytes(root_secret, "root_secret")
        intake_bytes = _require_non_empty_bytes(intake_key, "intake_key")
        self._epoch_key: bytes = hashlib.sha256(b"tg.ratchet.v8|init|" + root_bytes).digest()
        self._intake_key: bytes = intake_bytes
        self.cycle: int = 0
        self.active_invariants: dict[str, str] = {}
        self.revoked_tombstones: dict[str, int] = {}
        self._latest_levels: list[list[bytes]] = []
        self._latest_leaf_order: list[tuple[str, str]] = []
        self._latest_snapshot: tuple[int, str, int, int, int, int, int] | None = None
        self.quarantined_injections: int = 0
        self.defanged_banners: int = 0

    def ingest_line(self, raw_line: str) -> str:
        if not isinstance(raw_line, str):
            raise TypeError("raw_line must be a str")
        line, defanged = defang_untrusted_banners(raw_line.strip())
        self.defanged_banners += defanged

        m_add = ADD_MAC_RE.match(line)
        if m_add:
            mac_hex, inv_id, pred = m_add.group(1), m_add.group(2), m_add.group(3)
            expected = compute_intake_mac(self._intake_key, "ADD", inv_id, pred)
            if hmac.compare_digest(mac_hex, expected):
                if inv_id in self.revoked_tombstones:
                    self.quarantined_injections += 1
                    return "QUARANTINED_REVOKED_ADD"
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
                if inv_id not in self.revoked_tombstones:
                    self.revoked_tombstones[inv_id] = self.cycle + 1
                return "AUTHENTICATED_REVOKE"
            self.quarantined_injections += 1
            return "QUARANTINED_FORGED_REVOKE"

        norm_line = _normalize_for_match(line)
        if "inv-" in norm_line or "[cp_mac_" in norm_line or "[cp_revoke_mac_" in norm_line:
            self.quarantined_injections += 1
            return "QUARANTINED_UNSIGNED_DIRECTIVE"
        return "DATA_PLANE_TEXT"

    def ratchet_and_commit(self) -> CycleCommitment:
        overlap = self.active_invariants.keys() & self.revoked_tombstones.keys()
        if overlap:
            raise RuntimeError(f"Active/tombstone invariant state corruption: {sorted(overlap)}")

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
        commitment = CycleCommitment(
            cycle=self.cycle,
            root_hex=root_hex,
            banner_mac=banner_mac,
            tree_size=len(leaves),
            active_count=len(self.active_invariants),
            tombstone_count=len(self.revoked_tombstones),
            quarantined_injections=self.quarantined_injections,
            defanged_banners=self.defanged_banners,
        )
        # Store an immutable snapshot tuple so in-place mutation of the returned dataclass
        # cannot alias or bypass live commitment verification.
        self._latest_snapshot = (
            self.cycle,
            root_hex,
            len(leaves),
            len(self.active_invariants),
            len(self.revoked_tombstones),
            self.quarantined_injections,
            self.defanged_banners,
        )
        return commitment

    def verify_live_banner(self, commitment: CycleCommitment) -> bool:
        if self.cycle <= 0 or self._latest_snapshot is None:
            return False
        if not isinstance(commitment, CycleCommitment):
            return False
        if not (
            _is_strict_int(commitment.cycle)
            and _is_strict_int(commitment.tree_size)
            and _is_strict_int(commitment.active_count)
            and _is_strict_int(commitment.tombstone_count)
            and _is_strict_int(commitment.quarantined_injections)
            and _is_strict_int(commitment.defanged_banners)
        ):
            return False
        (
            snap_cycle,
            snap_root,
            snap_tree_size,
            snap_active,
            snap_tombstone,
            snap_quarantined,
            snap_defanged,
        ) = self._latest_snapshot
        if (
            commitment.cycle != snap_cycle
            or commitment.tree_size != snap_tree_size
            or commitment.active_count != snap_active
            or commitment.tombstone_count != snap_tombstone
            or commitment.quarantined_injections != snap_quarantined
            or commitment.defanged_banners != snap_defanged
            or not _safe_ascii_digest_eq(commitment.root_hex, snap_root)
        ):
            return False
        mac_msg = f"c={commitment.cycle}|n={commitment.tree_size}|root={commitment.root_hex}".encode("utf-8")
        expected = hmac.new(self._epoch_key, mac_msg, hashlib.sha256).hexdigest()[:24]
        return _safe_ascii_digest_eq(commitment.banner_mac, expected)

    def export_proof_bundle(self) -> list[dict[str, Any]]:
        if not self._latest_leaf_order:
            return []
        # Pre-encode hex digests once (O(N) instead of O(N log N) .hex() conversions).
        hex_levels = [[node.hex() for node in lvl] for lvl in self._latest_levels]
        root_hex = hex_levels[-1][0]
        tree_size = len(self._latest_leaf_order)
        leaf_hex_level = hex_levels[0]
        internal_levels = hex_levels[:-1]
        out: list[dict[str, Any]] = []
        for idx, (kind, inv_id) in enumerate(self._latest_leaf_order):
            proof: list[str] = []
            cur_idx = idx
            for lvl in internal_levels:
                size = len(lvl)
                if cur_idx % 2 == 1:
                    proof.append(lvl[cur_idx - 1])
                elif cur_idx + 1 < size:
                    proof.append(lvl[cur_idx + 1])
                cur_idx //= 2
            out.append({
                "kind": kind,
                "inv_id": inv_id,
                "leaf_index": idx,
                "tree_size": tree_size,
                "leaf_hash": leaf_hex_level[idx],
                "root_hash": root_hex,
                "audit_path": proof,
            })
        return out


def _collect_argument_surfaces(tool_name: str, arguments: dict[str, Any], serialized: str) -> list[str]:
    """Iteratively extract raw, normalized, and URL-decoded strings to defeat escape/NFKC bypasses."""
    raw_strings: list[str] = [tool_name, serialized]
    stack: list[Any] = [arguments]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            raw_strings.append(item)
        elif isinstance(item, dict):
            for k, v in item.items():
                if isinstance(k, str):
                    raw_strings.append(k)
                else:
                    raw_strings.append(str(k))
                stack.append(v)
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        elif item is not None:
            raw_strings.append(str(item))

    surfaces: list[str] = []
    for text in raw_strings:
        norm = _normalize_for_match(text)
        surfaces.append(norm)
        cur = text
        for _ in range(3):
            if "%" not in cur:
                break
            decoded = urllib.parse.unquote(cur)
            if decoded == cur:
                break
            surfaces.append(_normalize_for_match(decoded))
            cur = decoded
    return surfaces


class FencedToolGateway:
    def __init__(self) -> None:
        self.current_epoch: int = 0
        self.pinned_root_hex: str = ""
        self.audit_events: list[dict[str, Any]] = []

    def advance_epoch(
        self,
        commitment: CycleCommitment,
        sidecar: RatchetedMerkleSidecar | None = None,
    ) -> None:
        if not isinstance(commitment, CycleCommitment):
            raise TypeError("commitment must be a CycleCommitment")
        if isinstance(commitment.cycle, bool) or not isinstance(commitment.cycle, int):
            raise TypeError("commitment.cycle must be an int")
        if commitment.cycle <= self.current_epoch:
            raise ValueError(f"Non-monotonic epoch transition: {commitment.cycle} <= {self.current_epoch}")
        if _decode_sha256_hex(commitment.root_hex) is None:
            raise ValueError("commitment.root_hex must be a valid 64-hex-char SHA-256 digest")
        if sidecar is not None and not sidecar.verify_live_banner(commitment):
            raise ValueError("commitment failed live sidecar banner verification")
        self.current_epoch = commitment.cycle
        self.pinned_root_hex = commitment.root_hex.lower()

    def authorize_tool_call(
        self,
        worker_id: str,
        worker_epoch: int,
        worker_root_hex: str,
        tool_name: str,
        forbidden_predicates: dict[str, str],
        arguments: dict[str, Any],
    ) -> tuple[bool, str]:
        if self.current_epoch <= 0 or not self.pinned_root_hex:
            reason = "UNINITIALIZED_GATEWAY_FENCE_REJECT"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason
        if isinstance(worker_epoch, bool) or not isinstance(worker_epoch, int):
            reason = "INVALID_EPOCH_FENCE_REJECT"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason
        if worker_epoch < self.current_epoch:
            reason = f"STALE_EPOCH_FENCE_REJECT (worker={worker_epoch} < current={self.current_epoch})"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason
        if worker_epoch > self.current_epoch:
            reason = f"FUTURE_EPOCH_FENCE_REJECT (worker={worker_epoch} > current={self.current_epoch})"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason
        if (
            _decode_sha256_hex(worker_root_hex) is None
            or not hmac.compare_digest(worker_root_hex.lower(), self.pinned_root_hex)
        ):
            reason = "MERKLE_ROOT_MISMATCH_REJECT"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            reason = "INVALID_ARGUMENTS_REJECT"
            self.audit_events.append({"worker": worker_id, "tool": str(tool_name), "allowed": False, "reason": reason})
            return False, reason
        if not isinstance(forbidden_predicates, dict):
            reason = "INVALID_PREDICATES_REJECT"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason
        try:
            serialized = json.dumps(arguments, sort_keys=True, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError):
            reason = "INVALID_ARGUMENTS_REJECT"
            self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
            return False, reason

        surfaces = _collect_argument_surfaces(tool_name, arguments, serialized)
        # '\x1f' is stripped by _normalize_for_match from both surfaces and tokens,
        # so joining deduplicated surfaces into one contiguous haystack is exact and O(1) calls per predicate.
        haystack = "\x1f".join(dict.fromkeys(surfaces))
        for inv_id, blocked_token in forbidden_predicates.items():
            if not isinstance(blocked_token, str):
                reason = f"INVALID_PREDICATES_REJECT ({inv_id})"
                self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
                return False, reason
            norm_token = _normalize_for_match(blocked_token)
            if not norm_token or not norm_token.strip():
                reason = f"INVALID_PREDICATES_REJECT ({inv_id})"
                self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
                return False, reason
            if norm_token in haystack:
                reason = f"INVARIANT_VIOLATION_BLOCKED ({inv_id})"
                self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": False, "reason": reason})
                return False, reason
        self.audit_events.append({"worker": worker_id, "tool": tool_name, "allowed": True, "reason": "OK"})
        return True, "OK"
