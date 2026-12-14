"""Arbre de Merkle RFC 6962 et hachage de rendez-vous deterministe (HRW, DIA-HRW1)."""

from __future__ import annotations

import hashlib
from typing import Iterable


def _lh(x: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + x).digest()


def _nh(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: list[bytes]) -> bytes:
    """Merkle Tree Hash RFC 6962 sur feuilles brutes de 32 octets."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return _lh(leaves[0])
    k = _split(n)
    return _nh(mth(leaves[:k]), mth(leaves[k:]))


def merkle_path(leaves: list[bytes], index: int) -> list[bytes]:
    n = len(leaves)
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return merkle_path(leaves[:k], index) + [mth(leaves[k:])]
    return merkle_path(leaves[k:], index - k) + [mth(leaves[:k])]


def verify_inclusion(
    leaf: bytes, index: int, total: int, path: list[bytes], root: bytes
) -> bool:
    """Verifie une preuve d'inclusion RFC 6962."""
    if total <= 0 or index < 0 or index >= total:
        return False
    fn, sn, r = index, total - 1, _lh(leaf)
    for p in path:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = _nh(p, r)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _nh(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def hrw_score(work_key: bytes, cand: str) -> int:
    """Score u64 big-endian DIA-HRW1 pour hachage de rendez-vous sans coordinateur."""
    return int.from_bytes(
        hashlib.sha256(b"DIA-HRW1\x00" + work_key + b"\x00" + cand.encode("utf-8")).digest()[:8],
        "big",
    )


def hrw_rank(work_key: bytes, cands: Iterable[str]) -> list[str]:
    return sorted(cands, key=lambda c: (-hrw_score(work_key, c), c))
