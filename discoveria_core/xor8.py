"""Filtre statique deterministe xor8-dia1 (9,84 bits/cle, 0,39 % FPR, 0 FN) et cles d'impasse."""

from __future__ import annotations

import struct
from typing import Any, Iterable

import numpy as np

from .canon import jcs, sha256_hex

M64 = (1 << 64) - 1
GOLD = 0x9E3779B97F4A7C15


def splitmix64(x: int) -> int:
    x = (x + GOLD) & M64
    z = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
    return z ^ (z >> 31)


def rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & M64


def tag64(key_str: str) -> int:
    """Cle 'sha256:<hex>' -> entier 64 bits (8 premiers octets, petit-boutiste)."""
    return int.from_bytes(bytes.fromhex(key_str.split(":", 1)[1])[:8], "little")


def exact_key(
    target: dict[str, Any], scope: dict[str, Any], rules_out: dict[str, Any] | None
) -> str:
    return "sha256:" + sha256_hex(
        jcs(
            {
                "k": "exact/1",
                "statement_hash": target["statement_hash"],
                "protocol_hash": scope["protocol_hash"],
                "dataset_hash": scope["dataset_hash"],
                "environment_hash": scope["environment_hash"],
                "code_hash": scope["code_hash"],
                "rules_out": rules_out,
            }
        ).encode("utf-8")
    )


def coarse_key(statement_hash: str, protocol_hash: str) -> str:
    return "sha256:" + sha256_hex(
        jcs(
            {
                "k": "coarse/1",
                "statement_hash": statement_hash,
                "protocol_hash": protocol_hash,
            }
        ).encode("utf-8")
    )


def _splitmix64_np(x: np.ndarray) -> np.ndarray:
    x = x + np.uint64(GOLD)
    z = x
    z = (z ^ (z >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
    z = (z ^ (z >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
    return z ^ (z >> np.uint64(31))


def _rotl_np(x: np.ndarray, r: int) -> np.ndarray:
    ru = np.uint64(r)
    return (x << ru) | (x >> (np.uint64(64) - ru))


def _hashes_np(keys: np.ndarray, seed: int, bl: int):
    with np.errstate(over="ignore"):
        h = _splitmix64_np(keys + np.uint64(seed))
        fp = ((h ^ (h >> np.uint64(32))) & np.uint64(0xFF)).astype(np.uint8)
        m32 = np.uint64(0xFFFFFFFF)
        b = np.uint64(bl)
        h0 = ((h & m32) * b) >> np.uint64(32)
        h1 = (((_rotl_np(h, 21) & m32) * b) >> np.uint64(32)) + b
        h2 = (((_rotl_np(h, 42) & m32) * b) >> np.uint64(32)) + np.uint64(2) * b
    return fp, h0.astype(np.int64), h1.astype(np.int64), h2.astype(np.int64)


def build_xor8(
    keys: Iterable[int] | np.ndarray, seed0: int = 1
) -> tuple[int, int, np.ndarray, int]:
    """Construit un filtre xor8-dia1 deterministe (independant de l'ordre des cles)."""
    arr = np.unique(
        np.asarray(list(keys) if not isinstance(keys, np.ndarray) else keys, dtype=np.uint64)
    )
    n = int(len(arr))
    size = int(1.23 * n) + 32
    bl = size // 3
    cap = 3 * bl
    if n == 0:
        return seed0, bl, np.zeros(cap, dtype=np.uint8), 1
    for attempt in range(64):
        seed = seed0 + attempt
        fp, h0, h1, h2 = _hashes_np(arr, seed, bl)
        cnt = np.zeros(cap, dtype=np.int64)
        xr = np.zeros(cap, dtype=np.int64)
        idx = np.arange(n, dtype=np.int64)
        for h in (h0, h1, h2):
            cnt += np.bincount(h, minlength=cap)
            np.bitwise_xor.at(xr, h, idx)
        queue = np.nonzero(cnt == 1)[0].tolist()
        cnt_l = cnt.tolist()
        xr_l = xr.tolist()
        H0 = h0.tolist()
        H1 = h1.tolist()
        H2 = h2.tolist()
        stack: list[tuple[int, int]] = []
        qi = 0
        while qi < len(queue):
            pos = queue[qi]
            qi += 1
            if cnt_l[pos] != 1:
                continue
            i = xr_l[pos]
            stack.append((i, pos))
            for p in (H0[i], H1[i], H2[i]):
                cnt_l[p] -= 1
                xr_l[p] ^= i
                if cnt_l[p] == 1:
                    queue.append(p)
        if len(stack) == n:
            B = np.zeros(cap, dtype=np.uint8)
            for i, pos in reversed(stack):
                a, b_, c = H0[i], H1[i], H2[i]
                B[pos] = fp[i] ^ B[a] ^ B[b_] ^ B[c] ^ B[pos]
            return seed, bl, B, attempt + 1
    raise RuntimeError("xor8-dia1 build failed after 64 seeds")


def query_xor8_np(keys: np.ndarray, seed: int, bl: int, B: np.ndarray) -> np.ndarray:
    fp, h0, h1, h2 = _hashes_np(keys, seed, bl)
    return (B[h0] ^ B[h1] ^ B[h2]) == fp


def serialize_xor8(seed: int, n: int, bl: int, B: np.ndarray) -> bytes:
    return b"DIAX" + struct.pack("<BBHQQI", 1, 8, 0, seed, n, bl) + B.tobytes()


def xor8_query(blob: bytes, key64: int) -> bool:
    """Requete scalaire normative xor8-dia1."""
    if blob[:4] != b"DIAX":
        raise ValueError("magic")
    ver, fp_bits, reserved, seed, n, bl = struct.unpack("<BBHQQI", blob[4:28])
    if (ver, fp_bits, reserved) != (1, 8, 0) or len(blob) != 28 + 3 * bl:
        raise ValueError("header")
    if n == 0:
        return False
    B = blob[28:]
    h = splitmix64((key64 + seed) & M64)
    fp = (h ^ (h >> 32)) & 0xFF
    p0 = ((h & 0xFFFFFFFF) * bl) >> 32
    p1 = (((rotl64(h, 21) & 0xFFFFFFFF) * bl) >> 32) + bl
    p2 = (((rotl64(h, 42) & 0xFFFFFFFF) * bl) >> 32) + 2 * bl
    return (B[p0] ^ B[p1] ^ B[p2]) == fp
