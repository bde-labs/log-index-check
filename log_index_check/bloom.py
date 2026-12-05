from typing import FrozenSet, Iterable, Sequence, Tuple
from .keccak import keccak256


def entry_bits(entry: bytes) -> Tuple[int, int, int]:
    h = keccak256(entry)
    return tuple(2047 - (int.from_bytes(h[i:i+2], 'big') & 2047) for i in (0, 2, 4))


def log_bits(address: bytes, topics: Sequence[bytes]) -> FrozenSet[int]:
    bits = set(entry_bits(address))
    for topic in topics:
        bits.update(entry_bits(topic))
    return frozenset(bits)


def to_bytes(bits: Iterable[int]) -> bytes:
    result = bytearray(256)
    for b in bits:
        result[b // 8] |= 1 << (7 - b % 8)
    return bytes(result)


def from_bytes(data: bytes) -> FrozenSet[int]:
    return frozenset(i for i in range(2048) if data[i // 8] & (1 << (7 - i % 8)))
