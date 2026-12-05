from typing import Any, Dict, List, Tuple
from . import bloom
from .rules import check_hex


def decimal(value: int) -> str:
    """Format arbitrary-size quantities without the interpreter digit limit."""
    if value == 0:
        return '0'
    parts = []
    while value:
        value, part = divmod(value, 1000000000)
        parts.append(part)
    return str(parts[-1]) + ''.join('{:09d}'.format(part) for part in reversed(parts[:-1]))


def evaluate(doc: Dict[str, Any]) -> Tuple[List[str], int]:
    lines = []
    indexes = []
    all_bits = []
    receipt_bits = []
    receipt_blooms = []
    bloom_valid = True

    def check(loc: str, obj: Dict[str, Any], key: str, kind: str, size: Any = None) -> Any:
        line, value = check_hex(loc + ' ' + key, obj[key], kind, size)
        if line:
            lines.append(line)
        return value

    block = doc['block']
    number = check('block', block, 'number', 'quantity')
    block_hash = check('block', block, 'hash', 'data', 32)
    header = check('block', block, 'logsBloom', 'data', 256)
    if header is None:
        bloom_valid = False
    receipts = doc.get('receipts')
    groups = receipts if receipts is not None else [{'logs': doc['logs']}]
    last_tx = None
    k = 0
    for i, group in enumerate(groups):
        tx = None
        if receipts is not None:
            loc = 'receipt[{}]'.format(i)
            tx = check(loc, group, 'transactionIndex', 'quantity')
            check(loc, group, 'transactionHash', 'data', 32)
            rb = check(loc, group, 'logsBloom', 'data', 256)
            receipt_blooms.append(rb)
            if rb is None:
                bloom_valid = False
            if tx is not None:
                if last_tx is not None and tx <= last_tx:
                    lines.append('tx-order error: {} transactionIndex {} after {}'.format(loc, decimal(tx), decimal(last_tx)))
                last_tx = tx
        group_bits = []
        for log in group['logs']:
            loc = 'log[{}]'.format(k)
            address = check(loc, log, 'address', 'address', 20)
            if len(log['topics']) > 4:
                lines.append('bad-size error: {} topics: {} topics; at most 4'.format(loc, len(log['topics'])))
                bloom_valid = False
            topics = []
            for j, topic in enumerate(log['topics']):
                line, value = check_hex('{} topics[{}]'.format(loc, j), topic, 'data', 32)
                if line:
                    lines.append(line)
                topics.append(value)
            if address is None or any(t is None for t in topics):
                bloom_valid = False
                bits = frozenset()
            else:
                bits = bloom.log_bits(address, topics)
            group_bits.append(bits)
            all_bits.append(bits)
            check(loc, log, 'data', 'data')
            indexes.append(check(loc, log, 'logIndex', 'quantity'))
            log_tx = check(loc, log, 'transactionIndex', 'quantity')
            log_number = check(loc, log, 'blockNumber', 'quantity')
            log_hash = check(loc, log, 'blockHash', 'data', 32)
            if log_number is not None and number is not None and log_number != number:
                lines.append('wrong-block error: {} blockNumber {}; block number is {}'.format(loc, decimal(log_number), decimal(number)))
            if log_hash is not None and block_hash is not None and log_hash != block_hash:
                lines.append('wrong-block error: {} blockHash differs from the block hash'.format(loc))
            if receipts is not None and log_tx is not None and tx is not None and log_tx != tx:
                lines.append('tx-mismatch error: {} transactionIndex {}; receipt[{}] has {}'.format(loc, decimal(log_tx), i, decimal(tx)))
            k += 1
        receipt_bits.append(group_bits)
    if any(v is None for v in indexes):
        lines.append('log-index-skipped info: numbering checks need every logIndex to be a hex quantity')
    else:
        if indexes and indexes[0] != 0:
            lines.append('log-index-start error: first logIndex is {}; 0 expected'.format(decimal(indexes[0])))
        for p in range(1, len(indexes)):
            if indexes[p] < indexes[p-1]:
                lines.append('log-index-order error: log[{}] logIndex {} after logIndex {}'.format(p, decimal(indexes[p]), decimal(indexes[p-1])))
        positions = {}
        for p, value in enumerate(indexes):
            positions.setdefault(value, []).append(p)
        values = sorted(positions)
        for value in values:
            places = positions[value]
            if len(places) > 1:
                lines.append('log-index-duplicate error: logIndex {} appears {} times: {}'.format(decimal(value), len(places), ', '.join('log[{}]'.format(p) for p in places)))
        for a, b in zip(values, values[1:]):
            if b - a == 2:
                lines.append('log-index-gap error: missing logIndex {}'.format(decimal(a + 1)))
            elif b - a > 2:
                lines.append('log-index-gap error: missing logIndex {} to {} ({} numbers)'.format(decimal(a + 1), decimal(b - 1), decimal(b - a - 1)))
    lines.append('tail-unverifiable info: numbering cannot show a missing log after the last one')
    if not bloom_valid:
        lines.append('bloom-skipped info: bloom and power checks need valid addresses, topics and blooms')
    else:
        def union(items: Any) -> set:
            result = set()
            for bits in items:
                result.update(bits)
            return result

        rebuilt = union(all_bits)
        stated = bloom.from_bytes(header)
        if receipts is not None:
            for i, bits in enumerate(receipt_bits):
                actual, expected = union(bits), bloom.from_bytes(receipt_blooms[i])
                if actual != expected:
                    lines.append('receipt-bloom-mismatch error: receipt[{}]: stated bloom lacks {} bits the logs set and has {} bits no log sets'.format(i, len(actual - expected), len(expected - actual)))
            if rebuilt != stated:
                lines.append('block-bloom-mismatch error: block: block bloom lacks {} bits the logs set and has {} bits no log sets'.format(len(rebuilt - stated), len(stated - rebuilt)))
        else:
            if rebuilt - stated:
                first = next(i for i, bits in enumerate(all_bits) if bits - stated)
                lines.append('spurious-log error: block: {} bits set by the logs are not in the block bloom; first from log[{}]'.format(len(rebuilt - stated), first))
            if rebuilt == stated:
                lines.append('block-bloom-equal info: block: rebuilt bloom equals the block bloom')
            if stated - rebuilt:
                lines.append('block-bloom-extra info: block: block bloom has {} bits no listed log sets'.format(len(stated - rebuilt)))
        def power(loc: str, entries: Any) -> None:
            counts = {}
            for bits in entries:
                for bit in bits:
                    counts[bit] = counts.get(bit, 0) + 1
            count = sum(all(counts[bit] >= 2 for bit in bits) for bits in entries)
            lines.append('bloom-power info: {}: {} of {} logs would not change this bloom if dropped'.format(loc, count, len(entries)))
        power('block', all_bits)
        if receipts is not None:
            for i, bits in enumerate(receipt_bits):
                if bits:
                    power('receipt[{}]'.format(i), bits)
    errors = sum(' error: ' in line for line in lines)
    info = len(lines) - errors
    summary = 'summary: form={} logs={}'.format('receipts' if receipts is not None else 'logs', k)
    if receipts is not None:
        summary += ' receipts={}'.format(len(receipts))
    lines.append(summary + ' errors={} info={}'.format(errors, info))
    return lines, 1 if errors else 0
