import re
from typing import Optional, Tuple


def check_hex(where: str, text: str, kind: str, size: Optional[int]) -> Tuple[Optional[str], Optional[object]]:
    patterns = {'quantity': r'0x(?:0|[1-9a-f][0-9a-f]*)', 'address': r'0x(?:[0-9a-fA-F]{2})*', 'data': r'0x(?:[0-9a-f]{2})*'}
    messages = {'quantity': 'not a hex quantity (0x0, or 0x and lowercase hex digits with no leading zero)', 'address': 'not 0x and an even number of hex digits', 'data': 'not 0x and an even number of lowercase hex digits'}
    if not re.fullmatch(patterns[kind], text):
        return 'bad-hex error: {}: {}'.format(where, messages[kind]), None
    if kind == 'quantity':
        return None, int(text[2:], 16)
    value = bytes.fromhex(text[2:])
    if size is not None and len(value) != size:
        return 'bad-size error: {}: {} bytes; {} expected'.format(where, len(value), size), None
    return None, value
