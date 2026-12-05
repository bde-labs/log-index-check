import json
from typing import Any, Dict
from .errors import InputError


def pairs(items: Any) -> Dict[str, Any]:
    result = {}
    for key, value in items:
        if key in result:
            raise InputError('duplicate key ' + json.dumps(key))
        result[key] = value
    return result


def constant(name: str) -> None:
    raise InputError('number ' + name + ' is not allowed')


def integer(text: str) -> int:
    if len(text.lstrip('-')) > 1000:
        raise InputError('number with more than 1000 digits is not allowed')
    return int(text)


def fields(obj: Dict[str, Any], loc: str, keys: Any) -> None:
    for key in keys:
        if key not in obj:
            raise InputError(loc + ' has no ' + key)
        if not isinstance(obj[key], str):
            raise InputError(loc + ' ' + key + ' is not a string')


def check_log(log: Any, k: int) -> None:
    loc = 'log[{}]'.format(k)
    if not isinstance(log, dict):
        raise InputError(loc + ' is not an object')
    for key in ('address', 'topics', 'data', 'logIndex', 'transactionIndex', 'blockNumber', 'blockHash', 'removed'):
        if key not in log:
            raise InputError(loc + ' has no ' + key)
        value = log[key]
        if key == 'topics':
            if not isinstance(value, list):
                raise InputError(loc + ' topics is not a list')
            for j, topic in enumerate(value):
                if not isinstance(topic, str):
                    raise InputError(loc + ' topics[{}] is not a string'.format(j))
        elif key == 'removed':
            if not isinstance(value, bool):
                raise InputError(loc + ' removed is not true or false')
        elif not isinstance(value, str):
            raise InputError(loc + ' ' + key + ' is not a string')
    if log['removed']:
        raise InputError(loc + ' has removed true; reorgs are not modelled')


def load(data: bytes) -> Dict[str, Any]:
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as e:
        raise InputError('not valid UTF-8 at byte {}'.format(e.start))
    try:
        doc = json.loads(text, object_pairs_hook=pairs, parse_constant=constant, parse_int=integer)
    except json.JSONDecodeError as e:
        raise InputError('not valid JSON at line {} column {}'.format(e.lineno, e.colno))
    except RecursionError:
        raise InputError('JSON is nested too deeply')
    if not isinstance(doc, dict):
        raise InputError('top level is not a JSON object')
    if set(doc) not in ({'block', 'receipts'}, {'block', 'logs'}):
        raise InputError('top level must have exactly the keys block and receipts, or block and logs')
    if not isinstance(doc['block'], dict):
        raise InputError('block is not an object')
    fields(doc['block'], 'block', ('number', 'hash', 'logsBloom'))
    k = 0
    if 'receipts' in doc:
        if not isinstance(doc['receipts'], list):
            raise InputError('receipts is not a list')
        for i, receipt in enumerate(doc['receipts']):
            loc = 'receipt[{}]'.format(i)
            if not isinstance(receipt, dict):
                raise InputError(loc + ' is not an object')
            fields(receipt, loc, ('transactionIndex', 'transactionHash', 'logsBloom'))
            if 'logs' not in receipt:
                raise InputError(loc + ' has no logs')
            if not isinstance(receipt['logs'], list):
                raise InputError(loc + ' logs is not a list')
            for log in receipt['logs']:
                check_log(log, k)
                k += 1
    else:
        if not isinstance(doc['logs'], list):
            raise InputError('logs is not a list')
        for k, log in enumerate(doc['logs']):
            check_log(log, k)
    return doc
