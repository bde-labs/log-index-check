import argparse
import sys
from typing import List
from .errors import InputError
from .evaluate import evaluate
from .loader import load


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog='log-index-check')
    parser.add_argument('file')
    args = parser.parse_args(argv)
    try:
        with open(args.file, 'rb') as f:
            data = f.read()
    except OSError:
        print('log-index-check: error: {}: cannot read file'.format(args.file), file=sys.stderr)
        return 2
    try:
        lines, code = evaluate(load(data))
    except InputError as e:
        print('log-index-check: error: {}: {}'.format(args.file, e), file=sys.stderr)
        return 2
    for line in lines:
        print(line)
    return code


def main_cli() -> int:
    return main(sys.argv[1:])
