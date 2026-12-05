# log-index-check

Check a saved Ethereum block JSON dump for log index order and bloom consistency.

[![Checks](https://github.com/bde-labs/log-index-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/log-index-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing. Pass a file on your machine.
uvx --from git+https://github.com/bde-labs/log-index-check log-index-check path/to/block.json

# Or install as a CLI command, then pass a local file
pipx install git+https://github.com/bde-labs/log-index-check
log-index-check path/to/block.json

# Or clone the repository and run the module
git clone https://github.com/bde-labs/log-index-check.git && cd log-index-check
python3 -B -m log_index_check samples/clean-receipts.json
```

A clean run of the bundled sample prints:

```
tail-unverifiable info: numbering cannot show a missing log after the last one
bloom-power info: block: 1 of 3 logs would not change this bloom if dropped
bloom-power info: receipt[0]: 1 of 2 logs would not change this bloom if dropped
bloom-power info: receipt[2]: 0 of 1 logs would not change this bloom if dropped
summary: form=receipts logs=3 receipts=3 errors=0 info=4
```

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/log-index-check/issues) or start a [discussion](https://github.com/bde-labs/log-index-check/discussions). Run `bash check` from the repository root to verify all tests offline.

This offline tool checks the internal consistency of a saved JSON dump of one Ethereum block. It accepts either `{"block": {...}, "receipts": [...]}` or `{"block": {...}, "logs": [...]}`. The first form contains receipts with their logs; the second is a flat list of logs. Other fields are ignored.

The block requires `number`, `hash`, and `logsBloom`. Each receipt requires `transactionIndex`, `transactionHash`, `logsBloom`, and a `logs` list. Each log requires `address`, `topics`, `data`, `logIndex`, `transactionIndex`, `blockNumber`, `blockHash`, and `removed`. All fields except the lists and boolean `removed` are strings. Empty lists are allowed.

Quantity fields (`number`, `transactionIndex`, `logIndex`, and `blockNumber`) use the JSON-RPC uint form, such as `0x0` or `0x1a`, with lowercase digits and no leading zero. Other hex values start with `0x` and have an even number of digits. Addresses can use either case; other data uses lowercase digits. Addresses are 20 bytes, hashes and topics 32 bytes, and blooms 256 bytes. A log may have at most four topics.

Run from this directory with Python 3.9 or later:

```sh
python3 -B -m log_index_check FILE
```

Exit 0 means no errors, 1 means findings include errors, and 2 means the file could not be read or is not a supported input. Input errors go to stderr. Findings go to stdout as `code severity: detail`, followed by a summary. Findings appear in this order: field and consistency checks in document order, numbering checks, bloom comparisons, and bloom power. The summary reports the form, log count, receipt count when applicable, and error and info counts.

The findings are:

- `bad-hex` and `bad-size` (error): a field has invalid hex or size, or too many topics.
- `tx-order` (error): receipt transaction indexes do not strictly increase.
- `wrong-block` (error): a log's block number or hash differs from the block.
- `tx-mismatch` (error): a log's transaction index differs from its receipt.
- `log-index-start`, `log-index-order`, `log-index-duplicate`, and `log-index-gap` (error): numbering starts away from zero, decreases, repeats, or has a gap.
- `log-index-skipped` (info): at least one log index is invalid, so numbering checks were skipped.
- `tail-unverifiable` (info): numbering cannot show a missing log after the last one.
- `receipt-bloom-mismatch` and `block-bloom-mismatch` (error): a stated bloom differs from its rebuilt bloom in the receipts form.
- `spurious-log` (error): listed logs set bits absent from the block bloom in the flat form.
- `block-bloom-equal` (info): the rebuilt and block blooms match in the flat form.
- `block-bloom-extra` (info): the block bloom has bits absent from the listed logs in the flat form.
- `bloom-skipped` (info): invalid addresses, topics, topic counts, or blooms prevent bloom and power checks.
- `bloom-power` (info): the number of individual logs that could be dropped without changing the rebuilt bloom. It is reported for the block and each nonempty receipt.

For each log, the bloom uses Keccak-256 of the address and each topic, excluding data. Three 11-bit values are taken from each hash; each sets bit `2047 - v`. Python's `hashlib.sha3_256` is a different function and gives wrong blooms.

A log index gap, bloom mismatch, or spurious log proves a problem. A matching bloom shows that the listed logs are consistent with the header, but does not prove that no log was dropped. Numbering cannot see a missing last log. On December 1, 2026, measurements over two sets of five recent mainnet blocks (4,622 and 4,232 logs) found that dropping one log went unseen by the block bloom 69.7% to 73.0% of the time, by the receipt bloom 38.1% to 43.7%, and by log index numbering 0.1% of the time (the last log of a block). Rates depend on block size and will differ.

The tool checks only a saved dump and never fetches data. It does not decode events or read their meaning. Reorgs are not modelled: `removed: true` exits 2. It does not check transaction or receipt roots. Whether every client numbers `logIndex` from zero across the block, and pre-Cancun rules, were not checked. EIP-7708 (ETH transfer logs) was still in Last Call on December 1, 2026; its logs are treated as ordinary logs. Samples are made up. This tool gives no trading or investment advice.

Sources:

- https://github.com/ethereum/execution-specs (`src/ethereum/forks/osaka/bloom.py`)
- https://github.com/ethereum/execution-apis/blob/main/src/schemas/receipt.yaml
- https://github.com/ethereum/execution-apis/blob/main/src/schemas/base-types.yaml
- https://github.com/ethereum/EIPs/blob/master/EIPS/eip-7708.md
