import hashlib
import json
import os
import subprocess
import sys
import unittest

from log_index_check import bloom
from log_index_check.errors import InputError
from log_index_check.evaluate import evaluate
from log_index_check.keccak import keccak256
from log_index_check.loader import load

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
A1 = "0x" + "00" * 19 + "01"
A2 = "0x" + "00" * 19 + "02"
T1 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
T2 = "0x" + "00" * 31 + "01"
BN = "0x10"
BH = "0x" + "11" * 32
BITS = {A1: (919, 1919, 462), A2: (729, 1879, 1753), T1: (604, 1566, 987), T2: (1777, 685, 493)}
TAIL = "tail-unverifiable info: numbering cannot show a missing log after the last one"
POWER = " logs would not change this bloom if dropped"


def bloom_hex(*entries):
    raw = bytearray(256)
    for entry in entries:
        for b in BITS[entry]:
            raw[b // 8] |= 1 << (7 - b % 8)
    return "0x" + raw.hex()


def make_log(address=A1, topics=(T1,), index="0x0", tx="0x0", **changes):
    out = {
        "address": address, "topics": list(topics), "data": "0x", "logIndex": index,
        "transactionIndex": tx, "blockNumber": BN, "blockHash": BH, "removed": False,
    }
    out.update(changes)
    return out


def make_receipt(tx, logs, logs_bloom):
    return {"transactionIndex": tx, "transactionHash": "0x" + "a0" * 32, "logsBloom": logs_bloom, "logs": logs}


def block(logs_bloom):
    return {"number": BN, "hash": BH, "logsBloom": logs_bloom}


def run(doc):
    return evaluate(load(json.dumps(doc).encode("utf-8")))


def one_log_doc(index="0x0"):
    return {"block": block(bloom_hex(A1, T1)),
            "receipts": [make_receipt("0x0", [make_log(index=index)], bloom_hex(A1, T1))]}


def flat(indexes):
    logs = [make_log(index=i) for i in indexes]
    return {"block": block(bloom_hex(A1, T1)), "logs": logs}


def cli(*args):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run([sys.executable, "-B", "-m", "log_index_check"] + list(args), cwd=PROJECT,
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)


class KeccakTests(unittest.TestCase):
    def test_keccak_fixed_values(self):
        self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(keccak256(bytes.fromhex(A1[2:])).hex(),
                         "1468288056310c82aa4c01a7e12a10f8111a0560e72b700555479031b86c357d")
        self.assertEqual(keccak256(bytes.fromhex(T1[2:])).hex(),
                         "ada389e1fc24a8587c776340efb91b36e675792ab631816100d55df0b5cf3cbc")
        self.assertNotEqual(keccak256(b""), hashlib.sha3_256(b"").digest())

    def test_keccak_long_input(self):
        self.assertEqual(keccak256(b"a" * 135).hex(), "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446")
        self.assertEqual(keccak256(b"a" * 136).hex(), "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e")
        self.assertEqual(keccak256(b"a" * 200).hex(), "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d")


class BloomTests(unittest.TestCase):
    def test_entry_bits(self):
        for entry, bits in BITS.items():
            with self.subTest(entry=entry):
                self.assertEqual(bloom.entry_bits(bytes.fromhex(entry[2:])), bits)

    def test_one_log_bloom_bytes(self):
        bits = bloom.log_bits(bytes.fromhex(A1[2:]), [bytes.fromhex(T1[2:])])
        self.assertEqual(sorted(bits), [462, 604, 919, 987, 1566, 1919])
        raw = bloom.to_bytes(bits)
        self.assertEqual(len(raw), 256)
        self.assertEqual({i: b for i, b in enumerate(raw) if b},
                         {57: 0x02, 75: 0x08, 114: 0x01, 123: 0x10, 195: 0x02, 239: 0x01})
        self.assertEqual(bloom.from_bytes(raw), bits)
        self.assertEqual("0x" + raw.hex(), bloom_hex(A1, T1))


class EvaluateTests(unittest.TestCase):
    def test_one_log_block_is_clean(self):
        self.assertEqual(run(one_log_doc()), ([
            TAIL,
            "bloom-power info: block: 0 of 1" + POWER,
            "bloom-power info: receipt[0]: 0 of 1" + POWER,
            "summary: form=receipts logs=1 receipts=1 errors=0 info=3",
        ], 0))

    def test_log_index_start(self):
        lines, code = run(one_log_doc(index="0x1"))
        self.assertEqual(lines[:2], ["log-index-start error: first logIndex is 1; 0 expected", TAIL])
        self.assertEqual(lines[-1], "summary: form=receipts logs=1 receipts=1 errors=1 info=3")
        self.assertEqual(code, 1)

    def test_log_index_gap(self):
        lines, code = run(flat(["0x0", "0x1", "0x3"]))
        self.assertEqual(lines[:2], ["log-index-gap error: missing logIndex 2", TAIL])
        self.assertEqual(code, 1)
        lines, code = run(flat(["0x0", "0x5"]))
        self.assertEqual(lines[:2], ["log-index-gap error: missing logIndex 1 to 4 (4 numbers)", TAIL])
        self.assertEqual(code, 1)

    def test_log_index_duplicate(self):
        lines, code = run(flat(["0x0", "0x1", "0x1"]))
        self.assertEqual(lines[:2], ["log-index-duplicate error: logIndex 1 appears 2 times: log[1], log[2]", TAIL])
        self.assertEqual(code, 1)

    def test_log_index_order(self):
        lines, code = run(flat(["0x0", "0x2", "0x1"]))
        self.assertEqual(lines[:2], ["log-index-order error: log[2] logIndex 1 after logIndex 2", TAIL])
        self.assertEqual(code, 1)

    def test_block_bloom_mismatch(self):
        doc = one_log_doc()
        raw = bytearray.fromhex(doc["block"]["logsBloom"][2:])
        raw[114] = 0
        doc["block"]["logsBloom"] = "0x" + raw.hex()
        self.assertEqual(run(doc), ([
            TAIL,
            "block-bloom-mismatch error: block: block bloom lacks 1 bits the logs set and has 0 bits no log sets",
            "bloom-power info: block: 0 of 1" + POWER,
            "bloom-power info: receipt[0]: 0 of 1" + POWER,
            "summary: form=receipts logs=1 receipts=1 errors=1 info=3",
        ], 1))

    def test_receipt_bloom_mismatch(self):
        doc = one_log_doc()
        doc["receipts"][0]["logs"].append(make_log(address=A2, topics=(), index="0x1"))
        doc["block"]["logsBloom"] = bloom_hex(A1, T1, A2)
        self.assertEqual(run(doc), ([
            TAIL,
            "receipt-bloom-mismatch error: receipt[0]: stated bloom lacks 3 bits the logs set and has 0 bits no log sets",
            "bloom-power info: block: 0 of 2" + POWER,
            "bloom-power info: receipt[0]: 0 of 2" + POWER,
            "summary: form=receipts logs=2 receipts=1 errors=1 info=3",
        ], 1))

    def test_flat_bloom_rules(self):
        doc = {"block": block(bloom_hex(A1, T1)),
               "logs": [make_log(), make_log(topics=(T2,), index="0x1")]}
        self.assertEqual(run(doc), ([
            TAIL,
            "spurious-log error: block: 3 bits set by the logs are not in the block bloom; first from log[1]",
            "bloom-power info: block: 0 of 2" + POWER,
            "summary: form=logs logs=2 errors=1 info=2",
        ], 1))
        doc = {"block": block(bloom_hex(A1, T1)), "logs": [make_log()]}
        self.assertEqual(run(doc)[0][1], "block-bloom-equal info: block: rebuilt bloom equals the block bloom")
        doc = {"block": block(bloom_hex(A1, T1, A2)), "logs": [make_log()]}
        self.assertEqual(run(doc), ([
            TAIL,
            "block-bloom-extra info: block: block bloom has 3 bits no listed log sets",
            "bloom-power info: block: 0 of 1" + POWER,
            "summary: form=logs logs=1 errors=0 info=3",
        ], 0))

    def test_bloom_power_identical_logs(self):
        doc = one_log_doc()
        doc["receipts"][0]["logs"].append(make_log(index="0x1"))
        doc["receipts"].append(make_receipt("0x1", [], "0x" + "00" * 256))
        self.assertEqual(run(doc), ([
            TAIL,
            "bloom-power info: block: 2 of 2" + POWER,
            "bloom-power info: receipt[0]: 2 of 2" + POWER,
            "summary: form=receipts logs=2 receipts=2 errors=0 info=3",
        ], 0))

    def test_shape_findings(self):
        doc = {"block": {"number": "0x010", "hash": BH, "logsBloom": bloom_hex(A1, T1)},
               "receipts": [
                   make_receipt("0x1", [make_log(address="0x" + "00" * 19, tx="0x1"),
                                        make_log(address="0x" + "Ab" * 20, index="0x1", tx="0x2",
                                                 blockHash="0x" + "22" * 32)], bloom_hex(A1, T1)),
                   make_receipt("0x1", [make_log(topics=(T1,) * 5, index="0x02", tx="0x1", data="0xABCD")],
                                "0x" + "00" * 255),
               ]}
        self.assertEqual(run(doc), ([
            "bad-hex error: block number: not a hex quantity (0x0, or 0x and lowercase hex digits with no leading zero)",
            "bad-size error: log[0] address: 19 bytes; 20 expected",
            "wrong-block error: log[1] blockHash differs from the block hash",
            "tx-mismatch error: log[1] transactionIndex 2; receipt[0] has 1",
            "bad-size error: receipt[1] logsBloom: 255 bytes; 256 expected",
            "tx-order error: receipt[1] transactionIndex 1 after 1",
            "bad-size error: log[2] topics: 5 topics; at most 4",
            "bad-hex error: log[2] data: not 0x and an even number of lowercase hex digits",
            "bad-hex error: log[2] logIndex: not a hex quantity (0x0, or 0x and lowercase hex digits with no leading zero)",
            "log-index-skipped info: numbering checks need every logIndex to be a hex quantity",
            TAIL,
            "bloom-skipped info: bloom and power checks need valid addresses, topics and blooms",
            "summary: form=receipts logs=3 receipts=2 errors=9 info=3",
        ], 1))
        doc = {"block": block(bloom_hex(A1, T1)), "logs": [make_log(blockNumber="0x11", topics=("0x01",))]}
        self.assertEqual(run(doc), ([
            "bad-size error: log[0] topics[0]: 1 bytes; 32 expected",
            "wrong-block error: log[0] blockNumber 17; block number is 16",
            TAIL,
            "bloom-skipped info: bloom and power checks need valid addresses, topics and blooms",
            "summary: form=logs logs=1 errors=2 info=2",
        ], 1))

    def test_input_errors(self):
        good = flat(["0x0"])
        cases = [
            (b"\xff", "not valid UTF-8 at byte 0"),
            (b"{", "not valid JSON at line 1 column 2"),
            (b'{"block": 1, "block": 2}', 'duplicate key "block"'),
            (b'{"block": NaN, "logs": []}', "number NaN is not allowed"),
            (b'{"block": NaN, "logs": []}'.replace(b"NaN", b"1" * 1001), "number with more than 1000 digits is not allowed"),
            (b"[]", "top level is not a JSON object"),
            (b'{"block": {"number": 1}, "logs": []}'.replace(b"1", b"9" * 1000), "block number is not a string"),
            (b'{"block": {}}', "top level must have exactly the keys block and receipts, or block and logs"),
            (b'{"block": {}, "logs": [], "receipts": []}',
             "top level must have exactly the keys block and receipts, or block and logs"),
            (b'{"block": [], "logs": []}', "block is not an object"),
            (b'{"block": {"number": "0x1", "hash": "0x"}, "logs": []}', "block has no logsBloom"),
            (b'{"block": {"number": 1, "hash": "0x", "logsBloom": "0x"}, "logs": []}', "block number is not a string"),
            (b'{"block": {"number": "0x1", "hash": "0x", "logsBloom": "0x"}, "logs": {}}', "logs is not a list"),
            (b'{"block": {"number": "0x1", "hash": "0x", "logsBloom": "0x"}, "receipts": {}}', "receipts is not a list"),
            (b'{"block": {"number": "0x1", "hash": "0x", "logsBloom": "0x"}, "receipts": [1]}', "receipt[0] is not an object"),
            (b'{"block": {"number": "0x1", "hash": "0x", "logsBloom": "0x"}, "receipts": '
             b'[{"transactionIndex": "0x0", "transactionHash": "0x", "logsBloom": "0x"}]}', "receipt[0] has no logs"),
            (b'{"block": {"number": "0x1", "hash": "0x", "logsBloom": "0x"}, "receipts": '
             b'[{"transactionIndex": "0x0", "transactionHash": "0x", "logsBloom": "0x", "logs": 1}]}',
             "receipt[0] logs is not a list"),
            (b'{"block": {"number": "0x1", "hash": "0x", "logsBloom": "0x"}, "logs": [1]}', "log[0] is not an object"),
        ]
        log_cases = [
            ({"address": None}, "log[0] has no address"),
            ({"topics": "0x"}, "log[0] topics is not a list"),
            ({"topics": [1]}, "log[0] topics[0] is not a string"),
            ({"data": 0}, "log[0] data is not a string"),
            ({"removed": "false"}, "log[0] removed is not true or false"),
            ({"removed": True}, "log[0] has removed true; reorgs are not modelled"),
        ]
        for change, message in log_cases:
            doc = json.loads(json.dumps(good))
            for key, value in change.items():
                if value is None:
                    del doc["logs"][0][key]
                else:
                    doc["logs"][0][key] = value
            cases.append((json.dumps(doc).encode("utf-8"), message))
        for data, message in cases:
            with self.subTest(message=message):
                with self.assertRaises(InputError) as caught:
                    load(data)
                self.assertEqual(str(caught.exception), message)
        extra = json.loads(json.dumps(good))
        extra["block"]["timestamp"] = "0x1"
        extra["logs"][0]["transactionHash"] = "0x" + "b0" * 32
        self.assertEqual(run(extra)[1], 0)


class CliTests(unittest.TestCase):
    def test_cli_samples(self):
        for name, want in (("clean-receipts", 0), ("clean-logs", 0), ("bad-receipts", 1),
                           ("bad-shape", 1), ("spurious-logs", 1)):
            with self.subTest(name=name):
                result = cli(os.path.join("samples", name + ".json"))
                with open(os.path.join(PROJECT, "samples", name + ".expected"), encoding="utf-8") as fh:
                    self.assertEqual(result.stdout, fh.read())
                self.assertEqual(result.returncode, want)
                self.assertEqual(result.stderr, "")

    def test_cli_exit_codes(self):
        result = cli(os.path.join("samples", "removed.json"))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "log-index-check: error: " + os.path.join("samples", "removed.json")
                         + ": log[0] has removed true; reorgs are not modelled\n")
        for args in (("no-such-file.json",), ("samples",), (os.path.join("samples", "clean-logs.expected"),),
                     (), ("a.json", "b.json")):
            with self.subTest(args=args):
                result = cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertNotEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
