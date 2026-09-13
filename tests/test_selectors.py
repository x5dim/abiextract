import unittest

from src.abiextract import canonical_type, collect, keccak256, selector, signature, topic

ERC20 = [
    {'type': 'function', 'name': 'transfer', 'inputs': [{'name': 'to', 'type': 'address'}, {'name': 'amount', 'type': 'uint256'}]},
    {'type': 'function', 'name': 'balanceOf', 'inputs': [{'name': 'owner', 'type': 'address'}], 'outputs': [{'name': '', 'type': 'uint256'}]},
    {'type': 'event', 'name': 'Transfer', 'inputs': [{'name': 'from', 'type': 'address', 'indexed': True}, {'name': 'to', 'type': 'address', 'indexed': True}, {'name': 'value', 'type': 'uint256', 'indexed': False}]},
]


class KeccakTest(unittest.TestCase):
    def test_empty_digest(self):
        self.assertEqual(
            keccak256(b'').hex(),
            'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
        )

    def test_transfer_selector(self):
        self.assertEqual(selector('transfer(address,uint256)'), '0xa9059cbb')

    def test_transfer_topic(self):
        self.assertEqual(
            topic('Transfer(address,address,uint256)'),
            '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        )


class SignatureTest(unittest.TestCase):
    def test_ignores_argument_names(self):
        entry = {'name': 'transfer', 'inputs': [{'name': 'recipient', 'type': 'address'}, {'name': 'value', 'type': 'uint256'}]}
        self.assertEqual(signature(entry), 'transfer(address,uint256)')

    def test_tuple_array_type(self):
        param = {'type': 'tuple[]', 'components': [{'type': 'address'}, {'type': 'uint256'}]}
        self.assertEqual(canonical_type(param), '(address,uint256)[]')


class CollectTest(unittest.TestCase):
    def test_keeps_order_and_kinds(self):
        entries = collect(ERC20)
        self.assertEqual([entry['kind'] for entry in entries], ['function', 'function', 'event'])

    def test_duplicates_collapse(self):
        entries = collect(ERC20 + ERC20)
        self.assertEqual(len(entries), 3)

    def test_constructor_is_skipped(self):
        entries = collect([{'type': 'constructor', 'inputs': []}])
        self.assertEqual(entries, [])
