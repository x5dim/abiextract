import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from src.abiextract import main

ABI = [
    {'type': 'function', 'name': 'transfer', 'inputs': [{'name': 'to', 'type': 'address'}, {'name': 'amount', 'type': 'uint256'}]},
    {'type': 'function', 'name': 'balanceOf', 'inputs': [{'name': 'owner', 'type': 'address'}]},
    {'type': 'event', 'name': 'Transfer', 'inputs': [{'name': 'from', 'type': 'address'}, {'name': 'to', 'type': 'address'}, {'name': 'value', 'type': 'uint256'}]},
]


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'token.abi.json'
        self.path.write_text(json.dumps(ABI), encoding='utf-8')

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_selectors_only(self):
        code, out, _ = self.run_cli(str(self.path), '--selectors')
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith('0xa9059cbb'))

    def test_events_only(self):
        code, out, _ = self.run_cli(str(self.path), '--events')
        self.assertEqual(code, 0)
        self.assertIn('Transfer(address,address,uint256)', out)
        self.assertNotIn('balanceOf', out)

    def test_both_flags_print_everything(self):
        code, out, _ = self.run_cli(str(self.path), '--selectors', '--events')
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), 3)

    def test_json_mode(self):
        code, out, _ = self.run_cli(str(self.path), '--json')
        self.assertEqual(code, 0)
        records = json.loads(out)
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]['kind'], 'function')

    def test_missing_file_exits_two(self):
        missing = Path(self.tmp.name) / 'nope.json'
        code, _, err = self.run_cli(str(missing), '--selectors')
        self.assertEqual(code, 2)
        self.assertIn('nope.json', err)


if __name__ == '__main__':
    unittest.main()
