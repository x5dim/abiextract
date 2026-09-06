"""Extract function selectors and event topics from contract ABI JSON."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

_MASK = (1 << 64) - 1
_ROTC = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
_PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]


def _rotl(value, shift):
    return ((value << shift) | (value >> (64 - shift))) & _MASK


def _permute(state):
    for rc in _RC:
        col = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        delta = [col[(x - 1) % 5] ^ _rotl(col[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= delta[x]
        carry = state[1]
        for i in range(24):
            lane = _PILN[i]
            carry, state[lane] = state[lane], _rotl(carry, _ROTC[i])
        for y in range(0, 25, 5):
            row = state[y:y + 5]
            for x in range(5):
                state[y + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
        state[0] ^= rc
    return state


def keccak256(payload):
    rate = 136
    buf = bytearray(payload)
    buf.append(0x01)
    while len(buf) % rate:
        buf.append(0)
    buf[-1] ^= 0x80
    state = [0] * 25
    for offset in range(0, len(buf), rate):
        block = buf[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], 'little')
        _permute(state)
    return b''.join(state[i].to_bytes(8, 'little') for i in range(4))


def canonical_type(param):
    kind = param.get('type', '')
    if kind.startswith('tuple'):
        inner = ','.join(canonical_type(part) for part in param.get('components', []))
        return '(' + inner + ')' + kind[len('tuple'):]
    return kind


def signature(entry):
    parts = ','.join(canonical_type(param) for param in entry.get('inputs', []))
    return f"{entry.get('name', '')}({parts})"


def selector(sig):
    return '0x' + keccak256(sig.encode('utf-8'))[:4].hex()


def topic(sig):
    return '0x' + keccak256(sig.encode('utf-8')).hex()


def load_abi(path):
    try:
        raw = path.read_text(encoding='utf-8')
    except OSError as exc:
        raise OSError(f'{path}: {exc.strerror}') from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f'{path}: invalid json ({exc.msg})') from exc
    if isinstance(data, dict):
        data = data.get('abi')
    if not isinstance(data, list):
        raise ValueError(f'{path}: expected an abi array')
    for item in data:
        if not isinstance(item, dict):
            raise ValueError(f'{path}: abi entries must be objects')
    return data


def collect(abi):
    entries = []
    seen = set()
    for item in abi:
        kind = item.get('type')
        if kind not in ('function', 'event'):
            continue
        sig = signature(item)
        key = (kind, sig)
        if key in seen:
            continue
        seen.add(key)
        entries.append({
            'kind': kind,
            'name': item.get('name', ''),
            'signature': sig,
            'value': selector(sig) if kind == 'function' else topic(sig),
        })
    return entries


def render(entries, mode):
    wanted = {'selectors': 'function', 'events': 'event', 'all': None}[mode]
    lines = []
    for entry in entries:
        if wanted is not None and entry['kind'] != wanted:
            continue
        lines.append(f"{entry['value']}  {entry['signature']}")
    return lines


def write_index(path, entries):
    conn = sqlite3.connect(path)
    try:
        with conn:
            conn.execute(
                'create table if not exists entries ('
                'kind text not null, name text not null, signature text not null, '
                'value text not null, primary key (kind, signature))'
            )
            conn.executemany(
                'insert or replace into entries values (?, ?, ?, ?)',
                [(e['kind'], e['name'], e['signature'], e['value']) for e in entries],
            )
    finally:
        conn.close()


def build_parser():
    parser = argparse.ArgumentParser(prog='abiextract', description=__doc__)
    parser.add_argument('abi', type=Path, help='path to the ABI json file')
    parser.add_argument('--selectors', action='store_true', help='print 4-byte function selectors')
    parser.add_argument('--events', action='store_true', help='print 32-byte event topics')
    parser.add_argument('--json', action='store_true', dest='as_json', help='emit records as json')
    parser.add_argument('--index', type=Path, help='mirror the records into a sqlite file')
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        abi = load_abi(args.abi)
    except (OSError, ValueError) as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 2
    entries = collect(abi)
    if args.index:
        write_index(args.index, entries)
    if args.as_json:
        print(json.dumps(entries, indent=2))
        return 0
    if args.selectors and args.events:
        mode = 'all'
    elif args.events:
        mode = 'events'
    else:
        mode = 'selectors'
    for line in render(entries, mode):
        print(line)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
