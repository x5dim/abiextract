# abiextract

Dump function selectors and event topics from a contract ABI file.
Hashing runs in pure Python, so the CLI works on a bare interpreter.

python -m src.abiextract token.abi.json --selectors
