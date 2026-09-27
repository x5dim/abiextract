# abiextract

Dump function selectors and event topics from a contract ABI file.
Hashing is a pure-Python keccak-256, so the CLI runs on a bare
interpreter and the values match what the chain computes.

python -m src.abiextract token.abi.json --selectors

0xa9059cbb  transfer(address,uint256)
0x70a08231  balanceOf(address)

--events prints the 32-byte topics, --json emits records, and
--index selectors.db keeps a sqlite copy alongside your backups.
