import asyncio
import hashlib
import os
import sys
from typing import Any

try:
    import aiohttp
    import aiosqlite
    import base58
    import rlp
    from eth_keys import keys
    from web3 import Web3
except ImportError as exc:
    print(f"Missing dependency: {exc}")
    print("Install prerequisites with: pip install aiohttp aiosqlite base58 rlp eth-keys web3")
    sys.exit(1)

ETH_RPC_URL = os.getenv("ETH_RPC_URL", "https://eth-mainnet.g.alchemy.com/v2/YOUR_ALCHEMY_KEY")
BTC_RPC_URL = os.getenv("BTC_RPC_URL", "http://127.0.0.1:8332/")
BTC_RPC_USER = os.getenv("BTC_RPC_USER", "")
BTC_RPC_PASSWORD = os.getenv("BTC_RPC_PASSWORD", "")
ETH_START_BLOCK = int(os.getenv("ETH_START_BLOCK", "18000000"))
ETH_BLOCK_COUNT = int(os.getenv("ETH_BLOCK_COUNT", "5"))
BTC_START_BLOCK = int(os.getenv("BTC_START_BLOCK", "800000"))
BTC_BLOCK_COUNT = int(os.getenv("BTC_BLOCK_COUNT", "5"))
MAX_CONCURRENT_REQUESTS = int(os.getenv("MAX_CONCURRENT_REQUESTS", "5"))
DB_FILE = os.getenv("DB_FILE", "blockchain_harvest.db")
REQUEST_TIMEOUT_SECONDS = float(os.getenv("REQUEST_TIMEOUT_SECONDS", "30"))


def _hex_int(value: str) -> int:
    return int(value, 16)


def public_key_to_eth_address(pub_key_hex: str) -> str:
    try:
        cleaned = pub_key_hex.removeprefix("0x")
        if len(cleaned) == 130 and cleaned.startswith("04"):
            cleaned = cleaned[2:]
        if len(cleaned) != 128:
            return "Unknown"
        return Web3.to_checksum_address(Web3.keccak(bytes.fromhex(cleaned))[-20:].hex())
    except (ValueError, TypeError):
        return "Unknown"


def public_key_to_btc_legacy_address(pub_key_hex: str) -> str:
    try:
        pub_key = bytes.fromhex(pub_key_hex)
        hash160 = hashlib.new("ripemd160", hashlib.sha256(pub_key).digest()).digest()
        return base58.b58encode_check(b"\x00" + hash160).decode("ascii")
    except (ValueError, TypeError):
        return "Unknown"


async def init_db() -> None:
    async with aiosqlite.connect(DB_FILE) as db:
        await db.execute("""CREATE TABLE IF NOT EXISTS public_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network TEXT NOT NULL,
            block_number INTEGER NOT NULL,
            tx_hash TEXT NOT NULL,
            public_key TEXT NOT NULL,
            derived_address TEXT NOT NULL,
            harvested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(network, public_key) ON CONFLICT IGNORE
        )""")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_network ON public_keys (network)")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_pubkey ON public_keys (public_key)")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_address ON public_keys (derived_address)")
        await db.commit()


def _rlp_int(value: int) -> bytes:
    return b"" if value == 0 else value.to_bytes((value.bit_length() + 7) // 8, "big")


def recover_eth_public_key(tx: dict[str, Any]) -> str | None:
    """Recover a public key from a legacy (type-0) Ethereum transaction.

    Typed transactions are intentionally skipped because their signing payloads differ.
    """
    try:
        if tx.get("type") not in (None, "0x0"):
            return None
        v = _hex_int(tx["v"])
        r = _hex_int(tx["r"])
        s = _hex_int(tx["s"])
        if not (0 < r < 2**256 and 0 < s < 2**256):
            return None
        if v in (27, 28):
            recovery_id = v - 27
            signing_fields = [tx["nonce"], tx["gasPrice"], tx["gas"], tx.get("to") or "0x", tx["value"], tx.get("input", "0x")]
        elif v >= 35:
            recovery_id = (v - 35) % 2
            chain_id = (v - 35) // 2
            signing_fields = [tx["nonce"], tx["gasPrice"], tx["gas"], tx.get("to") or "0x", tx["value"], tx.get("input", "0x"), hex(chain_id), "0x0", "0x0"]
        else:
            return None
        encoded = []
        for index, field in enumerate(signing_fields):
            if index in (3, 5) or (len(signing_fields) == 9 and index >= 6):
                encoded.append(bytes.fromhex(field.removeprefix("0x")) if field not in ("0x", "") else b"")
            else:
                encoded.append(_rlp_int(_hex_int(field)))
        signing_hash = Web3.keccak(rlp.encode(encoded))
        signature = keys.Signature(vrs=(recovery_id, r, s))
        return signature.recover_public_key_from_msg_hash(signing_hash).to_hex()
    except (KeyError, ValueError, TypeError, OverflowError):
        return None


async def process_eth(session: aiohttp.ClientSession, sem: asyncio.Semaphore, db_queue: asyncio.Queue) -> None:
    timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT_SECONDS)
    for block_num in range(ETH_START_BLOCK, ETH_START_BLOCK + ETH_BLOCK_COUNT):
        payload = {"jsonrpc": "2.0", "method": "eth_getBlockByNumber", "params": [hex(block_num), True], "id": block_num}
        async with sem:
            try:
                async with session.post(ETH_RPC_URL, json=payload, timeout=timeout) as resp:
                    resp.raise_for_status()
                    body = await resp.json()
                if body.get("error"):
                    raise RuntimeError(f"Ethereum RPC error: {body['error']}")
                block_data = body.get("result")
                records = []
                for tx in (block_data or {}).get("transactions", []):
                    if all(tx.get(key) for key in ("v", "r", "s")):
                        pub_key = recover_eth_public_key(tx)
                        if pub_key:
                            records.append(("ETH", block_num, tx["hash"], pub_key, public_key_to_eth_address(pub_key)))
                if records:
                    await db_queue.put(records)
                print(f"[ETH] Processed block {block_num}")
            except (aiohttp.ClientError, asyncio.TimeoutError, RuntimeError) as exc:
                print(f"[ETH Error] Block {block_num}: {exc}")


def extract_btc_public_keys(tx: dict[str, Any]) -> list[str]:
    found_keys: set[str] = set()
    for vin in tx.get("vin", []):
        asm = vin.get("scriptSig", {}).get("asm", "")
        candidates = asm.split() + vin.get("txinwitness", [])
        for candidate in candidates:
            if (len(candidate) == 66 and candidate[:2] in {"02", "03"}) or (len(candidate) == 130 and candidate.startswith("04")):
                found_keys.add(candidate)
    return sorted(found_keys)


async def process_btc(session: aiohttp.ClientSession, sem: asyncio.Semaphore, db_queue: asyncio.Queue) -> None:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    auth = aiohttp.BasicAuth(BTC_RPC_USER, BTC_RPC_PASSWORD)
    timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT_SECONDS)
    for block_height in range(BTC_START_BLOCK, BTC_START_BLOCK + BTC_BLOCK_COUNT):
        async with sem:
            try:
                async with session.post(BTC_RPC_URL, json={"jsonrpc": "1.0", "id": "scan", "method": "getblockhash", "params": [block_height]}, headers=headers, auth=auth, timeout=timeout) as resp:
                    resp.raise_for_status()
                    body = await resp.json()
                if body.get("error"):
                    raise RuntimeError(f"getblockhash RPC error: {body['error']}")
                block_hash = body.get("result")
                if not block_hash:
                    raise RuntimeError("getblockhash returned no block hash")
                async with session.post(BTC_RPC_URL, json={"jsonrpc": "1.0", "id": "scan", "method": "getblock", "params": [block_hash, 2]}, headers=headers, auth=auth, timeout=timeout) as resp:
                    resp.raise_for_status()
                    body = await resp.json()
                if body.get("error"):
                    raise RuntimeError(f"getblock RPC error: {body['error']}")
                records = []
                for tx in (body.get("result") or {}).get("tx", []):
                    for pub_key in extract_btc_public_keys(tx):
                        records.append(("BTC", block_height, tx["txid"], pub_key, public_key_to_btc_legacy_address(pub_key)))
                if records:
                    await db_queue.put(records)
                print(f"[BTC] Processed block {block_height}")
            except (aiohttp.ClientError, asyncio.TimeoutError, RuntimeError) as exc:
                print(f"[BTC Error] Block {block_height}: {exc}")


async def db_writer(db_queue: asyncio.Queue) -> None:
    async with aiosqlite.connect(DB_FILE) as db:
        await db.execute("PRAGMA synchronous = OFF")
        await db.execute("PRAGMA journal_mode = WAL")
        while True:
            records = await db_queue.get()
            try:
                if records is None:
                    return
                await db.executemany("INSERT OR IGNORE INTO public_keys (network, block_number, tx_hash, public_key, derived_address) VALUES (?, ?, ?, ?, ?)", records)
                await db.commit()
            except aiosqlite.Error as exc:
                print(f"[DB Error] Transaction batch write failed: {exc}")
            finally:
                db_queue.task_done()


async def run_scanners(include_eth: bool, include_btc: bool) -> None:
    await init_db()
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
    db_queue: asyncio.Queue = asyncio.Queue()
    writer_task = asyncio.create_task(db_writer(db_queue))
    tasks = []
    async with aiohttp.ClientSession() as session:
        print("Starting blockchain scanner pipeline...")
        if include_eth:
            tasks.append(process_eth(session, semaphore, db_queue))
        if include_btc:
            tasks.append(process_btc(session, semaphore, db_queue))
        await asyncio.gather(*tasks)
    await db_queue.join()
    await db_queue.put(None)
    await writer_task
    print(f"Database pipeline execution finished. Data saved to: {DB_FILE}")


if __name__ == "__main__":
    asyncio.run(run_scanners(True, True))
