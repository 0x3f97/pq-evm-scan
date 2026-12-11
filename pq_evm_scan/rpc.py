"""Tiny read-only JSON-RPC client (stdlib only). Only eth_getCode, eth_getStorageAt,
eth_call, eth_getTransactionCount and eth_chainId are ever issued."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

ALLOWED = {"eth_getCode", "eth_getStorageAt", "eth_call", "eth_getTransactionCount",
           "eth_chainId", "eth_blockNumber"}


class RpcError(RuntimeError):
    pass


class Rpc:
    def __init__(self, urls: str | list[str], block: str = "latest", timeout: float = 20.0):
        self.urls = [urls] if isinstance(urls, str) else list(urls)
        self.block = block
        self.timeout = timeout
        self._id = 0
        self._cache: dict[str, object] = {}

    def _post(self, url: str, payload: dict):
        req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                     headers={"content-type": "application/json",
                                              "user-agent": "pq-evm-scan/0.1"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read())

    def call(self, method: str, params: list):
        if method not in ALLOWED:
            raise RpcError(f"method {method} not allowed (read-only client)")
        key = json.dumps([method, params])
        if key in self._cache:
            return self._cache[key]
        last = None
        for attempt in range(3):
            for url in self.urls:
                self._id += 1
                try:
                    out = self._post(url, {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params})
                except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as e:
                    last = e
                    continue
                if "error" in out:
                    last = RpcError(str(out["error"]))
                    # execution reverts are deterministic; do not retry other endpoints
                    if method == "eth_call":
                        raise last
                    continue
                self._cache[key] = out["result"]
                return out["result"]
            time.sleep(0.5 * (attempt + 1))
        raise RpcError(f"{method} failed on all endpoints: {last}")

    def chain_id(self) -> int:
        return int(self.call("eth_chainId", []), 16)

    def block_number(self) -> int:
        return int(self.call("eth_blockNumber", []), 16)

    def code(self, addr: str) -> str:
        return self.call("eth_getCode", [addr, self.block])

    def storage(self, addr: str, slot: str) -> int:
        return int(self.call("eth_getStorageAt", [addr, slot, self.block]), 16)

    def nonce(self, addr: str) -> int:
        return int(self.call("eth_getTransactionCount", [addr, self.block]), 16)

    def eth_call(self, to: str, data: str) -> str | None:
        try:
            return self.call("eth_call", [{"to": to, "data": data}, self.block])
        except RpcError:
            return None
