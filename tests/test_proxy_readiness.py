import unittest

from pq_evm_scan import proxy, readiness
from pq_evm_scan.bytecode import BytecodeAnalysis
from pq_evm_scan.report import table
from pq_evm_scan.rpc import Rpc, RpcError
from pq_evm_scan.source import scan_sources

A = "0x" + "aa" * 20
IMPL = "0x" + "bb" * 20
ADMIN = "0x" + "cc" * 20


def word(addr):
    return "0x" + "0" * 24 + addr[2:]


class FakeRpc:
    block = "latest"

    def __init__(self, storage=None, calls=None):
        self.s = storage or {}
        self.c = calls or {}

    def storage(self, addr, slot):
        return int(self.s.get((addr, slot), "0x0"), 16)

    def eth_call(self, to, data):
        return self.c.get((to, data))


def an(delegatecalls=0, size=100, selectors=()):
    return BytecodeAnalysis(size, "", [], delegatecalls, 0, 0, False, selectors_pushed=list(selectors))


class ProxyDetection(unittest.TestCase):
    def test_eip1967_with_admin(self):
        r = FakeRpc({(A, proxy.SLOTS["eip1967.implementation"]): word(IMPL),
                     (A, proxy.ADMIN_SLOTS["eip1967.admin"]): word(ADMIN)})
        p = proxy.detect(r, A, an(1))
        self.assertEqual((p.kind, p.implementations, p.admin), ("eip1967", [IMPL], ADMIN))
        self.assertTrue(p.upgradeable)

    def test_eip1967_without_admin_is_frozen(self):
        r = FakeRpc({(A, proxy.SLOTS["eip1967.implementation"]): word(IMPL)})
        p = proxy.detect(r, A, an(1))
        self.assertFalse(p.upgradeable)

    def test_zos_legacy_slot(self):
        r = FakeRpc({(A, proxy.SLOTS["zos.implementation"]): word(IMPL),
                     (A, proxy.ADMIN_SLOTS["zos.admin"]): word(ADMIN)})
        p = proxy.detect(r, A, an(1))
        self.assertEqual(p.kind, "zos")
        self.assertTrue(p.upgradeable)

    def test_safe_proxy(self):
        r = FakeRpc(calls={(A, proxy.SEL_MASTERCOPY): word(IMPL)})
        p = proxy.detect(r, A, an(1, 171))
        self.assertEqual((p.kind, p.implementations), ("safe", [IMPL]))

    def test_diamond(self):
        enc = "0x" + f"{32:064x}" + f"{2:064x}" + word(IMPL)[2:] + word(ADMIN)[2:]
        r = FakeRpc(calls={(A, proxy.SEL_FACET_ADDRESSES): enc, (A, "0x8da5cb5b"): word(ADMIN)})
        p = proxy.detect(r, A, an(1, 5000))
        self.assertEqual(p.kind, "diamond")
        self.assertEqual(p.implementations, [IMPL, ADMIN])
        self.assertTrue(p.upgradeable)

    def test_plain_contract(self):
        p = proxy.detect(FakeRpc(), A, an())
        self.assertEqual(p.kind, "none")
        self.assertFalse(p.upgradeable)

    def test_uups_with_owner(self):
        r = FakeRpc(calls={(A, "0x8da5cb5b"): word(ADMIN)})
        p = proxy.detect(r, A, an(selectors=[proxy.UUPS_SELECTOR]))
        self.assertTrue(p.uups and p.upgradeable)


class Readiness(unittest.TestCase):
    def test_labels(self):
        self.assertEqual(readiness.label({"secp256k1"}, True, False, False), "UPGRADEABLE")
        self.assertEqual(readiness.label({"bn254"}, False, True, False), "REPOINTABLE")
        self.assertEqual(readiness.label({"bn254"}, False, False, False), "IMMUTABLE")
        self.assertEqual(readiness.label({"aa"}, False, False, True), "HOOK")
        self.assertEqual(readiness.label({"hash"}, False, False, False), "NO-PQ-DEPENDENCY")

    def test_recommendations_cover_families(self):
        recs = readiness.recommendations({"secp256k1", "bn254", "hash"})
        self.assertEqual(len(recs), 2)
        self.assertTrue(any("FIPS 204" in r for r in recs))

    def test_categories(self):
        self.assertEqual(readiness.app_category({"bn254"}, set(), set()), "zk-verifier")
        self.assertEqual(readiness.app_category({"secp256k1"}, {"Safe multisig execution (owner signatures)"}, set()),
                         "multisig")
        self.assertEqual(readiness.app_category(set(), set(), set()), "other")


class SourcePatterns(unittest.TestCase):
    def test_patterns_and_skips(self):
        src = {
            "src/Wallet.sol": "// ecrecover( in a comment\nfunction f(){ address a = ECDSA.recover(h, sig); }"
                              "function isValidSignature(bytes32 h, bytes calldata s) external {}",
            "test/Wallet.t.sol": "ecrecover(h,v,r,s);",
        }
        ids = {h["pattern"] for h in scan_sources(src)}
        self.assertEqual(ids, {"ECDSA.recover", "ERC-1271"})


class ReadOnlyRpc(unittest.TestCase):
    def test_write_methods_refused(self):
        r = Rpc("http://127.0.0.1:1")
        for m in ("eth_sendRawTransaction", "eth_sendTransaction", "eth_sign", "personal_sign"):
            with self.assertRaises(RpcError):
                r.call(m, [])


class Report(unittest.TestCase):
    def test_table_renders(self):
        md = table([{"address": A, "label": "X", "app_category": "multisig", "families": ["secp256k1"],
                     "proxy": {"kind": "none"}, "readiness": "IMMUTABLE",
                     "dependencies": [{"address": IMPL, "families": ["bn254"], "proxy": {"kind": "none"},
                                       "readiness": "REPOINTABLE"}]}])
        self.assertIn("ECDSA k1", md)
        self.assertIn("↳", md)


if __name__ == "__main__":
    unittest.main()


class KzgSourcePattern(unittest.TestCase):
    def test_definition_alone_is_not_a_use(self):
        defs = {"src/C.sol": "address constant POINT_EVALUATION_PRECOMPILE_ADDR = address(0x0A);"}
        self.assertEqual(scan_sources(defs), [])
        use = {"src/C.sol": defs["src/C.sol"] + "(bool ok,) = POINT_EVALUATION_PRECOMPILE_ADDR.staticcall(x);"}
        self.assertEqual([h["pattern"] for h in scan_sources(use)], ["KZG point evaluation"])


class ParentLink(unittest.TestCase):
    def test_storage_verifier_propagates_to_parent(self):
        from pq_evm_scan.cli import link_parents
        parent = {"address": A, "families": [], "app_category": "other", "proxy": {"upgradeable": True},
                  "readiness": "NO-PQ-DEPENDENCY"}
        child = {"address": IMPL, "families": ["bn254"], "parent": {"address": A}}
        link_parents([parent, child])
        self.assertEqual(parent["readiness"], "UPGRADEABLE")
        self.assertEqual(parent["app_category"], "rollup")
        self.assertEqual(parent["dependency_families"], ["bn254"])
