import glob
import json
import os
import unittest

from pq_evm_scan.bytecode import analyze_bytecode

ROOT = os.path.join(os.path.dirname(__file__), "..", "fixtures")

EXPECTED = {
    "EcrecoverUser": {"ECRECOVER"},
    "MalleabilityCheckedEcdsa": {"ECRECOVER"},
    "HashUser": {"SHA256", "RIPEMD160"},
    "Bn254VerifierLike": {"BN254_ADD", "BN254_MUL", "BN254_PAIRING"},
    "KzgUser": {"KZG_POINT_EVAL"},
    "Bls12381User": {"BLS12_G1ADD", "BLS12_G1MSM", "BLS12_G2ADD", "BLS12_G2MSM", "BLS12_PAIRING",
                     "BLS12_MAP_FP_TO_G1", "BLS12_MAP_FP2_TO_G2"},
    "P256User": {"P256VERIFY"},
    "IndirectPrecompile": {"BN254_MUL", "BN254_PAIRING"},
    "Erc1271Wallet": {"ECRECOVER"},
    "NoCrypto": set(),
}


def load(profile, name):
    with open(os.path.join(ROOT, profile, "Fixtures.sol", name + ".json")) as f:
        return json.load(f)["deployedBytecode"]["object"]


class FixtureBytecode(unittest.TestCase):
    def test_fixture_artifacts_present(self):
        for profile in ("out", "out-viair"):
            found = {os.path.basename(p)[:-5] for p in glob.glob(os.path.join(ROOT, profile, "Fixtures.sol", "*.json"))}
            self.assertTrue(set(EXPECTED) <= found, profile)

    def test_precompiles_exact_legacy_and_viair(self):
        for profile in ("out", "out-viair"):
            for name, want in EXPECTED.items():
                with self.subTest(profile=profile, contract=name):
                    a = analyze_bytecode(load(profile, name))
                    got = {e.precompile for e in a.evidence if e.kind == "precompile-call"}
                    self.assertEqual(got, want)
                    self.assertEqual(a.unresolved_call_sites, 0)

    def test_curve_constants(self):
        a = analyze_bytecode(load("out", "MalleabilityCheckedEcdsa"))
        self.assertTrue(any("low-s" in e.detail for e in a.evidence if e.kind == "curve-constant"))
        a = analyze_bytecode(load("out", "Bn254VerifierLike"))
        self.assertTrue(any("BN254 scalar-field" in e.detail for e in a.evidence))

    def test_erc1271_selector(self):
        a = analyze_bytecode(load("out", "Erc1271Wallet"))
        self.assertTrue(any(e.kind == "selector" and "1626ba7e" in e.detail for e in a.evidence))

    def test_migration_classes(self):
        a = analyze_bytecode(load("out", "HashUser"))
        self.assertEqual({e.pq_class for e in a.evidence}, {"SYMMETRIC"})
        a = analyze_bytecode(load("out", "P256User"))
        self.assertEqual({e.pq_class for e in a.evidence}, {"PQ-MIGRATE"})

    def test_minimal_proxy_and_7702(self):
        target = "bebebebebebebebebebebebebebebebebebebebe"
        eip1167 = "363d3d373d3d3d363d73" + target + "5af43d82803e903d91602b57fd5bf3"
        a = analyze_bytecode(eip1167)
        self.assertEqual(a.minimal_proxy_target, "0x" + target)
        a = analyze_bytecode("0xef0100" + target)
        self.assertEqual(a.eip7702_delegate, "0x" + target)

    def test_address_constants(self):
        # PUSH20 <addr> POP STOP
        addr = "11" * 20
        a = analyze_bytecode("73" + addr + "5000")
        self.assertEqual(a.address_constants, ["0x" + addr])
