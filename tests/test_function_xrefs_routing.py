import unittest

from src.config import GhidraMCPConfig
from src.ghidra_client import GhidraMCPClient, PyGhidraClient

API_NAMES = ["malloc", "printf", "memcpy", "WinMain", "LoadLibraryW", "GetProcAddress", "FunctionA"]
ADDRESSES = ["0x401000", "0X401000", "00401000", "401000", "FUN_00401000"]


def _http_request(name: str) -> tuple[str, dict]:
    client = GhidraMCPClient(GhidraMCPConfig())
    calls = []
    client._http_get_lines = lambda endpoint, params: calls.append((endpoint, params)) or []
    client.get_function_xrefs(name)
    return calls[0]


def _pyghidra_routes_to_address(name: str) -> bool:
    client = PyGhidraClient.__new__(PyGhidraClient)  # skip __init__, which starts the JVM
    client.get_xrefs_to = lambda addr, offset=0, limit=100: ["xrefs_to"]

    def no_program():
        raise RuntimeError("name lookup")

    client._require_program = no_program
    return client.get_function_xrefs(name) == ["xrefs_to"]


class FunctionXrefsRoutingTests(unittest.TestCase):
    def test_http_symbol_names_query_function_xrefs(self):
        for name in API_NAMES:
            with self.subTest(name=name):
                endpoint, params = _http_request(name)
                self.assertEqual((endpoint, params["name"]), ("function_xrefs", name))

    def test_http_addresses_query_xrefs_to(self):
        for name in ADDRESSES:
            with self.subTest(name=name):
                endpoint, params = _http_request(name)
                self.assertEqual(endpoint, "xrefs_to")
                self.assertEqual(params["address"].lstrip("0"), "401000")

    def test_pyghidra_symbol_names_are_looked_up_by_name(self):
        for name in API_NAMES:
            with self.subTest(name=name):
                self.assertFalse(_pyghidra_routes_to_address(name))

    def test_pyghidra_addresses_query_xrefs_to(self):
        for name in ADDRESSES:
            with self.subTest(name=name):
                self.assertTrue(_pyghidra_routes_to_address(name))


if __name__ == "__main__":
    unittest.main()
