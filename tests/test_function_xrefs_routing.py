import unittest

from src.ghidra_client import GhidraMCPClient, PyGhidraClient

SYMBOL_NAMES = [
    "malloc",
    "printf",
    "memcpy",
    "WinMain",
    "LoadLibraryW",
    "GetProcAddress",
    "FunctionA",
    "FUN_1000",
    "fun_deadbeef",
    "thunk_FUN_00401000",
    "LAB_00401000",
    "std::foo",
]
ADDRESSES = {
    "0x00401000": "00401000",
    "0X401000": "401000",
    "00401000": "00401000",
    "401000": "401000",
    "FUN_00401000": "00401000",
    "140001000": "140001000",
    "0x140001000": "140001000",
    "FUN_140001000": "140001000",
    " 0x00401000 ": "00401000",
}


def _http_request(name: str) -> tuple[str, dict]:
    client = GhidraMCPClient.__new__(GhidraMCPClient)  # skip __init__, which probes localhost ports
    calls = []
    client._http_get_lines = lambda endpoint, params: calls.append((endpoint, params)) or []
    client.get_function_xrefs(name)
    return calls[0]


def _pyghidra_route(name: str) -> tuple[str, str]:
    """Return which branch get_function_xrefs took: ("address", addr) or ("name", "")."""
    client = PyGhidraClient.__new__(PyGhidraClient)  # skip __init__, which starts the JVM
    taken = []
    client.get_xrefs_to = lambda addr, offset=0, limit=100: taken.append(("address", addr)) or []

    def name_lookup():
        taken.append(("name", ""))
        raise RuntimeError("stop after routing")

    client._require_program = name_lookup
    client.get_function_xrefs(name)
    return taken[0]


class FunctionXrefsRoutingTests(unittest.TestCase):
    def test_http_symbol_names_query_function_xrefs(self):
        for name in SYMBOL_NAMES:
            with self.subTest(name=name):
                endpoint, params = _http_request(name)
                self.assertEqual(endpoint, "function_xrefs")
                self.assertEqual(params["name"], name)

    def test_http_addresses_query_xrefs_to(self):
        for name, address in ADDRESSES.items():
            with self.subTest(name=name):
                endpoint, params = _http_request(name)
                self.assertEqual(endpoint, "xrefs_to")
                self.assertEqual(params["address"], address)

    def test_pyghidra_symbol_names_are_looked_up_by_name(self):
        for name in SYMBOL_NAMES:
            with self.subTest(name=name):
                self.assertEqual(_pyghidra_route(name), ("name", ""))

    def test_pyghidra_addresses_query_xrefs_to(self):
        for name, address in ADDRESSES.items():
            with self.subTest(name=name):
                self.assertEqual(_pyghidra_route(name), ("address", address))


if __name__ == "__main__":
    unittest.main()
