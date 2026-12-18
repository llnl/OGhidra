import pytest

from src.config import GhidraMCPConfig
from src.ghidra_client import GhidraMCPClient, PyGhidraClient

API_NAMES = ["malloc", "printf", "memcpy", "WinMain", "LoadLibraryW", "GetProcAddress", "FunctionA"]
ADDRESSES = ["0x401000", "0X401000", "00401000", "401000", "FUN_00401000"]


def _route_http(name):
    client = GhidraMCPClient(GhidraMCPConfig())
    calls = []
    client._http_get_lines = lambda endpoint, params: calls.append((endpoint, params)) or []
    client.get_function_xrefs(name)
    return calls[0]


@pytest.mark.parametrize("name", API_NAMES)
def test_http_symbol_names_query_function_xrefs(name):
    endpoint, params = _route_http(name)
    assert (endpoint, params["name"]) == ("function_xrefs", name)


@pytest.mark.parametrize("name", ADDRESSES)
def test_http_addresses_query_xrefs_to(name):
    endpoint, params = _route_http(name)
    assert endpoint == "xrefs_to"
    assert params["address"].lstrip("0") == "401000"


def _routes_to_address_pyghidra(name):
    client = PyGhidraClient.__new__(PyGhidraClient)  # skip __init__, which starts the JVM
    client.get_xrefs_to = lambda addr, offset=0, limit=100: ["xrefs_to"]

    def no_program():
        raise RuntimeError("name lookup")

    client._require_program = no_program
    return client.get_function_xrefs(name) == ["xrefs_to"]


@pytest.mark.parametrize("name", API_NAMES)
def test_pyghidra_symbol_names_are_looked_up_by_name(name):
    assert not _routes_to_address_pyghidra(name)


@pytest.mark.parametrize("name", ADDRESSES)
def test_pyghidra_addresses_query_xrefs_to(name):
    assert _routes_to_address_pyghidra(name)
