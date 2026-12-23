"""Fuzz parse_response_body: arbitrary bytes from the network."""

import json
import sys

import atheris

with atheris.instrument_imports():
    import wildapricot_api as wa


def test_one_input(data: bytes) -> None:
    try:
        result = wa.parse_response_body(data)
    except wa.WaApiError:
        return
    # Oracle: anything accepted is valid JSON that re-encodes, and a
    # single-key object is unwrapped to exactly that key's value.
    decoded = json.loads(data.decode("utf-8"))
    if isinstance(decoded, dict) and len(decoded) == 1:
        expected = next(iter(decoded.values()))
    else:
        expected = decoded
    if json.dumps(result, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise AssertionError("unwrapping changed the decoded value")


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
