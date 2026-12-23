"""Fuzz parse_wa_date / format_wa_date: timestamps from API responses."""

import datetime
import sys

import atheris

with atheris.instrument_imports():
    import wildapricot_api as wa


def test_one_input(data: bytes) -> None:
    text = data[:64].decode("utf-8", errors="replace")
    try:
        parsed = wa.parse_wa_date(text)
    except ValueError:
        return
    # Oracle: formatting then re-parsing gives the same instant.
    try:
        formatted = wa.format_wa_date(parsed)
    except ValueError:
        # Documented: the UTC equivalent is outside datetime's year range.
        if parsed.tzinfo is None:
            raise
        return
    reparsed = wa.parse_wa_date(formatted)
    if parsed.tzinfo is None:
        same = reparsed == parsed.replace(microsecond=0)
    else:
        same = reparsed == parsed.astimezone(datetime.UTC).replace(tzinfo=None, microsecond=0)
    if not same:
        raise AssertionError(f"round trip changed {text!r}: {formatted!r}")


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
