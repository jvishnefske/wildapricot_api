"""Pure helpers: response decoding, dates, URL checks."""

from __future__ import annotations

import datetime
import unittest
import urllib.parse
import zoneinfo

import wildapricot_api as wa

# Schemes the client must never open, even for an allowed host.
INSECURE_SCHEMES = ("http", "ftp", "ws")


class ParseResponseBodyTest(unittest.TestCase):
    def test_single_key_object_is_unwrapped(self) -> None:
        self.assertEqual(wa.parse_response_body(b'{"Contacts": [1, 2]}'), [1, 2])

    def test_multi_key_object_is_kept(self) -> None:
        body = b'{"a": 1, "b": 2}'
        self.assertEqual(wa.parse_response_body(body), {"a": 1, "b": 2})

    def test_list_and_scalars(self) -> None:
        self.assertEqual(wa.parse_response_body(b"[1]"), [1])
        self.assertEqual(wa.parse_response_body(b"7"), 7)
        self.assertIsNone(wa.parse_response_body(b"null"))
        self.assertEqual(wa.parse_response_body(b"{}"), {})

    def test_invalid_json_raises_wa_api_error(self) -> None:
        for body in (b"", b"{", b"\xff\xfe", b"<html>", b"[1,]"):
            with self.subTest(body=body), self.assertRaises(wa.WaApiError):
                wa.parse_response_body(body)

    def test_deep_nesting_raises_wa_api_error(self) -> None:
        with self.assertRaises(wa.WaApiError):
            wa.parse_response_body(b"[" * 100_000 + b"]" * 100_000)

    def test_wa_api_error_is_value_error(self) -> None:
        self.assertTrue(issubclass(wa.WaApiError, ValueError))

    def test_legacy_parse_response_reads_object(self) -> None:
        class Resp:
            def read(self) -> bytes:
                return b'{"Id": 5}'

        self.assertEqual(wa.WaApiClient._parse_response(Resp()), 5)


class WaDateTest(unittest.TestCase):
    def test_parse_with_offset(self) -> None:
        parsed = wa.parse_wa_date("2019-03-01T18:00:00-06:00")
        self.assertEqual(parsed.utcoffset(), datetime.timedelta(hours=-6))
        self.assertEqual(parsed.hour, 18)

    def test_parse_with_compact_offset_and_z(self) -> None:
        self.assertEqual(wa.parse_wa_date("2019-03-01T18:00:00-0600").hour, 18)
        utc = wa.parse_wa_date("2019-03-01T18:00:00Z")
        self.assertEqual(utc.utcoffset(), datetime.timedelta(0))

    def test_parse_naive(self) -> None:
        self.assertEqual(
            wa.parse_wa_date("2019-03-01T18:00:00"), datetime.datetime(2019, 3, 1, 18, 0, 0)
        )

    def test_parse_rejects_garbage(self) -> None:
        bad = ("", "2019-03-01", "tomorrow", "2019-13-01T00:00:00", "2019-03-01T18:00:00+99:00")
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                wa.parse_wa_date(value)

    def test_parse_rejects_non_string(self) -> None:
        with self.assertRaises(ValueError):
            wa.parse_wa_date(20190301)

    def test_format_naive_and_date(self) -> None:
        self.assertEqual(
            wa.format_wa_date(datetime.datetime(2020, 1, 2, 3, 4, 5)), "2020-01-02T03:04:05"
        )
        self.assertEqual(wa.format_wa_date(datetime.date(2020, 1, 2)), "2020-01-02T00:00:00")

    def test_format_aware_converts_to_utc(self) -> None:
        chicago = zoneinfo.ZoneInfo("America/Chicago")
        local = datetime.datetime(2020, 7, 1, 18, 0, tzinfo=chicago)
        self.assertEqual(wa.format_wa_date(local), "2020-07-01T23:00:00")

    def test_format_out_of_range_in_utc_raises_value_error(self) -> None:
        # Found by fuzz/fuzz_wa_date.py: astimezone() overflowed past year 1/9999.
        for text in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"):
            parsed = wa.parse_wa_date(text)
            with self.subTest(text=text), self.assertRaises(ValueError):
                wa.format_wa_date(parsed)

    def test_format_zero_pads_small_years(self) -> None:
        # Found by fuzz/fuzz_wa_date.py: strftime("%Y") gave "1-01-01T04:00:00".
        self.assertEqual(
            wa.format_wa_date(wa.parse_wa_date("0001-01-01T00:00:00-04:00")), "0001-01-01T04:00:00"
        )
        self.assertEqual(wa.format_wa_date(datetime.date(999, 2, 3)), "0999-02-03T00:00:00")
        self.assertEqual(
            wa.format_wa_date(datetime.datetime(5, 6, 7, 8, 9, 10, 11)), "0005-06-07T08:09:10"
        )

    def test_round_trip(self) -> None:
        text = "2021-11-30T23:59:59"
        self.assertEqual(wa.format_wa_date(wa.parse_wa_date(text)), text)

    def test_legacy_names(self) -> None:
        api = wa.WaApiClient()
        self.assertEqual(api.DateTimeToWADate(datetime.date(2020, 1, 2)), "2020-01-02T00:00:00")
        self.assertEqual(api.WADateToDateTime("2020-01-02T00:00:00").year, 2020)


class UrlSafetyTest(unittest.TestCase):
    def test_accepts_api_hosts(self) -> None:
        self.assertEqual(
            wa.split_https_url("https://api.wildapricot.org/v2.1/Accounts/?x=1"),
            ("api.wildapricot.org", "/v2.1/Accounts/?x=1"),
        )
        self.assertEqual(
            wa.split_https_url("https://oauth.wildapricot.org/auth/token"),
            ("oauth.wildapricot.org", "/auth/token"),
        )

    def test_rejects_other_schemes_and_hosts(self) -> None:
        insecure = [
            urllib.parse.urlunsplit((scheme, "api.wildapricot.org", "/v2.1/", "", ""))
            for scheme in INSECURE_SCHEMES
        ]
        bad = (
            *insecure,
            "file:///etc/passwd",
            "https://evil.example/v2.1/",
            "https://user:pw@api.wildapricot.org/",
            "https://api.wildapricot.org:8443/",
            "https://api.wildapricot.org.evil.example/",
        )
        for url in bad:
            with self.subTest(url=url), self.assertRaises(ValueError):
                wa.split_https_url(url)

    def test_odata_quote(self) -> None:
        self.assertEqual(wa.odata_quote("email eq a+b@x.org"), "email%20eq%20a%2Bb@x.org")
        self.assertEqual(wa.odata_quote("x&$top=1"), "x%26%24top%3D1")


if __name__ == "__main__":
    unittest.main()
