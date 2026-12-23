"""Fuzz URL handling: requests must stay https on Wild Apricot hosts."""

import sys
import urllib.parse

import atheris

with atheris.instrument_imports():
    import wildapricot_api as wa

CLIENT = wa.WaApiClient()
CLIENT.api_endpoint = "https://api.wildapricot.org/v2.1/Accounts/1/"


def test_one_input(data: bytes) -> None:
    if not data:
        return
    flags = data[0]
    text = data[1:512].decode("utf-8", errors="replace")
    try:
        relative = not urllib.parse.urlsplit(text).scheme
    except ValueError:
        relative = None
    if relative is None:
        # Not a URL at all: the client must refuse it with ValueError too.
        try:
            CLIENT._resolve_url(text, public=bool(flags & 2))
        except ValueError:
            return
        raise AssertionError(f"unparseable URL {text!r} was accepted")
    if flags & 1 and relative:
        # Oracle: an account-relative path can never leave the API host.
        url = CLIENT._resolve_url(text, public=bool(flags & 2))
        host, path = wa.split_https_url(url)
        if host != wa.API_HOST:
            raise AssertionError(f"relative path {text!r} escaped to {host!r}")
    else:
        try:
            host, path = wa.split_https_url(text)
        except ValueError:
            return
    # Oracle: what we would open is https on an allowed host, and splitting
    # the rebuilt URL again gives the same answer.
    rebuilt = f"https://{host}{path}"
    if host not in wa.ALLOWED_HOSTS:
        raise AssertionError(f"accepted host {host!r}")
    if urllib.parse.urlsplit(rebuilt).hostname != host:
        raise AssertionError(f"rebuilt URL {rebuilt!r} changes host")
    if wa.split_https_url(rebuilt) != (host, path):
        raise AssertionError(f"split is not stable for {rebuilt!r}")


def main() -> None:
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
