# wildapricot_api

A small [Wild Apricot](https://gethelp.wildapricot.com/en/articles/182-using-wildapricot-s-api)
API client used by MakeICT tools (event-creator and others), adapted from Wild Apricot's
`WaApi.py` sample.

## Use

As a git submodule (how event-creator consumes it), the repository root is the package:

```python
from .wildapricot_api import WaApiClient
```

Or install it:

```sh
pip install "wildapricot-api @ git+https://github.com/jvishnefske/wildapricot_api"
```

```python
import os
from wildapricot_api import WaApiClient

api = WaApiClient()
api.authenticate_with_apikey(os.environ["WA_API_KEY"])  # never hard-code keys
events = api.get_upcoming_events()
```

* Only `https://api.wildapricot.org` and `https://oauth.wildapricot.org` are ever opened; any
  other scheme or host raises `ValueError`.
* HTTP errors raise `urllib.error.HTTPError` from `execute_request`; the convenience methods
  (`get_event_by_id`, ...) log the error and return `False`, as before.
* Bodies that are not JSON raise `WaApiError` (a `ValueError`).
* Every request has a timeout (default 30 s, `WaApiClient(timeout=...)`).
* PEP 8 method names (`get_contact_by_email`); the original CamelCase names
  (`GetContactByEmail`) remain as aliases.
* The single sign-on page host defaults to `makeict.wildapricot.org`; pass
  `WaApiClient(site_host="yourclub.wildapricot.org")` for another site.

## Development

```sh
python3.12 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt
pip install --no-deps --no-build-isolation .
ruff check . && ruff format --check . && bandit -q -r __init__.py tests fuzz
python -m pytest -q
```

Locks are generated with
`uv pip compile --generate-hashes --python-version 3.12 requirements-dev.in -o requirements-dev.txt`
(same for `requirements-fuzz.in`).

## Fuzzing

`fuzz/` holds [atheris](https://github.com/google/atheris) targets for the code that parses
untrusted input:

| target | what it checks |
| --- | --- |
| `parse_response` | arbitrary response bytes: only `WaApiError` may escape; unwrapping keeps the value |
| `wa_date` | timestamps: only `ValueError`; format/parse round trip keeps the instant |
| `request_url` | URLs: only https on Wild Apricot hosts is accepted; relative paths never leave the API host |

```sh
pip install --require-hashes -r requirements-fuzz.txt && pip install --no-deps --no-build-isolation .
python fuzz/fuzz_wa_date.py fuzz/corpus/wa_date -max_total_time=60
```

CI (`.github/workflows/fuzz.yml`) runs each target for 60 s on every push and pull request and
for 10 minutes daily, keeping the corpus in the Actions cache.
