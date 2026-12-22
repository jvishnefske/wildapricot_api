"""Wild Apricot API client.

Adapted from https://github.com/WildApricot/ApiSamples/blob/master/python/WaApi.py

The client talks HTTPS to the Wild Apricot API hosts only. HTTP errors are
raised as :class:`urllib.error.HTTPError` (callers inspect ``err.code``),
network failures as :class:`urllib.error.URLError`, and response bodies that
are not valid JSON as :class:`WaApiError` (a :class:`ValueError`).

Method names follow PEP 8; the original CamelCase names remain available as
aliases so existing callers keep working.
"""

from __future__ import annotations

import base64
import datetime
import json
import logging
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

__all__ = [
    "ContactNotFoundError",
    "WaApiClient",
    "WaApiError",
    "format_wa_date",
    "odata_quote",
    "parse_response_body",
    "parse_wa_date",
]

logger = logging.getLogger(__name__)

API_HOST = "api.wildapricot.org"
AUTH_HOST = "oauth.wildapricot.org"
ALLOWED_HOSTS = frozenset({API_HOST, AUTH_HOST})
DEFAULT_SITE_HOST = "makeict.wildapricot.org"
DEFAULT_TIMEOUT = 30.0
WA_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S"
WA_DATE_FORMAT_TZ = "%Y-%m-%dT%H:%M:%S%z"
FORM_CONTENT_TYPE = "application/x-www-form-urlencoded"
JSON_CONTENT_TYPE = "application/json"
TOKEN_REFRESH_MARGIN = datetime.timedelta(seconds=100)
OBTAIN_REFRESH = "true"
CONTACT_FILTER_PREFIX = "Contacts/?$async=false&$filter="


class WaApiError(ValueError):
    """Raised when the API returns a body that is not usable JSON."""


class ContactNotFoundError(LookupError):
    """Raised when a contact lookup matches nothing."""


def parse_response_body(body: bytes) -> Any:
    """Decode a JSON response body.

    A JSON object with exactly one key is unwrapped to that key's value, as
    the Wild Apricot API wraps many collections that way (for example
    ``{"Contacts": [...]}``).

    Raises :class:`WaApiError` when the body is not UTF-8 JSON.
    """
    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise WaApiError(f"response is not valid JSON: {err}") from err
    except RecursionError as err:
        raise WaApiError("response JSON is nested too deeply") from err
    if isinstance(decoded, dict) and len(decoded) == 1:
        return next(iter(decoded.values()))
    return decoded


def parse_wa_date(wa_date: str) -> datetime.datetime:
    """Parse a Wild Apricot timestamp such as ``2019-03-01T18:00:00-06:00``.

    The UTC offset is optional; without one a naive datetime is returned.
    Raises :class:`ValueError` for anything else.
    """
    if not isinstance(wa_date, str):
        raise ValueError(f"expected a string, got {type(wa_date).__name__}")
    try:
        return datetime.datetime.strptime(wa_date, WA_DATE_FORMAT_TZ)
    except ValueError:
        return datetime.datetime.strptime(wa_date, WA_DATE_FORMAT)


def format_wa_date(py_date: datetime.date | datetime.datetime) -> str:
    """Format a date or datetime for the API; aware datetimes go to UTC.

    Raises :class:`ValueError` when the UTC time falls outside the years
    datetime can represent (for example 0001-01-01T00:00:00+01:00).
    """
    if isinstance(py_date, datetime.datetime) and py_date.tzinfo is not None:
        try:
            py_date = py_date.astimezone(datetime.UTC)
        except OverflowError as err:
            raise ValueError(f"{py_date.isoformat()} is out of range in UTC") from err
    if isinstance(py_date, datetime.datetime):
        # isoformat() always zero-pads the year; strftime("%Y") does not on
        # glibc for years below 1000, which produced unparseable timestamps.
        return py_date.replace(tzinfo=None, microsecond=0).isoformat(timespec="seconds")
    return f"{py_date.isoformat()}T00:00:00"


def odata_quote(value: object) -> str:
    """Percent-encode a value for use inside an OData ``$filter`` query."""
    return urllib.parse.quote(str(value), safe="@")


def split_https_url(url: str) -> tuple[str, str]:
    """Split ``url`` into (host, path+query) after checking it is safe to open.

    Only ``https`` URLs on the Wild Apricot API hosts are accepted, without
    user info or an explicit port. Raises :class:`ValueError` otherwise.
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise ValueError(f"refusing non-https URL scheme: {parts.scheme!r}")
    if parts.netloc not in ALLOWED_HOSTS:
        raise ValueError(f"refusing request to host {parts.netloc!r}")
    query = f"?{parts.query}" if parts.query else ""
    return parts.netloc, f"{parts.path}{query}"


def verified_tls_context() -> ssl.SSLContext:
    """A TLS context that verifies the server certificate and host name.

    The defaults of :func:`ssl.create_default_context` already do this; the
    settings are spelled out so a change of default can never weaken them.
    """
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _require_verified(context: ssl.SSLContext) -> ssl.SSLContext:
    """Return ``context`` if it verifies certificates and host names, else raise."""
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise ValueError("refusing a TLS context that does not verify the server certificate")
    return context


def _build_opener(context: ssl.SSLContext | None = None) -> urllib.request.OpenerDirector:
    """An opener that can only speak verified HTTPS (no file:, ftp:, data: or http:).

    ``context`` defaults to :func:`verified_tls_context`; a context that skips
    certificate or host name verification is refused with :class:`ValueError`.
    """
    tls = _require_verified(context if context is not None else verified_tls_context())
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.HTTPSHandler(context=tls),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.UnknownHandler(),
    ):
        opener.add_handler(handler)
    return opener


def _basic_auth(user: str, secret: str) -> str:
    token = base64.standard_b64encode(f"{user}:{secret}".encode()).decode()
    return f"Basic {token}"


class WaApiClient:
    """Wild Apricot API client."""

    auth_endpoint = f"https://{AUTH_HOST}/auth/token"
    base_api_endpoint = f"https://{API_HOST}"
    base_public_api_endpoint = f"https://{API_HOST}/publicview"

    def __init__(
        self,
        client_id: str | None = None,
        client_secret: str | None = None,
        *,
        site_host: str = DEFAULT_SITE_HOST,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.site_host = site_host
        self.timeout = timeout
        self.api_endpoint = self.base_api_endpoint
        self.public_api_endpoint = self.base_public_api_endpoint
        self._token: dict[str, Any] | None = None
        self._opener = _build_opener()

    # ------------------------------------------------------------------
    # HTTP plumbing
    # ------------------------------------------------------------------
    def _open(
        self,
        url: str,
        *,
        data: bytes | None = None,
        method: str = "GET",
        headers: dict[str, str] | None = None,
    ) -> Any:
        host, path = split_https_url(url)
        request = urllib.request.Request(
            f"https://{host}{path}", data=data, method=method, headers=headers or {}
        )
        with self._opener.open(request, timeout=self.timeout) as response:
            return parse_response_body(response.read())

    def _token_request(self, data: dict[str, str], user: str, secret: str) -> Any:
        return self._open(
            self.auth_endpoint,
            data=urllib.parse.urlencode(data).encode(),
            method="POST",
            headers={
                "Content-Type": FORM_CONTENT_TYPE,
                "Authorization": _basic_auth(user, secret),
            },
        )

    def _store_token(self, token: Any) -> None:
        if not isinstance(token, dict) or "access_token" not in token:
            raise WaApiError("token response has no access_token")
        token["retrieved_at"] = datetime.datetime.now()
        self._token = token

    def _require_client_credentials(self) -> tuple[str, str]:
        if not self.client_id or not self.client_secret:
            raise ValueError("client_id and client_secret are required")
        return self.client_id, self.client_secret

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------
    def authenticate_with_apikey(self, api_key: str | None, scope: str | None = None) -> None:
        """Authenticate with an account API key.

        api_key -- secret API key from account settings; ``None`` re-uses the
                   key from the previous call (used for token refresh).
        scope -- optional scope; defaults to ``auto``.
        """
        if api_key:
            self.client_id = "APIKEY"
            self.client_secret = api_key
        if not self.client_secret:
            raise ValueError("an API key is required")
        data = {
            "grant_type": "client_credentials",
            "scope": scope or "auto",
            "obtain_refresh_token": OBTAIN_REFRESH,
        }
        self._store_token(self._token_request(data, "APIKEY", self.client_secret))
        self.set_endpoint_to_default_account()

    def authenticate_with_contact_credentials(
        self, username: str, password: str, scope: str | None = None
    ) -> None:
        """Authenticate as a contact (typically email + password)."""
        user, secret = self._require_client_credentials()
        data = {
            "grant_type": "password",
            "username": username,
            "password": password,
            "scope": scope or "auto",
        }
        self._store_token(self._token_request(data, user, secret))
        self.set_endpoint_to_default_account()

    def authenticate_with_oauth_code(self, code: str, redirect_uri: str) -> None:
        """Authenticate with the code returned by Wild Apricot single sign-on.

        redirect_uri must match the URL used in the initial login request.
        """
        user, secret = self._require_client_credentials()
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": user,
            "redirect_uri": redirect_uri,
            "scope": "contacts_me",
        }
        self._store_token(self._token_request(data, user, secret))
        self.set_endpoint_to_default_account()

    def authenticate_contact(self, username: str, password: str, scope: str | None = None) -> bool:
        """Return True if the contact credentials are valid, False if rejected."""
        user, secret = self._require_client_credentials()
        data = {
            "grant_type": "password",
            "username": username,
            "password": password,
            "scope": scope or "auto",
        }
        try:
            self._token_request(data, user, secret)
        except urllib.error.HTTPError as err:
            if err.code in (400, 401):
                return False
            raise
        return True

    def set_endpoint_to_default_account(self) -> None:
        """Point relative requests at the first account the token can see."""
        self.api_endpoint = self.base_api_endpoint
        self.public_api_endpoint = self.base_public_api_endpoint
        try:
            accounts = self.execute_request("/v2.1/Accounts")
        except urllib.error.HTTPError:
            accounts = self.execute_request("/v1/Accounts", public=True)
        if not isinstance(accounts, list) or not accounts or not isinstance(accounts[0], dict):
            raise WaApiError("account list response is empty or malformed")
        try:
            account_id = int(accounts[0]["Id"])
        except (KeyError, TypeError, ValueError) as err:
            raise WaApiError("account list response has no usable Id") from err
        self.api_endpoint = f"{self.base_api_endpoint}/v2.1/Accounts/{account_id}/"
        self.public_api_endpoint = f"{self.base_public_api_endpoint}/v1/Accounts/{account_id}/"

    def oauth_url(self, redirect_uri: str, state: str = "") -> str:
        """URL of the Wild Apricot single sign-on page for this site.

        Pass an unguessable ``state`` and check it on the redirect to stop
        login CSRF.
        """
        query = urllib.parse.urlencode(
            {
                "client_id": self.client_id or "",
                "redirect_uri": redirect_uri,
                "scope": "contacts_me",
                "state": state,
            }
        )
        return f"https://{self.site_host}/sys/login/OAuthLogin?{query}"

    def connect_api(
        self,
        api_key: str | None = None,
        username: str | None = None,
        password: str | None = None,
    ) -> bool:
        """Authenticate with an API key or contact credentials; False on failure."""
        try:
            if api_key:
                self.authenticate_with_apikey(api_key)
            else:
                self.authenticate_with_contact_credentials(username or "", password or "")
        except urllib.error.HTTPError as err:
            logger.exception("Wild Apricot refused authentication: HTTP %s", err.code)
        except urllib.error.URLError as err:
            logger.exception("Could not reach Wild Apricot: %s", err.reason)
        else:
            return True
        return False

    # ------------------------------------------------------------------
    # Requests
    # ------------------------------------------------------------------
    def _resolve_url(self, api_url: str, public: bool) -> str:
        try:
            scheme = urllib.parse.urlsplit(api_url).scheme
        except ValueError as exc:  # e.g. an unbalanced "[" or "]" in the authority
            raise ValueError(f"invalid request URL {api_url!r}") from exc
        if scheme:
            url = api_url  # absolute; split_https_url() refuses anything but https
        else:
            base = self.public_api_endpoint if public else self.api_endpoint
            url = base.rstrip("/") + "/" + api_url.lstrip("/")
        if "?" not in url and not url.endswith("/"):
            url += "/"
        return url

    def execute_request(
        self,
        api_url: str,
        api_request_object: Any = None,
        method: str | None = None,
        public: bool = False,
    ) -> Any:
        """Perform an API request and return the decoded JSON result.

        api_url -- absolute (https, Wild Apricot host) or account-relative URL
        api_request_object -- any JSON-serialisable object to send
        method -- HTTP method; default GET without a body, POST with one
        """
        if self._token is None:
            raise RuntimeError(
                "Access token is not obtained. Call authenticate_with_apikey "
                "or authenticate_with_contact_credentials first."
            )
        url = self._resolve_url(api_url, public)
        if method is None:
            method = "GET" if api_request_object is None else "POST"
        data = None
        if api_request_object is not None:
            data = json.dumps(api_request_object).encode()
        logger.debug("Wild Apricot %s %s", method, url)
        return self._open(
            url,
            data=data,
            method=method,
            headers={
                "Content-Type": JSON_CONTENT_TYPE,
                "Accept": JSON_CONTENT_TYPE,
                "Authorization": f"Bearer {self._get_access_token()}",
            },
        )

    def _get_access_token(self) -> str:
        token = self._token
        if token is None:
            raise RuntimeError("Access token is not obtained.")
        lifetime = datetime.timedelta(seconds=float(token.get("expires_in", 0)))
        if datetime.datetime.now() > token["retrieved_at"] + lifetime - TOKEN_REFRESH_MARGIN:
            self.authenticate_with_apikey(None)
            token = self._token or token
        return str(token["access_token"])

    def _refresh_auth_token(self) -> None:
        user, secret = self._require_client_credentials()
        token = self._token or {}
        data = {"grant_type": "refresh_token", "scope": "auto"}
        if token.get("refresh_token"):
            data["refresh_token"] = token["refresh_token"]
        self._store_token(self._token_request(data, user, secret))

    @staticmethod
    def _parse_response(http_response: Any) -> Any:
        """Backwards-compatible wrapper around :func:`parse_response_body`."""
        return parse_response_body(http_response.read())

    def _make_api_request(
        self, request_string: str, api_request_object: Any = None, method: str | None = None
    ) -> Any:
        """Like execute_request, but logs HTTP/network errors and returns False."""
        try:
            return self.execute_request(request_string, api_request_object, method)
        except urllib.error.HTTPError as err:
            logger.exception(
                "Wild Apricot request failed: HTTP %s for %s", err.code, request_string
            )
        except urllib.error.URLError as err:
            logger.exception("Could not reach Wild Apricot: %s", err.reason)
        return False

    def _make_rpc_request(self, request_string: str, rpc_request_object: Any = None) -> Any:
        return self._make_api_request(request_string, rpc_request_object, "POST")

    @staticmethod
    def wa_date_to_datetime(wa_date: str) -> datetime.datetime:
        return parse_wa_date(wa_date)

    @staticmethod
    def datetime_to_wa_date(py_date: datetime.date | datetime.datetime) -> str:
        return format_wa_date(py_date)

    # ------------------------------------------------------------------
    # Remote procedure calls
    # ------------------------------------------------------------------
    def approve_membership_application(self, user_id: int) -> Any:
        """Never worked upstream (it posted to an empty URL); not implemented."""
        raise NotImplementedError(f"approving membership of contact {user_id} is not supported")

    # ------------------------------------------------------------------
    # Contacts
    # ------------------------------------------------------------------
    def get_me(self) -> Any:
        return self._make_api_request("contacts/me")

    def get_all_contact_ids(self) -> Any:
        return self._make_api_request("Contacts/?$async=false&idsOnly")

    def get_all_contacts(self) -> Any:
        return self._make_api_request("Contacts?$async=false")

    def get_filtered_contacts(self, odata_filter: str) -> Any:
        """odata_filter is passed through as written (already URL-encoded)."""
        return self._make_api_request(f"Contacts?$async=false&$filter={odata_filter}")

    def get_member_groups(self) -> Any:
        return self._make_api_request("MemberGroups")

    def get_contact_by_id(self, contact_id: int) -> Any:
        return self._make_api_request(f"Contacts/{int(contact_id)}")

    def get_contact_by_email(self, contact_email: str) -> Any:
        contacts = self._make_api_request(
            CONTACT_FILTER_PREFIX + odata_quote(f"email eq {contact_email}")
        )
        if not contacts:
            raise ContactNotFoundError("no contact found for that email address")
        return contacts[0]

    def get_contact_by_name_and_dob(
        self, first_name: str, last_name: str, dob: datetime.date
    ) -> Any:
        expr = (
            f"firstname eq {first_name} AND lastname eq {last_name} "
            f"AND DOB eq '{format_wa_date(dob)}'"
        )
        return self._make_api_request(CONTACT_FILTER_PREFIX + odata_quote(expr))

    def get_contact_by_name(self, first_name: str, last_name: str | None = None) -> Any:
        expr = f"'First name' eq '{first_name}'"
        if last_name:
            expr += f" AND 'Last name' eq '{last_name}'"
        return self._make_api_request(CONTACT_FILTER_PREFIX + odata_quote(expr))

    def get_contact_by_dob(self, dob: datetime.date) -> Any:
        expr = f"DOB le '{format_wa_date(dob)}'"
        return self._make_api_request(CONTACT_FILTER_PREFIX + odata_quote(expr))

    def update_contact(self, contact_id: int, data: Any) -> Any:
        return self._make_api_request(f"Contacts/{int(contact_id)}", data, method="PUT")

    def get_contact_field(self, contact_id: int, field_name: str) -> Any:
        contact = self.get_contact_by_id(contact_id)
        for field in contact["FieldValues"]:
            if field["FieldName"] == field_name:
                return field["Value"]
        raise KeyError(field_name)

    def update_contact_field(self, contact_id: int, field_name: str, value: Any) -> Any:
        data = {
            "Id": contact_id,
            "FieldValues": [{"FieldName": field_name, "Value": value}],
        }
        return self.update_contact(contact_id, data)

    def set_contact_membership(self, contact_id: int, level_id: int) -> Any:
        contact = self.get_contact_by_id(contact_id)
        contact["MembershipEnabled"] = True
        contact["MembershipLevel"] = {"Id": level_id}
        contact["Status"] = "Active"
        return self.update_contact(contact_id, contact)

    def set_member_groups(self, contact_id: int, group_ids: list[int], append: bool = True) -> Any:
        data = self.get_contact_by_id(contact_id)
        for field in data["FieldValues"]:
            if field.get("SystemCode") == "Groups":
                if not append:
                    field["Value"].clear()
                field["Value"].extend({"Id": group_id} for group_id in group_ids)
        return self.update_contact(contact_id, data)

    def set_archived(self, contact_id: int) -> None:
        """Not implemented upstream; kept so callers do not break."""
        logger.warning("set_archived(%s) is not implemented", contact_id)

    def get_contact_fields(self) -> Any:
        return self._make_api_request("ContactFields")

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------
    def get_event_by_id(self, event_id: int | str) -> Any:
        return self._make_api_request(f"Events/{int(event_id)}")

    def get_filtered_events(self, odata_filter: str) -> Any:
        """odata_filter is passed through as written (already URL-encoded)."""
        return self._make_api_request(f"Events?$filter={odata_filter}")

    def get_events_by_date(self, start_date: str, end_date: str | None = None) -> Any:
        if end_date:
            expr = f"StartDate gt {start_date} AND StartDate lt {end_date}"
        else:
            expr = f"StartDate eq {start_date}"
        return self._make_api_request("Events/?$filter=" + odata_quote(expr))

    def delete_event(self, event_id: int | str) -> Any:
        return self._make_api_request(f"Events/{int(event_id)}", method="DELETE")

    def get_registration_types_by_event_id(self, event_id: int | str) -> Any:
        return self.get_event_by_id(event_id)

    def get_upcoming_events(self, include_details: bool = False) -> Any:
        url = "Events?$filter=IsUpcoming+eq+true%20AND%20RegistrationEnabled+eq+true"
        if include_details:
            url += "&includeEventDetails=true"
        return self._make_api_request(url)

    def get_past_events(self) -> Any:
        return self.get_filtered_events("IsUpcoming+eq+false")

    def set_event_access_control(
        self,
        event_id: int | str,
        *,
        restricted: bool = False,
        any_level: bool = True,
        any_group: bool = True,
        group_ids: list[int] | None = None,
        level_ids: list[int] | None = None,
    ) -> Any:
        event = self.get_event_by_id(event_id)
        access = event["Details"]["AccessControl"]
        if restricted:
            event["AccessLevel"] = "Restricted"
            access["AccessLevel"] = "Restricted"
            access["AvailableForAnyLevel"] = any_level
            access["AvailableForAnyGroup"] = any_group
            access["AvailableForGroups"] = [{"Id": gid} for gid in group_ids or []]
            access["AvailableForLevels"] = [{"Id": lid} for lid in level_ids or []]
        else:
            event["AccessLevel"] = ""
            access["AccessLevel"] = ""
            access["AvailableForAnyLevel"] = True
            access["AvailableForAnyGroup"] = True
            access["AvailableForGroups"] = []
            access["AvailableForLevels"] = []
        return self._make_api_request(f"Events/{int(event_id)}", event, method="PUT")

    # ------------------------------------------------------------------
    # Event registrations
    # ------------------------------------------------------------------
    def get_registration_by_id(self, registration_id: int) -> Any:
        return self._make_api_request(f"EventRegistrations?$filter=ID+in+[{int(registration_id)}]")

    def get_registrants_by_event_id(
        self, event_id: int | str, checked_in: bool | None = None
    ) -> Any:
        registrants = self._make_api_request(f"EventRegistrations?eventID={int(event_id)}")
        if checked_in is None or not registrants:
            return registrants
        return [r for r in registrants if bool(r.get("IsCheckedIn")) is checked_in]

    def get_registration_by_contact_id(self, contact_id: int) -> Any:
        return self._make_api_request(f"EventRegistrations?contactId={int(contact_id)}")

    @staticmethod
    def check_pending_payment(registration: dict[str, Any]) -> bool:
        return any(
            field.get("FieldName") == "StorageBinNumber" and field.get("Value") == "PendingPayment"
            for field in registration.get("RegistrationFields", [])
        )

    def mark_pending_payment(self, registration_id: int, registration: dict[str, Any]) -> Any:
        for field in registration.get("RegistrationFields", []):
            if field.get("FieldName") == "StorageBinNumber":
                field["Value"] = "PendingPayment"
        return self._make_api_request(
            f"EventRegistrations/{int(registration_id)}", registration, method="PUT"
        )

    def delete_registration(self, registration_id: int) -> bool:
        response = self._make_api_request(
            f"EventRegistrations/{int(registration_id)}", method="DELETE"
        )
        return response is not False

    # ------------------------------------------------------------------
    # Invoices
    # ------------------------------------------------------------------
    def get_invoice_by_id(self, invoice_id: int | str) -> Any:
        return self._make_api_request(f"Invoices/{int(invoice_id)}")

    def get_invoices_by_date(self, start_date: str, end_date: str) -> Any:
        query = urllib.parse.urlencode(
            {"StartDate": start_date, "EndDate": end_date, "Void": "True"}
        )
        return self._make_api_request(f"Invoices?{query}")

    def create_invoice(
        self,
        contact_id: int,
        items: dict[str, Any],
        creator_id: int | None = None,
        created_date: str | None = None,
    ) -> Any:
        data = {
            "OrderDetails": [items],
            "Contact": {"Id": contact_id},
            "CreatedDate": created_date or format_wa_date(datetime.datetime.now()),
            "CreatedBy": {"Id": creator_id},
        }
        return self._make_api_request("Invoices", data, method="POST")

    @staticmethod
    def format_invoice_item(value: float, notes: str, taxes: Any = None) -> dict[str, Any]:
        return {"Value": value, "Taxes": taxes, "Notes": notes}

    # ------------------------------------------------------------------
    # Payments and tenders
    # ------------------------------------------------------------------
    def create_payment(
        self,
        contact_id: int,
        amount: float,
        tender: str | int,
        invoice_id: int | None = None,
        comment: str | None = None,
    ) -> Any:
        if isinstance(tender, bool) or not isinstance(tender, (str, int)):
            raise TypeError("tender must be a tender name or id")
        if isinstance(tender, str):
            found = self.get_tender_by_name(tender)
            if found is None:
                raise LookupError(f"unknown tender {tender!r}")
            tender_id = found["Id"]
        else:
            tender_id = tender
        data: dict[str, Any] = {
            "Value": amount,
            "Contact": {"Id": contact_id},
            "Tender": {"Id": tender_id},
            "Comment": comment or "API Generated Payment",
        }
        if invoice_id:
            data["invoices"] = [{"Id": invoice_id}]
        return self._make_api_request("Payments/", data, method="POST")

    def get_tenders(self) -> Any:
        return self._make_api_request("Tenders")

    def get_tender_by_name(self, name: str) -> dict[str, Any] | None:
        for tender in self.get_tenders() or []:
            if tender.get("Name") == name:
                return tender
        return None

    # ------------------------------------------------------------------
    # Logs
    # ------------------------------------------------------------------
    def get_log_items(self, start_date: str = "2017-12-05", end_date: str = "2017-12-07") -> Any:
        query = urllib.parse.urlencode({"StartDate": start_date, "EndDate": end_date})
        return self._make_api_request(f"AuditLogItems/?{query}")

    # ------------------------------------------------------------------
    # MakeICT specific
    # ------------------------------------------------------------------
    AUTHORIZATION_GROUPS = {
        "Woodshop": 416232,
        "Metalshop": 416231,
        "Forge": 420386,
        "LaserCutter": 416230,
        "Mig welding": 420387,
        "Tig welding": 420388,
        "Stick welding": 420389,
        "Manual mill": 420390,
        "Plasma": 420391,
        "Metal lathes": 420392,
        "CNC Plasma": 420393,
        "Intro Tormach": 420394,
        "Full Tormach": 420395,
    }

    def set_authorizations(
        self, contact_id: int, auth_list: list[str], date_list: list[str]
    ) -> Any:
        if len(auth_list) != len(date_list):
            raise ValueError("auth_list and date_list lengths don't match")
        unknown = [auth for auth in auth_list if auth not in self.AUTHORIZATION_GROUPS]
        if unknown:
            raise KeyError(", ".join(unknown))
        groups = [self.AUTHORIZATION_GROUPS[auth] for auth in auth_list]
        pairs = zip(auth_list, date_list, strict=True)
        auth_text = "".join(f"{auth}\t{date}\n" for auth, date in pairs)
        self.set_member_groups(contact_id, groups)
        auths = (self.get_authorizations(contact_id) or "").strip()
        if auths:
            auth_text = "\n" + auth_text
        return self.update_contact_field(contact_id, "authorizations", auths + auth_text)

    def get_authorizations(self, contact_id: int) -> Any:
        return self.get_contact_field(contact_id, "authorizations")

    # ------------------------------------------------------------------
    # Backwards-compatible CamelCase names
    # ------------------------------------------------------------------
    def __getattr__(self, name: str) -> Any:
        """Resolve the original CamelCase method names to their PEP 8 names."""
        target = _LEGACY_NAMES.get(name)
        if target is None:
            raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")
        return getattr(self, target)

    def __dir__(self) -> list[str]:
        return sorted({*super().__dir__(), *_LEGACY_NAMES})


# Original CamelCase name -> PEP 8 method name, kept so existing callers work.
_LEGACY_NAMES: dict[str, str] = {
    "OauthURL": "oauth_url",
    "ConnectAPI": "connect_api",
    "WADateToDateTime": "wa_date_to_datetime",
    "DateTimeToWADate": "datetime_to_wa_date",
    "ApproveMembershipApplication": "approve_membership_application",
    "GetMe": "get_me",
    "GetAllContactIDs": "get_all_contact_ids",
    "GetAllContacts": "get_all_contacts",
    "GetFilteredContacts": "get_filtered_contacts",
    "GetMemberGroups": "get_member_groups",
    "GetContactById": "get_contact_by_id",
    "GetContactByEmail": "get_contact_by_email",
    "GetContactByNameAndDOB": "get_contact_by_name_and_dob",
    "GetContactByName": "get_contact_by_name",
    "GetContactByDOB": "get_contact_by_dob",
    "UpdateContact": "update_contact",
    "GetContactField": "get_contact_field",
    "UpdateContactField": "update_contact_field",
    "SetContactMembership": "set_contact_membership",
    "SetMemberGroups": "set_member_groups",
    "SetArchived": "set_archived",
    "GetContactFields": "get_contact_fields",
    "GetEventByID": "get_event_by_id",
    "GetFilteredEvents": "get_filtered_events",
    "GetEventsByDate": "get_events_by_date",
    "DeleteEvent": "delete_event",
    "GetRegistrationTypesByEventID": "get_registration_types_by_event_id",
    "GetUpcomingEvents": "get_upcoming_events",
    "GetPastEvents": "get_past_events",
    "SetEventAccessControl": "set_event_access_control",
    "GetRegistrationByID": "get_registration_by_id",
    "GetRegistrantsByEventID": "get_registrants_by_event_id",
    "GetRegistrationByContactID": "get_registration_by_contact_id",
    "GetRegistrationsByContact": "get_registration_by_contact_id",
    "CheckPendingPayment": "check_pending_payment",
    "MarkPendingPayment": "mark_pending_payment",
    "DeleteRegistration": "delete_registration",
    "GetInvoiceByID": "get_invoice_by_id",
    "GetInvoicesByDate": "get_invoices_by_date",
    "CreateInvoice": "create_invoice",
    "FormatInvoiceItem": "format_invoice_item",
    "CreatePayment": "create_payment",
    "GetTenders": "get_tenders",
    "GetTenderByName": "get_tender_by_name",
    "GetLogItems": "get_log_items",
    "SetAuthorizations": "set_authorizations",
    "GetAuthorizations": "get_authorizations",
}
