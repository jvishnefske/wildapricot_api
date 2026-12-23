"""WaApiClient request building, authentication and error handling."""

from __future__ import annotations

import base64
import datetime
import secrets
import ssl
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

import wildapricot_api as wa

from support import ACCESS, ACCOUNTS, REFRESH, TOKEN, make_authed_client, make_client, new_token

API = "https://api.wildapricot.org/v2.1/Accounts/4242/"


class AuthenticationTest(unittest.TestCase):
    def test_apikey_flow_sets_account_endpoint(self) -> None:
        api, fake = make_client()
        fake.queue_json(dict(TOKEN))
        fake.queue_json(ACCOUNTS)
        api.authenticate_with_apikey("key-1")

        token_req, accounts_req = fake.requests
        self.assertEqual(token_req.url, "https://oauth.wildapricot.org/auth/token")
        self.assertEqual(token_req.method, "POST")
        expected = "Basic " + base64.standard_b64encode(b"APIKEY:key-1").decode()
        self.assertEqual(token_req.headers["authorization"], expected)
        self.assertEqual(token_req.headers["content-type"], wa.FORM_CONTENT_TYPE)
        form = urllib.parse.parse_qs((token_req.body or b"").decode())
        self.assertEqual(form["grant_type"], ["client_credentials"])
        self.assertEqual(form["scope"], ["auto"])
        self.assertEqual(token_req.timeout, wa.DEFAULT_TIMEOUT)

        self.assertEqual(accounts_req.url, "https://api.wildapricot.org/v2.1/Accounts/")
        self.assertEqual(accounts_req.headers["authorization"], f"Bearer {ACCESS}")
        self.assertEqual(api.api_endpoint, API)
        self.assertEqual(
            api.public_api_endpoint, "https://api.wildapricot.org/publicview/v1/Accounts/4242/"
        )

    def test_reauthentication_does_not_grow_endpoints(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json(dict(TOKEN))
        fake.queue_json(ACCOUNTS)
        api.authenticate_with_apikey(None)
        self.assertEqual(api.api_endpoint, API)
        self.assertEqual(
            api.public_api_endpoint, "https://api.wildapricot.org/publicview/v1/Accounts/4242/"
        )

    def test_accounts_falls_back_to_public_v1(self) -> None:
        api, fake = make_client()
        fake.queue_json(dict(TOKEN))
        fake.queue_http_error(403)
        fake.queue_json([{"Id": 7}])
        api.authenticate_with_apikey("key-1")
        self.assertEqual(
            fake.requests[2].url, "https://api.wildapricot.org/publicview/v1/Accounts/"
        )
        self.assertEqual(api.api_endpoint, "https://api.wildapricot.org/v2.1/Accounts/7/")

    def test_malformed_accounts_response(self) -> None:
        for accounts in ([], {"Id": 1, "x": 2}, [{"Name": "no id"}], [{"Id": "abc"}], ["x"]):
            api, fake = make_client()
            fake.queue_json(dict(TOKEN))
            fake.queue_json(accounts)
            with self.subTest(accounts=accounts), self.assertRaises(wa.WaApiError):
                api.authenticate_with_apikey("key-1")

    def test_token_response_without_access_token(self) -> None:
        api, fake = make_client()
        fake.queue_json({"error": "invalid_client", "x": 1})
        with self.assertRaises(wa.WaApiError):
            api.authenticate_with_apikey("key-1")

    def test_apikey_required(self) -> None:
        api = wa.WaApiClient()
        with self.assertRaises(ValueError):
            api.authenticate_with_apikey(None)

    def test_contact_credentials_flow(self) -> None:
        api, fake = make_client()
        fake.queue_json(dict(TOKEN))
        fake.queue_json(ACCOUNTS)
        api.authenticate_with_contact_credentials("member@example.org", "hunter-2")
        form = urllib.parse.parse_qs((fake.requests[0].body or b"").decode())
        self.assertEqual(form["grant_type"], ["password"])
        self.assertEqual(form["username"], ["member@example.org"])
        expected = "Basic " + base64.standard_b64encode(b"cid:csecret").decode()
        self.assertEqual(fake.requests[0].headers["authorization"], expected)

    def test_client_credentials_required(self) -> None:
        api = wa.WaApiClient()
        with self.assertRaises(ValueError):
            api.authenticate_with_oauth_code("code", "https://app/redirect")

    def test_oauth_code_flow(self) -> None:
        api, fake = make_client()
        fake.queue_json(dict(TOKEN))
        fake.queue_json(ACCOUNTS)
        api.authenticate_with_oauth_code("the-code", "https://app.example/oauth_redirect")
        form = urllib.parse.parse_qs((fake.requests[0].body or b"").decode())
        self.assertEqual(form["grant_type"], ["authorization_code"])
        self.assertEqual(form["code"], ["the-code"])
        self.assertEqual(form["client_id"], ["cid"])
        self.assertEqual(form["redirect_uri"], ["https://app.example/oauth_redirect"])

    def test_authenticate_contact_true_false_and_raise(self) -> None:
        api, fake = make_client()
        fake.queue_json(dict(TOKEN))
        self.assertTrue(api.authenticate_contact("a@example.org", "right-one"))
        fake.queue_http_error(400)
        self.assertFalse(api.authenticate_contact("a@example.org", "wrong-one"))
        fake.queue_http_error(500)
        with self.assertRaises(urllib.error.HTTPError):
            api.authenticate_contact("a@example.org", "any-one")

    def test_oauth_url(self) -> None:
        api = wa.WaApiClient("cid", site_host="club.wildapricot.org")
        url = api.OauthURL("https://app.example/cb?a=1&b=2")
        parts = urllib.parse.urlsplit(url)
        self.assertEqual(parts.netloc, "club.wildapricot.org")
        query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        self.assertEqual(query["redirect_uri"], ["https://app.example/cb?a=1&b=2"])
        self.assertEqual(query["client_id"], ["cid"])
        self.assertEqual(query["state"], [""])
        with_state = urllib.parse.urlsplit(api.oauth_url("https://app.example/cb", state="s1"))
        self.assertEqual(urllib.parse.parse_qs(with_state.query)["state"], ["s1"])

    def test_connect_api(self) -> None:
        api, fake = make_client()
        fake.queue_json(dict(TOKEN))
        fake.queue_json(ACCOUNTS)
        self.assertTrue(api.ConnectAPI(api_key="key-1"))
        fake.queue_http_error(401)
        wrong = secrets.token_urlsafe(8)
        self.assertFalse(api.ConnectAPI(username="u@example.org", password=wrong))
        fake.queue_exception(urllib.error.URLError("down"))
        self.assertFalse(api.ConnectAPI(api_key="key-1"))

    def test_refresh_auth_token(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json(new_token(60))
        api._refresh_auth_token()
        form = urllib.parse.parse_qs((fake.requests[0].body or b"").decode())
        self.assertEqual(form["grant_type"], ["refresh_token"])
        self.assertEqual(form["refresh_token"], [REFRESH])


class RequestTest(unittest.TestCase):
    def test_requires_token(self) -> None:
        api, _ = make_client()
        with self.assertRaises(RuntimeError):
            api.execute_request("Events")

    def test_relative_get_and_post(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"Events": [{"Id": 1}]})
        self.assertEqual(api.execute_request("Events"), [{"Id": 1}])
        fake.queue_json(99)
        self.assertEqual(api.execute_request("/Events", {"Name": "x <b>"}), 99)
        get, post = fake.requests
        self.assertEqual(get.url, API + "Events/")
        self.assertEqual(get.method, "GET")
        self.assertEqual(post.url, API + "Events/")
        self.assertEqual(post.method, "POST")
        self.assertEqual(post.json(), {"Name": "x <b>"})
        self.assertEqual(post.headers["content-type"], wa.JSON_CONTENT_TYPE)

    def test_query_urls_keep_no_trailing_slash(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json([])
        api.execute_request("Events?$filter=x")
        self.assertEqual(fake.requests[0].url, API + "Events?$filter=x")

    def test_absolute_urls_must_be_wild_apricot_https(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"a": 1, "b": 2})
        api.execute_request("https://api.wildapricot.org/v2.1/Accounts/4242/Contacts/5")
        self.assertEqual(fake.requests[0].url, API + "Contacts/5/")
        cleartext = urllib.parse.urlunsplit(("http", "api.wildapricot.org", "/x", "", ""))
        for url in (cleartext, "https://evil.example/x", "mailto:a@b.org"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                api.execute_request(url)

    def test_unparseable_url_is_refused_with_value_error(self) -> None:
        # Fuzz find: "//]?" made urlsplit raise before any host check.
        api, fake = make_authed_client()
        for url in ("//]?\ufffd\ufffd", "https://[::1/x", "//[bad]x/"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                api.execute_request(url)
        self.assertEqual(fake.requests, [])

    def test_relative_path_with_url_in_query_stays_relative(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json([])
        api.execute_request("Events?$filter=Url+eq+'x://y'")
        self.assertEqual(fake.requests[0].url, API + "Events?$filter=Url+eq+'x://y'")

    def test_expired_token_is_refreshed(self) -> None:
        api, fake = make_authed_client()
        stale = api._token or {}
        stale["retrieved_at"] = datetime.datetime.now() - datetime.timedelta(hours=2)
        fresh = new_token()
        fake.queue_json(fresh)
        fake.queue_json(ACCOUNTS)
        fake.queue_json([])
        api.execute_request("Events")
        self.assertEqual(
            fake.requests[-1].headers["authorization"], f"Bearer {fresh['access_token']}"
        )

    def test_http_errors_propagate_from_execute_request(self) -> None:
        api, fake = make_authed_client()
        fake.queue_http_error(400)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            api.execute_request("Events/1", {"x": 1}, method="PUT")
        self.assertEqual(ctx.exception.code, 400)

    def test_make_api_request_swallows_and_returns_false(self) -> None:
        api, fake = make_authed_client()
        fake.queue_http_error(404)
        self.assertFalse(api.GetEventByID(5))
        fake.queue_exception(urllib.error.URLError("offline"))
        self.assertFalse(api.GetEventByID(5))

    def test_invalid_json_response(self) -> None:
        api, fake = make_authed_client()
        fake.queue_raw(b"<html>Service Unavailable</html>")
        with self.assertRaises(wa.WaApiError):
            api.execute_request("Events")


class ContactsTest(unittest.TestCase):
    def test_get_contact_by_email_encodes_filter(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"Contacts": [{"Id": 3}]})
        self.assertEqual(api.GetContactByEmail("a+b@example.org"), {"Id": 3})
        url = fake.requests[0].url
        self.assertTrue(url.startswith(API + "Contacts/?$async=false&$filter="))
        query = urllib.parse.urlsplit(url).query
        self.assertEqual(urllib.parse.parse_qs(query)["$filter"], ["email eq a+b@example.org"])

    def test_get_contact_by_email_cannot_inject_query_parameters(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"Contacts": [{"Id": 3}]})
        api.GetContactByEmail("x@example.org&$top=1000")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(fake.requests[0].url).query)
        self.assertNotIn("$top", query)
        self.assertEqual(query["$filter"], ["email eq x@example.org&$top=1000"])

    def test_get_contact_by_email_not_found(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"Contacts": []})
        with self.assertRaises(wa.ContactNotFoundError):
            api.GetContactByEmail("nobody@example.org")
        fake.queue_http_error(500)
        with self.assertRaises(LookupError):
            api.GetContactByEmail("nobody@example.org")

    def test_name_and_dob_filters_return_results(self) -> None:
        api, fake = make_authed_client()
        dob = datetime.date(2000, 1, 2)
        for call in (
            lambda: api.GetContactByNameAndDOB("Ada", "Lovelace", dob),
            lambda: api.GetContactByName("Ada", "Lovelace"),
            lambda: api.GetContactByName("Ada"),
            lambda: api.GetContactByDOB(dob),
        ):
            fake.queue_json({"Contacts": [{"Id": 1}]})
            self.assertEqual(call(), [{"Id": 1}])
        filters = [
            urllib.parse.parse_qs(urllib.parse.urlsplit(r.url).query)["$filter"][0]
            for r in fake.requests
        ]
        self.assertEqual(
            filters,
            [
                "firstname eq Ada AND lastname eq Lovelace AND DOB eq '2000-01-02T00:00:00'",
                "'First name' eq 'Ada' AND 'Last name' eq 'Lovelace'",
                "'First name' eq 'Ada'",
                "DOB le '2000-01-02T00:00:00'",
            ],
        )

    def test_update_contact_uses_current_account(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"Id": 5, "ok": True})
        api.UpdateContactField(5, "authorizations", "Woodshop")
        req = fake.requests[0]
        self.assertEqual(req.url, API + "Contacts/5/")
        self.assertEqual(req.method, "PUT")
        self.assertEqual(
            req.json(),
            {"Id": 5, "FieldValues": [{"FieldName": "authorizations", "Value": "Woodshop"}]},
        )

    def test_contact_field_lookup(self) -> None:
        api, fake = make_authed_client()
        contact = {"Id": 5, "FieldValues": [{"FieldName": "authorizations", "Value": "Forge"}]}
        fake.queue_json(contact)
        self.assertEqual(api.GetContactField(5, "authorizations"), "Forge")
        fake.queue_json(contact)
        with self.assertRaises(KeyError):
            api.GetContactField(5, "missing")

    def test_set_member_groups_append_and_replace(self) -> None:
        api, fake = make_authed_client()
        for append, expected in ((True, [{"Id": 1}, {"Id": 2}]), (False, [{"Id": 2}])):
            contact = {
                "Id": 5,
                "FieldValues": [{"SystemCode": "Groups", "Value": [{"Id": 1}]}, {"FieldName": "x"}],
            }
            fake.queue_json(contact)
            fake.queue_json({"Id": 5, "ok": 1})
            api.SetMemberGroups(5, [2], append=append)
            with self.subTest(append=append):
                self.assertEqual(fake.requests[-1].json()["FieldValues"][0]["Value"], expected)

    def test_set_contact_membership(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"Id": 5, "Status": "Lapsed"})
        fake.queue_json({"Id": 5, "ok": 1})
        api.SetContactMembership(5, 77)
        body = fake.requests[-1].json()
        self.assertEqual(body["MembershipLevel"], {"Id": 77})
        self.assertEqual(body["Status"], "Active")

    def test_simple_getters(self) -> None:
        api, fake = make_authed_client()
        calls = {
            "contacts/me/": api.GetMe,
            "Contacts/?$async=false&idsOnly": api.GetAllContactIDs,
            "Contacts?$async=false": api.GetAllContacts,
            "MemberGroups/": api.GetMemberGroups,
            "ContactFields/": api.GetContactFields,
            "Tenders/": api.GetTenders,
        }
        for suffix, call in calls.items():
            fake.queue_json([{"Id": 1}])
            with self.subTest(suffix=suffix):
                self.assertEqual(call(), [{"Id": 1}])
                self.assertEqual(fake.requests[-1].url, API + suffix)
        fake.queue_json([])
        api.GetFilteredContacts("Status+eq+Active")
        self.assertEqual(
            fake.requests[-1].url, API + "Contacts?$async=false&$filter=Status+eq+Active"
        )


class EventsTest(unittest.TestCase):
    def test_event_urls(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"Id": 9, "Name": "e"})
        api.GetEventByID("9")
        fake.queue_json({"Id": 9, "Name": "e"})
        api.GetRegistrationTypesByEventID(9)
        fake.queue_json([])
        api.DeleteEvent(9)
        fake.queue_json([])
        api.GetUpcomingEvents(include_details=True)
        fake.queue_json([])
        api.GetPastEvents()
        fake.queue_json([])
        api.GetEventsByDate("2020-01-01")
        fake.queue_json([])
        api.GetEventsByDate("2020-01-01", "2020-02-01")
        urls = [r.url for r in fake.requests]
        self.assertEqual(urls[0], API + "Events/9/")
        self.assertEqual(urls[1], API + "Events/9/")
        self.assertEqual((urls[2], fake.requests[2].method), (API + "Events/9/", "DELETE"))
        self.assertTrue(urls[3].endswith("&includeEventDetails=true"))
        self.assertEqual(urls[4], API + "Events?$filter=IsUpcoming+eq+false")
        self.assertEqual(urls[5], API + "Events/?$filter=StartDate%20eq%202020-01-01")
        self.assertIn("StartDate%20gt%202020-01-01%20AND%20StartDate%20lt%202020-02-01", urls[6])

    def test_event_id_must_be_integer(self) -> None:
        api, _ = make_authed_client()
        with self.assertRaises(ValueError):
            api.GetEventByID("9/../../Contacts")

    def _event(self) -> dict:
        return {"Id": 9, "AccessLevel": "Public", "Details": {"AccessControl": {}}}

    def test_set_event_access_control_restricted(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json(self._event())
        fake.queue_json({"Id": 9, "ok": 1})
        api.SetEventAccessControl(
            9, restricted=True, any_level=False, any_group=False, group_ids=[1, 2], level_ids=[3]
        )
        put = fake.requests[-1]
        self.assertEqual((put.url, put.method), (API + "Events/9/", "PUT"))
        access = put.json()["Details"]["AccessControl"]
        self.assertEqual(access["AvailableForGroups"], [{"Id": 1}, {"Id": 2}])
        self.assertEqual(access["AvailableForLevels"], [{"Id": 3}])
        self.assertEqual(access["AccessLevel"], "Restricted")

    def test_requests_before_authentication_are_refused(self) -> None:
        api, fake = make_client()
        with self.assertRaises(RuntimeError):
            api.execute_request("contacts/me")
        self.assertEqual(fake.requests, [])

    def test_set_event_access_control_flags_are_keyword_only(self) -> None:
        api, fake = make_authed_client()
        with self.assertRaises(TypeError):
            api.set_event_access_control(9, True)
        self.assertEqual(fake.requests, [])

    def test_set_event_access_control_public(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json(self._event())
        fake.queue_json({"Id": 9, "ok": 1})
        api.SetEventAccessControl(9)
        access = fake.requests[-1].json()["Details"]["AccessControl"]
        self.assertTrue(access["AvailableForAnyLevel"])
        self.assertEqual(access["AvailableForGroups"], [])


class RegistrationsInvoicesPaymentsTest(unittest.TestCase):
    def test_registrants_filtering(self) -> None:
        api, fake = make_authed_client()
        regs = [{"Id": 1, "IsCheckedIn": True}, {"Id": 2, "IsCheckedIn": False}]
        for checked_in, ids in ((None, [1, 2]), (True, [1]), (False, [2])):
            fake.queue_json(regs)
            with self.subTest(checked_in=checked_in):
                result = api.GetRegistrantsByEventID(9, checked_in=checked_in)
                self.assertEqual([r["Id"] for r in result], ids)

    def test_registration_lookups(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json([])
        api.GetRegistrationByID(5)
        fake.queue_json([])
        api.GetRegistrationByContactID(6)
        fake.queue_json([])
        api.GetRegistrationsByContact(6)
        self.assertEqual(fake.requests[0].url, API + "EventRegistrations?$filter=ID+in+[5]")
        self.assertEqual(fake.requests[1].url, API + "EventRegistrations?contactId=6")

    def test_pending_payment(self) -> None:
        api, fake = make_authed_client()
        reg = {"RegistrationFields": [{"FieldName": "StorageBinNumber", "Value": ""}]}
        self.assertFalse(api.CheckPendingPayment(reg))
        fake.queue_json({"Id": 4, "ok": 1})
        api.MarkPendingPayment(4, reg)
        self.assertTrue(api.CheckPendingPayment(reg))
        self.assertEqual(fake.requests[0].url, API + "EventRegistrations/4/")

    def test_delete_registration(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json(None)
        self.assertTrue(api.DeleteRegistration(4))
        fake.queue_http_error(404)
        self.assertFalse(api.DeleteRegistration(4))

    def test_invoices(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json({"Id": 1, "x": 1})
        api.GetInvoiceByID(1)
        fake.queue_json([])
        api.GetInvoicesByDate("2020-01-01", "2020-02-01")
        fake.queue_json(5)
        item = api.FormatInvoiceItem(10.0, "note")
        api.CreateInvoice(3, item, creator_id=4, created_date="2020-01-01T00:00:00")
        self.assertEqual(
            fake.requests[1].url,
            API + "Invoices?StartDate=2020-01-01&EndDate=2020-02-01&Void=True",
        )
        body = fake.requests[2].json()
        self.assertEqual(body["OrderDetails"], [{"Value": 10.0, "Taxes": None, "Notes": "note"}])
        self.assertEqual(body["Contact"], {"Id": 3})

    def test_payments(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json([{"Id": 11, "Name": "Cash"}])
        fake.queue_json(1)
        api.CreatePayment(3, 5.0, "Cash", invoice_id=8)
        body = fake.requests[-1].json()
        self.assertEqual(body["Tender"], {"Id": 11})
        self.assertEqual(body["invoices"], [{"Id": 8}])
        self.assertEqual(body["Comment"], "API Generated Payment")
        fake.queue_json(1)
        api.CreatePayment(3, 5.0, 12, comment="c")
        self.assertEqual(fake.requests[-1].json()["Tender"], {"Id": 12})
        fake.queue_json([{"Id": 11, "Name": "Cash"}])
        with self.assertRaises(LookupError):
            api.CreatePayment(3, 5.0, "Card")
        with self.assertRaises(TypeError):
            api.CreatePayment(3, 5.0, 1.5)

    def test_log_items(self) -> None:
        api, fake = make_authed_client()
        fake.queue_json([])
        api.GetLogItems()
        self.assertEqual(
            fake.requests[0].url, API + "AuditLogItems/?StartDate=2017-12-05&EndDate=2017-12-07"
        )


class MakeIctSpecificTest(unittest.TestCase):
    def test_set_authorizations(self) -> None:
        api, fake = make_authed_client()
        groups = {"Id": 5, "FieldValues": [{"SystemCode": "Groups", "Value": []}]}
        auths = {"Id": 5, "FieldValues": [{"FieldName": "authorizations", "Value": "Forge\t2019"}]}
        fake.queue_json(groups)
        fake.queue_json({"Id": 5, "ok": 1})
        fake.queue_json(auths)
        fake.queue_json({"Id": 5, "ok": 1})
        api.SetAuthorizations(5, ["Woodshop", "Plasma"], ["2020-01-01", "2020-02-02"])
        group_put = fake.requests[1].json()
        self.assertEqual(group_put["FieldValues"][0]["Value"], [{"Id": 416232}, {"Id": 420391}])
        field_put = fake.requests[3].json()
        self.assertEqual(
            field_put["FieldValues"][0]["Value"],
            "Forge\t2019\nWoodshop\t2020-01-01\nPlasma\t2020-02-02\n",
        )

    def test_set_authorizations_validation(self) -> None:
        api, _ = make_authed_client()
        with self.assertRaises(ValueError):
            api.SetAuthorizations(5, ["Woodshop"], [])
        with self.assertRaises(KeyError):
            api.SetAuthorizations(5, ["Juggling"], ["2020-01-01"])

    def test_unsupported_operations(self) -> None:
        api, _ = make_authed_client()
        with self.assertRaises(NotImplementedError):
            api.ApproveMembershipApplication(1)
        self.assertIsNone(api.SetArchived(1))


def https_context(opener: urllib.request.OpenerDirector) -> ssl.SSLContext:
    """The TLS context of the opener's only HTTPS handler."""
    (https,) = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
    return https._context


class OpenerTest(unittest.TestCase):
    def test_default_opener_has_no_file_or_http_handler(self) -> None:
        opener = wa.WaApiClient()._opener
        names = {type(h).__name__ for h in opener.handlers}
        self.assertIn("HTTPSHandler", names)
        self.assertFalse(names & {"FileHandler", "HTTPHandler", "FTPHandler", "DataHandler"})

    def test_default_opener_verifies_server_certificates(self) -> None:
        context = https_context(wa.WaApiClient()._opener)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_verified_tls_context(self) -> None:
        context = wa.verified_tls_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertIs(https_context(wa._build_opener(context)), context)

    def test_opener_refuses_unverified_context(self) -> None:
        no_certificate = mock.Mock(spec=ssl.SSLContext, verify_mode=ssl.CERT_NONE)
        no_certificate.check_hostname = True
        no_hostname = mock.Mock(spec=ssl.SSLContext, verify_mode=ssl.CERT_REQUIRED)
        no_hostname.check_hostname = False
        optional = mock.Mock(spec=ssl.SSLContext, verify_mode=ssl.CERT_OPTIONAL)
        optional.check_hostname = True
        for context in (no_certificate, no_hostname, optional):
            with self.subTest(verify_mode=context.verify_mode), self.assertRaises(ValueError):
                wa._build_opener(context)


class LegacyNameTest(unittest.TestCase):
    def test_camelcase_names_resolve_to_pep8_methods(self) -> None:
        api = wa.WaApiClient()
        for legacy, current in wa._LEGACY_NAMES.items():
            with self.subTest(legacy=legacy):
                self.assertEqual(getattr(api, legacy), getattr(api, current))
                self.assertIn(legacy, dir(api))

    def test_unknown_attribute_raises_attribute_error(self) -> None:
        api = wa.WaApiClient()
        with self.assertRaises(AttributeError):
            _ = api.NoSuchMethod
        self.assertFalse(hasattr(api, "no_such_method"))


if __name__ == "__main__":
    unittest.main()
