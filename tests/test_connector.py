import json

import pytest

from conftest import CONFIG, ConnectorError, decode_jwt_part, sign


def test_jwt_claims_and_signature(ops):
    token = ops.build_auth_jwt(CONFIG, now=1_700_000_000)
    header_b64, claims_b64, sig_b64 = token.split(".")
    header = decode_jwt_part(header_b64)
    claims = decode_jwt_part(claims_b64)
    assert header == {"alg": "HS256", "typ": "JWT"}
    assert claims["iss"] == "http://cylance.com"
    assert claims["sub"] == "app-id-123"
    assert claims["tid"] == "tenant-456"
    assert claims["iat"] == 1_700_000_000
    assert claims["exp"] == 1_700_000_000 + 1800
    assert claims["jti"]
    signing_input = "{0}.{1}".format(header_b64, claims_b64)
    assert sign("app-secret-xyz", signing_input) == sig_b64


def test_jwt_new_jti_per_call(ops):
    t1 = ops.build_auth_jwt(CONFIG, now=1_700_000_000)
    t2 = ops.build_auth_jwt(CONFIG, now=1_700_000_000)
    assert decode_jwt_part(t1.split(".")[1])["jti"] != decode_jwt_part(t2.split(".")[1])["jti"]


def test_jwt_requires_all_fields(ops):
    with pytest.raises(ConnectorError):
        ops.build_auth_jwt({"region": "North America", "application_id": "x"})


def test_region_base_urls(ops):
    assert ops._base_url({"region": "North America"}) == "https://protectapi.cylance.com"
    assert ops._base_url({"region": "US Gov"}) == "https://protectapi.us.cylance.com"
    assert ops._base_url({"region": "Asia-Pacific Southeast"}) == "https://protectapi-au.cylance.com"
    with pytest.raises(ConnectorError):
        ops._base_url({"region": "Atlantis"})


def test_check_health_authenticates(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"count": 0, "elements": [], "hasNext": False})
    assert ops.check_health(CONFIG) is True
    assert fake_http.posts[0]["url"] == "https://protectapi.cylance.com/auth/v2/token"
    assert "auth_token" in fake_http.posts[0]["json"]
    assert fake_http.requests[0]["method"] == "GET"
    assert fake_http.requests[0]["params"] == {"max": 1}
    assert fake_http.requests[0]["headers"]["Authorization"] == "Bearer test-access-token"


def test_token_cached_across_calls(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"count": 0, "elements": [], "hasNext": False})
    fake_http.queue_request(200, {"count": 0, "elements": [], "hasNext": False})
    ops.list_alert_groups(CONFIG, {})
    ops.list_alert_groups(CONFIG, {})
    assert len(fake_http.posts) == 1


def test_401_triggers_single_reauth_and_retry(ops, fake_http):
    fake_http.queue_token({"access_token": "stale-token"})
    fake_http.queue_request(401)
    fake_http.queue_token({"access_token": "fresh-token"})
    fake_http.queue_request(200, {"count": 0, "elements": [], "hasNext": False})
    result = ops.list_alert_groups(CONFIG, {})
    assert result["count"] == 0
    assert len(fake_http.posts) == 2
    assert fake_http.requests[1]["headers"]["Authorization"] == "Bearer fresh-token"


def test_401_twice_raises(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(401)
    fake_http.queue_token()
    fake_http.queue_request(401)
    with pytest.raises(ConnectorError) as excinfo:
        ops.list_alert_groups(CONFIG, {})
    assert "401" in str(excinfo.value)


def test_429_waits_60s_and_retries_once(ops, fake_http, monkeypatch):
    sleeps = []
    monkeypatch.setattr(ops, "_sleep", lambda seconds: sleeps.append(seconds))
    fake_http.queue_token()
    fake_http.queue_request(429)
    fake_http.queue_request(200, {"count": 0, "elements": [], "hasNext": False})
    ops.list_alert_groups(CONFIG, {})
    assert sleeps == [60]


def test_429_twice_raises(ops, fake_http, monkeypatch):
    monkeypatch.setattr(ops, "_sleep", lambda seconds: None)
    fake_http.queue_token()
    fake_http.queue_request(429)
    fake_http.queue_request(429)
    with pytest.raises(ConnectorError) as excinfo:
        ops.list_alert_groups(CONFIG, {})
    assert "429" in str(excinfo.value)


@pytest.mark.parametrize("code", [400, 401, 403, 404, 409, 429])
def test_error_mapping_never_leaks_secrets(ops, fake_http, monkeypatch, code):
    monkeypatch.setattr(ops, "_sleep", lambda seconds: None)
    fake_http.queue_token()
    fake_http.queue_request(code)
    fake_http.queue_token() if code == 401 else None
    if code == 401:
        fake_http.queue_request(401)
    if code == 429:
        fake_http.queue_request(429)
    with pytest.raises(ConnectorError) as excinfo:
        ops.list_alert_groups(CONFIG, {})
    message = str(excinfo.value)
    assert str(code) in message
    for secret in ("app-secret-xyz", "test-access-token", "tenant-456", "app-id-123"):
        assert secret not in message


def test_list_alert_groups_query(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"count": 1, "elements": [{"alertGroupId": "g1"}], "hasNext": False})
    ops.list_alert_groups(CONFIG, {"max": 5, "status": "new", "priority": "high",
                                    "product": "edr", "start": "2026-11-24T00:00:00Z",
                                    "sort": "-detectionTime"})
    req = fake_http.requests[0]
    assert req["url"] == "https://protectapi.cylance.com/alerts/v1/groups"
    assert req["params"]["max"] == 5
    assert req["params"]["status"] == "new"
    assert req["params"]["priority"] == "high"
    assert req["params"]["product"] == "edr"
    assert req["params"]["sort"] == "-detectionTime"


def test_list_alerts_in_group_path_and_details(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"count": 0, "elements": [], "hasNext": False})
    ops.list_alerts_in_group(CONFIG, {"alert_group_id": "group/with spaces", "includeDetails": True})
    req = fake_http.requests[0]
    assert req["url"] == "https://protectapi.cylance.com/alerts/v1/groups/group%2Fwith%20spaces/alerts"
    assert req["params"]["includeDetails"] == "true"


def test_list_alerts_in_group_requires_id(ops, fake_http):
    with pytest.raises(ConnectorError):
        ops.list_alerts_in_group(CONFIG, {})


def test_get_alert(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"alertId": "a1", "status": "new"})
    result = ops.get_alert(CONFIG, {"alert_id": "a1"})
    assert result["alertId"] == "a1"
    assert fake_http.requests[0]["url"].endswith("/alerts/v1/a1")


def test_list_detections_query(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"page_number": 2, "page_size": 10,
                                  "total_number_of_items": 42, "total_pages": 5})
    result = ops.list_detections(CONFIG, {"page": 2, "page_size": 10, "severity": "high",
                                          "status": "new", "sort": "-ReceivedTime"})
    assert result["total_number_of_items"] == 42
    req = fake_http.requests[0]
    assert req["url"].endswith("/detections/v2")
    assert req["params"]["page"] == 2
    assert req["params"]["severity"] == "high"


def test_get_detection_path(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"Id": "d1", "Status": "New"})
    ops.get_detection(CONFIG, {"detection_id": "d1"})
    assert fake_http.requests[0]["url"].endswith("/detections/v2/d1/details")


def test_update_detection_status_body(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {})
    ops.update_detection(CONFIG, {"detection_id": "d1", "status": "Done"})
    req = fake_http.requests[0]
    assert req["method"] == "POST"
    assert req["url"].endswith("/detections/v2/update")
    assert req["json"] == [{"detection_id": "d1", "field_to_update": {"status": "Done"}}]


def test_update_detection_comment_body(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {})
    ops.update_detection(CONFIG, {"detection_id": "d1", "comment": "closed from case 123"})
    assert fake_http.requests[0]["json"] == [
        {"detection_id": "d1", "field_to_update": {"comment": "closed from case 123"}}]


def test_update_detection_requires_exactly_one(ops, fake_http):
    with pytest.raises(ConnectorError):
        ops.update_detection(CONFIG, {"detection_id": "d1"})
    with pytest.raises(ConnectorError):
        ops.update_detection(CONFIG, {"detection_id": "d1", "status": "Done", "comment": "x"})


def test_delete_detection_requires_confirm(ops, fake_http):
    with pytest.raises(ConnectorError):
        ops.delete_detection(CONFIG, {"detection_id": "d1"})
    fake_http.queue_token()
    fake_http.queue_request(200, {})
    ops.delete_detection(CONFIG, {"detection_id": "d1", "confirm": True})
    assert fake_http.requests[0]["method"] == "DELETE"
    assert fake_http.requests[0]["url"].endswith("/detections/v2/d1")


def test_get_device(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"id": "dev1", "host_name": "ws-01"})
    result = ops.get_device(CONFIG, {"device_id": "dev1"})
    assert result["host_name"] == "ws-01"
    assert fake_http.requests[0]["url"].endswith("/devices/v2/dev1")


def test_fetch_alerts_since_walks_cursors(ops, fake_http):
    fake_http.queue_token()
    # groups page 1
    fake_http.queue_request(200, {"count": 1, "hasNext": True, "nextCursor": "c2",
                                  "elements": [{"alertGroupId": "g1"}]})
    # alerts in g1 page 1
    fake_http.queue_request(200, {"count": 1, "hasNext": True, "nextCursor": "a2",
                                  "elements": [{"alertId": "al-1"}]})
    # alerts in g1 page 2
    fake_http.queue_request(200, {"count": 1, "hasNext": False,
                                  "elements": [{"alertId": "al-2"}]})
    # groups page 2
    fake_http.queue_request(200, {"count": 1, "hasNext": False,
                                  "elements": [{"alertGroupId": "g2"}]})
    # alerts in g2
    fake_http.queue_request(200, {"count": 1, "hasNext": False,
                                  "elements": [{"alertId": "al-3"}]})
    result = ops.fetch_alerts_since(CONFIG, {"start": "2026-11-24T00:00:00Z"})
    assert [a["alertId"] for a in result["alerts"]] == ["al-1", "al-2", "al-3"]
    assert result["count"] == 3
    assert result["alert_groups_scanned"] == 2
    assert result["truncated"] is False
    # second groups page carried the cursor
    assert fake_http.requests[3]["params"]["cursor"] == "c2"
    assert fake_http.requests[2]["params"]["cursor"] == "a2"


def test_fetch_alerts_since_requires_start(ops, fake_http):
    with pytest.raises(ConnectorError):
        ops.fetch_alerts_since(CONFIG, {})


def test_fetch_alerts_since_page_cap(ops, fake_http):
    fake_http.queue_token()
    for _ in range(3):
        fake_http.queue_request(200, {"count": 1, "hasNext": True, "nextCursor": "c",
                                      "elements": [{"alertGroupId": "g"}]})
        fake_http.queue_request(200, {"count": 1, "hasNext": False,
                                      "elements": [{"alertId": "a"}]})
    with pytest.raises(ConnectorError) as err:
        ops.fetch_alerts_since(CONFIG, {"start": "2026-11-24T00:00:00Z", "page_cap": 2})
    assert "Nothing was marked as pulled" in str(err.value)


def test_fetch_alerts_since_page_cap_allow_partial(ops, fake_http):
    fake_http.queue_token()
    for _ in range(3):
        fake_http.queue_request(200, {"count": 1, "hasNext": True, "nextCursor": "c",
                                      "elements": [{"alertGroupId": "g"}]})
        fake_http.queue_request(200, {"count": 1, "hasNext": False,
                                      "elements": [{"alertId": "a"}]})
    result = ops.fetch_alerts_since(CONFIG, {"start": "2026-11-24T00:00:00Z", "page_cap": 2,
                                             "allow_partial": True})
    assert result["truncated"] is True


def test_update_detection_normalizes_status_case(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {})
    ops.update_detection(CONFIG, {"detection_id": "d1", "status": "false positive"})
    assert fake_http.requests[0]["json"][0]["field_to_update"] == {"status": "False Positive"}


def test_update_detection_rejects_unknown_status(ops, fake_http):
    with pytest.raises(ConnectorError) as err:
        ops.update_detection(CONFIG, {"detection_id": "d1", "status": "closed"})
    assert "Follow Up" in str(err.value)


def test_fetch_alerts_since_bad_page_cap(ops, fake_http):
    with pytest.raises(ConnectorError):
        ops.fetch_alerts_since(CONFIG, {"start": "2026-11-24T00:00:00Z", "page_cap": 0})
    with pytest.raises(ConnectorError):
        ops.fetch_alerts_since(CONFIG, {"start": "2026-11-24T00:00:00Z", "page_cap": "banana"})


def test_update_detection_no_response_body(ops, fake_http):
    fake_http.queue_token()
    from conftest import FakeResponse
    fake_http.request_responses.append(FakeResponse(204, None, content=b""))
    result = ops.update_detection(CONFIG, {"detection_id": "d1", "status": "Done"})
    assert result == {}


def test_unknown_operation_not_reached_but_dispatch_complete(ops):
    assert set(ops.operations) == {
        "list_alert_groups", "list_alerts_in_group", "get_alert", "list_detections",
        "get_detection", "update_detection", "delete_detection", "get_device",
        "fetch_alerts_since",
    }


def test_fetch_alerts_since_flattens_group_fields(ops, fake_http):
    fake_http.queue_token()
    fake_http.queue_request(200, {"hasNext": False, "elements": [
        {"alertGroupId": "g1", "description": {"displayValue": "Suspicious PowerShell"},
         "priority": "high", "product": "edr", "alertType": "behavioral"}]})
    fake_http.queue_request(200, {"hasNext": False, "elements": [
        {"alertId": "al-1"}, {"alertId": "al-2", "alert_title": "kept"}]})
    result = ops.fetch_alerts_since(CONFIG, {"start": "2026-11-24T00:00:00Z"})
    first, second = result["alerts"]
    assert first["alert_title"] == "Suspicious PowerShell"
    assert first["alert_priority"] == "high"
    assert first["alert_product"] == "edr"
    assert first["alert_type"] == "behavioral"
    assert second["alert_title"] == "kept"  # an existing key is never replaced


def test_custom_url_region_uses_server_url(ops):
    config = dict(CONFIG, region="Custom URL", server_url="https://aurora-proxy.example.com/")
    assert ops._base_url(config) == "https://aurora-proxy.example.com"


def test_custom_url_region_requires_a_valid_server_url(ops):
    for bad in ("", "ftp://x", "aurora-proxy.example.com"):
        with pytest.raises(ConnectorError):
            ops._base_url(dict(CONFIG, region="Custom URL", server_url=bad))


def test_unknown_region_is_refused(ops):
    with pytest.raises(ConnectorError):
        ops._base_url(dict(CONFIG, region="Mars"))


def test_flatten_group_adds_detection_epoch(ops):
    alert = {"detectionTime": "2026-12-18T02:17:13Z"}
    ops._flatten_group(alert, {"description": "x", "priority": "High"})
    assert alert["detection_epoch"] == 1797560233


def test_flatten_group_omits_epoch_for_missing_or_bad_time(ops):
    for bad in (None, "", "not a time"):
        alert = {"detectionTime": bad}
        ops._flatten_group(alert, {})
        assert "detection_epoch" not in alert
