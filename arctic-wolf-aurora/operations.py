"""Operation handlers for the Arctic Wolf Aurora Endpoint Defense connector.

Auth is an HS256 JWT signed with the application secret (standard library
only), exchanged for a bearer access token at /auth/v2/token. The access
token is cached in memory and re-authenticated once on a 401. A 429 waits
60 seconds (injectable via _sleep for tests) and retries once.
"""
import base64
import hashlib
import hmac
import json
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

import requests

from connectors.core.connector import ConnectorError, get_logger

logger = get_logger("arctic-wolf-aurora")

# Injectable sleep so tests do not wait 60 seconds on a 429.
_sleep = time.sleep

# In-memory access token cache, keyed by (base_url, application_id, tenant_id).
_TOKEN_CACHE = {}

REGIONS = {
    "North America": "https://protectapi.cylance.com/",
    "Europe-Central": "https://protectapi-euc1.cylance.com/",
    "Asia-Pacific North": "https://protectapi-apne1.cylance.com/",
    "Asia-Pacific Southeast": "https://protectapi-au.cylance.com/",
    "South America": "https://protectapi-sae1.cylance.com/",
    "US Gov": "https://protectapi.us.cylance.com/",
}

DEFAULT_REGION = "North America"
CUSTOM_REGION = "Custom URL"

STATUS_ALERT_GROUP = ["new", "in progress", "review required", "blocked", "closed"]
PRIORITY_ALERT_GROUP = ["critical", "high", "medium", "low", "informational"]
PRODUCT_ALERT_GROUP = ["edr", "epp", "atp"]
SEVERITY_DETECTION = ["informational", "low", "medium", "high"]
STATUS_DETECTION = ["new", "in progress", "follow up", "reviewed", "done", "false positive"]
STATUS_DETECTION_UPDATE = ["Done", "False Positive", "Follow Up", "In Progress", "New", "Reviewed"]
SORT_ALERT_GROUPS = ["alertCount", "-alertCount", "description", "-description",
                     "deviceCount", "-deviceCount", "detectionTime", "-detectionTime",
                     "priority", "-priority", "tenantId", "-tenantId",
                     "userCount", "-userCount", "zoneCount", "-zoneCount"]
SORT_DETECTIONS = ["Severity", "-Severity", "OccurrenceTime", "-OccurrenceTime",
                   "Status", "-Status", "Device", "-Device", "PhoneticId", "-PhoneticId",
                   "Description", "-Description", "ReceivedTime", "-ReceivedTime"]


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _base_url(config):
    region = str(config.get("region") or DEFAULT_REGION).strip()
    if region == CUSTOM_REGION:
        url = str(config.get("server_url") or "").strip()
        if not url.lower().startswith(("http://", "https://")):
            raise ConnectorError("Server URL is required for the Custom URL region and must start with http:// or https://")
        return url.rstrip("/")
    base = REGIONS.get(region)
    if base is None:
        raise ConnectorError(
            "Unknown region '{0}'. Expected one of: {1}".format(region, ", ".join(sorted(REGIONS) + [CUSTOM_REGION])))
    return base.rstrip("/")


def build_auth_jwt(config, now=None):
    """Build a single-use HS256 JWT for the token exchange."""
    now = int(now if now is not None else time.time())
    app_id = str(config.get("application_id") or "").strip()
    secret = str(config.get("application_secret") or "")
    tenant_id = str(config.get("tenant_id") or "").strip()
    if not app_id or not secret or not tenant_id:
        raise ConnectorError("application_id, application_secret and tenant_id are all required")
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "exp": now + 1800,
        "iat": now,
        "iss": "http://cylance.com",
        "sub": app_id,
        "tid": tenant_id,
        "jti": str(uuid.uuid4()),
    }
    signing_input = "{0}.{1}".format(
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")),
        _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8")))
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return "{0}.{1}".format(signing_input, _b64url(signature))


def _cache_key(config):
    return (_base_url(config), str(config.get("application_id") or ""), str(config.get("tenant_id") or ""))


def _exchange_token(config):
    base = _base_url(config)
    jwt_token = build_auth_jwt(config)
    url = base + "/auth/v2/token"
    try:
        resp = requests.post(url, json={"auth_token": jwt_token},
                             headers={"Accept": "application/json"},
                             timeout=30, verify=bool(config.get("verify_ssl", True)))
    except requests.RequestException as exc:
        raise ConnectorError("Arctic Wolf Aurora: token request failed: {0}".format(type(exc).__name__))
    if resp.status_code != 200:
        _check_status(resp, "POST", "/auth/v2/token")
    try:
        data = resp.json()
    except ValueError:
        raise ConnectorError("Arctic Wolf Aurora: token endpoint returned a non-JSON response")
    token = data.get("access_token") if isinstance(data, dict) else None
    if not token:
        raise ConnectorError("Arctic Wolf Aurora: token endpoint response did not include access_token")
    return token


def _get_token(config, force_refresh=False):
    key = _cache_key(config)
    if not force_refresh and key in _TOKEN_CACHE:
        return _TOKEN_CACHE[key]
    token = _exchange_token(config)
    _TOKEN_CACHE[key] = token
    return token


def _check_status(resp, method, path):
    code = resp.status_code
    if code in (200, 201, 202, 204):
        return
    # Never include response bodies verbatim if they might echo credentials;
    # map to a fixed, secret-free message per status class.
    messages = {
        400: "bad request (check parameter values)",
        401: "authentication failed (bad application id, secret or tenant id, or expired token)",
        403: "permission denied (the application is missing a required scope)",
        404: "not found",
        409: "conflict (the resource state does not allow this change)",
        429: "rate limited (wait 60 seconds and retry)",
    }
    detail = messages.get(code, "unexpected HTTP status")
    raise ConnectorError("Arctic Wolf Aurora: {0} {1} failed with HTTP {2}: {3}".format(method, path, code, detail))


def _request(config, method, path_segments, query=None, body=None, _retried_401=False, _retried_429=False):
    base = _base_url(config)
    safe_path = "/" + "/".join(quote(str(seg), safe="") for seg in path_segments if str(seg) != "")
    url = base + safe_path
    token = _get_token(config)
    headers = {"Authorization": "Bearer {0}".format(token), "Accept": "application/json"}
    try:
        resp = requests.request(method, url, headers=headers, params=query or {}, json=body,
                                timeout=30, verify=bool(config.get("verify_ssl", True)))
    except requests.RequestException as exc:
        raise ConnectorError("Arctic Wolf Aurora: {0} {1} request failed: {2}".format(method, safe_path, type(exc).__name__))
    if resp.status_code == 401 and not _retried_401:
        # Access token rejected: drop the cache entry, re-authenticate once, retry once.
        _TOKEN_CACHE.pop(_cache_key(config), None)
        _get_token(config, force_refresh=True)
        return _request(config, method, path_segments, query=query, body=body,
                        _retried_401=True, _retried_429=_retried_429)
    if resp.status_code == 429 and not _retried_429:
        _sleep(60)
        return _request(config, method, path_segments, query=query, body=body,
                        _retried_401=_retried_401, _retried_429=True)
    _check_status(resp, method, safe_path)
    if not resp.content:
        return {}
    try:
        return resp.json()
    except ValueError:
        return {"raw": resp.text}


def _clean_query(params):
    return {k: v for k, v in (params or {}).items() if v not in (None, "")}


def _bool_param(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def list_alert_groups(config, params):
    query = _clean_query({
        "cursor": params.get("cursor"),
        "max": params.get("max"),
        "start": params.get("start"),
        "end": params.get("end"),
        "status": params.get("status"),
        "priority": params.get("priority"),
        "product": params.get("product"),
        "device": params.get("device"),
        "sort": params.get("sort"),
    })
    return _request(config, "GET", ["alerts", "v1", "groups"], query=query)


def list_alerts_in_group(config, params):
    group_id = str(params.get("alert_group_id") or "").strip()
    if not group_id:
        raise ConnectorError("alert_group_id is required")
    query = _clean_query({
        "cursor": params.get("cursor"),
        "max": params.get("max"),
        "start": params.get("start"),
        "end": params.get("end"),
        "status": params.get("status"),
        "device": params.get("device"),
        "sort": params.get("sort"),
    })
    if params.get("includeDetails") is not None:
        query["includeDetails"] = "true" if _bool_param(params.get("includeDetails")) else "false"
    return _request(config, "GET", ["alerts", "v1", "groups", group_id, "alerts"], query=query)


def get_alert(config, params):
    alert_id = str(params.get("alert_id") or "").strip()
    if not alert_id:
        raise ConnectorError("alert_id is required")
    return _request(config, "GET", ["alerts", "v1", alert_id])


def list_detections(config, params):
    query = _clean_query({
        "page": params.get("page"),
        "page_size": params.get("page_size"),
        "start": params.get("start"),
        "end": params.get("end"),
        "severity": params.get("severity"),
        "status": params.get("status"),
        "device": params.get("device"),
        "detection_type": params.get("detection_type"),
        "event_number": params.get("event_number"),
        "sort": params.get("sort"),
    })
    return _request(config, "GET", ["detections", "v2"], query=query)


def get_detection(config, params):
    detection_id = str(params.get("detection_id") or "").strip()
    if not detection_id:
        raise ConnectorError("detection_id is required")
    return _request(config, "GET", ["detections", "v2", detection_id, "details"])


def update_detection(config, params):
    detection_id = str(params.get("detection_id") or "").strip()
    if not detection_id:
        raise ConnectorError("detection_id is required")
    status = str(params.get("status") or "").strip()
    comment = params.get("comment")
    comment = str(comment).strip() if comment is not None else ""
    if bool(status) == bool(comment):
        raise ConnectorError("Provide exactly one of status or comment (both or neither were given)")
    if status:
        canonical = {v.lower(): v for v in STATUS_DETECTION_UPDATE}.get(status.lower())
        if canonical is None:
            raise ConnectorError("status must be one of: {0}".format(", ".join(STATUS_DETECTION_UPDATE)))
        status = canonical
    field = {"status": status} if status else {"comment": comment}
    body = [{"detection_id": detection_id, "field_to_update": field}]
    return _request(config, "POST", ["detections", "v2", "update"], body=body)


def delete_detection(config, params):
    detection_id = str(params.get("detection_id") or "").strip()
    if not detection_id:
        raise ConnectorError("detection_id is required")
    if not _bool_param(params.get("confirm", False)):
        raise ConnectorError("confirm must be true to delete a detection (this is a soft delete)")
    return _request(config, "DELETE", ["detections", "v2", detection_id])


def get_device(config, params):
    device_id = str(params.get("device_id") or "").strip()
    if not device_id:
        raise ConnectorError("device_id is required")
    return _request(config, "GET", ["devices", "v2", device_id])


def _display(value):
    """A displayValue wrapper ({"displayValue": "x"}) or a plain value, as text."""
    if isinstance(value, dict):
        value = value.get("displayValue")
    return "" if value is None else str(value)


def _flatten_group(alert, group):
    """Copy the parent group's title, priority, product and type onto the alert as flat fields.

    The ingestion playbook maps these. Keeping them flat means the playbook does not depend on the
    nested group object the alert pages may or may not echo back. Existing keys are never replaced.
    """
    flat = {
        "alert_title": _display(group.get("description")),
        "alert_priority": str(group.get("priority") or ""),
        "alert_product": str(group.get("product") or ""),
        "alert_type": str(group.get("alertType") or ""),
    }
    for key, value in flat.items():
        alert.setdefault(key, value)
    # FortiSOAR datetime fields take epoch seconds, not an ISO string: give the playbook one to map.
    epoch = _iso_to_epoch(alert.get("detectionTime"))
    if epoch is not None:
        alert.setdefault("detection_epoch", epoch)


def _iso_to_epoch(value):
    """ISO 8601 ('2026-12-18T02:17:13Z') to epoch seconds; None when absent or unparseable."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


def fetch_alerts_since(config, params):
    start = str(params.get("start") or "").strip()
    if not start:
        raise ConnectorError("start is required (ISO 8601 timestamp, e.g. 2026-11-24T00:00:00Z)")
    try:
        page_cap = int(params.get("page_cap") or 50)
    except (TypeError, ValueError):
        raise ConnectorError("page_cap must be an integer")
    if page_cap < 1:
        raise ConnectorError("page_cap must be at least 1")

    alerts = []
    groups_scanned = 0
    pages_used = 0
    truncated = False

    cursor = None
    while True:
        if pages_used >= page_cap:
            truncated = True
            break
        query = _clean_query({"start": start, "cursor": cursor, "max": 100})
        groups_page = _request(config, "GET", ["alerts", "v1", "groups"], query=query)
        pages_used += 1
        groups = groups_page.get("elements", []) if isinstance(groups_page, dict) else []
        for group in groups:
            group_id = group.get("alertGroupId")
            if not group_id:
                continue
            groups_scanned += 1
            alert_cursor = None
            while True:
                if pages_used >= page_cap:
                    truncated = True
                    break
                aquery = _clean_query({"start": start, "cursor": alert_cursor, "max": 100})
                alerts_page = _request(config, "GET",
                                       ["alerts", "v1", "groups", group_id, "alerts"],
                                       query=aquery)
                pages_used += 1
                elements = alerts_page.get("elements", []) if isinstance(alerts_page, dict) else []
                for element in elements:
                    if isinstance(element, dict):
                        _flatten_group(element, group)
                alerts.extend(elements)
                if alerts_page.get("hasNext") and alerts_page.get("nextCursor"):
                    alert_cursor = alerts_page["nextCursor"]
                else:
                    break
            if truncated:
                break
        if groups_page.get("hasNext") and groups_page.get("nextCursor"):
            cursor = groups_page["nextCursor"]
        else:
            break

    if truncated and not _bool_param(params.get("allow_partial", False)):
        # A partial window must not look like a finished one: the ingestion watermark would move past
        # alerts in groups that were never read. Failing keeps the watermark, so the next run retries.
        raise ConnectorError(
            "Aurora returned more pages than page_cap ({0}) allows for this window; {1} alerts were read. "
            "Raise page_cap or shorten the window. Nothing was marked as pulled.".format(page_cap, len(alerts)))
    return {"alerts": alerts, "count": len(alerts),
            "alert_groups_scanned": groups_scanned,
            "pages_used": pages_used,
            "truncated": truncated}


def check_health(config):
    # Real authentication: token exchange plus one cheap authenticated read.
    _request(config, "GET", ["alerts", "v1", "groups"], query={"max": 1})
    return True


operations = {
    "list_alert_groups": list_alert_groups,
    "list_alerts_in_group": list_alerts_in_group,
    "get_alert": get_alert,
    "list_detections": list_detections,
    "get_detection": get_detection,
    "update_detection": update_detection,
    "delete_detection": delete_detection,
    "get_device": get_device,
    "fetch_alerts_since": fetch_alerts_since,
}
