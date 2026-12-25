# Arctic Wolf Aurora Endpoint Defense

FortiSOAR ConnectorsV2 connector for the Arctic Wolf Aurora Endpoint Defense API (the former
Cylance Protect/Optics API). It reads alerts, detections and devices, and lets a playbook set a
detection's status or comment from a FortiSOAR case.

Documentation: https://docs.arcticwolf.com/en/developer-and-oem/aurora-endpoint-defense-api

## Configuration

| Field | Type | Notes |
|---|---|---|
| Region | select | North America (default), Europe-Central, Asia-Pacific North, Asia-Pacific Southeast, South America, US Gov. Each maps to a fixed base URL. |
| Application ID | text | Used as the `sub` claim of the HS256 JWT. |
| Application Secret | password | Used only to sign the JWT locally. Never sent to the API. |
| Tenant ID | text | Used as the `tid` claim of the JWT. |
| Verify SSL | checkbox | Default true. |

Auth: HS256 JWT (claims `exp`, `iat`, `iss=http://cylance.com`, `sub`, `tid`, `jti`) exchanged at
`POST {base}/auth/v2/token` for a bearer access token. The token is cached in memory and the
connector re-authenticates once on a 401. On 429 it waits 60 seconds and retries once.

## Operations

| Operation | Method and path | Scope | Notes |
|---|---|---|---|
| list_alert_groups | GET /alerts/v1/groups | alert:list | cursor pagination; filter by start/end/status/priority/product/device; sort with `-` prefix |
| list_alerts_in_group | GET /alerts/v1/groups/{alertGroupId}/alerts | alert:list | dynamic dropdown of group IDs (apiOperation list_alert_groups) |
| get_alert | GET /alerts/v1/{alertId} | alert:read | |
| list_detections | GET /detections/v2 | opticsdetect:list | page/page_size pagination |
| get_detection | GET /detections/v2/{detection_id}/details | opticsdetect:read | full detail incl. rule, detector, artifacts |
| update_detection | POST /detections/v2/update | opticsdetect:update | exactly one of status or comment |
| delete_detection | DELETE /detections/v2/{detection_id} | opticsdetect:delete | soft delete; requires confirm=true |
| get_device | GET /devices/v2/{deviceId} | device:list | enrichment |
| fetch_alerts_since | GET /alerts/v1/groups (+ per-group alerts) | alert:list | scheduled ingestion; walks cursor to the end; page_cap bounds requests |

## Ingestion

`fetch_alerts_since` takes `start` (ISO 8601 watermark) and walks cursor pagination through alert
groups and the alerts inside them, returning `{alerts, count, alert_groups_scanned, pages_used,
truncated}`. `truncated=true` means `page_cap` was hit and more data remains; pass the newest
detectionTime seen as the next `start`.

## Known gaps (verify live against a tenant)

- The detections list response wrapper key is not documented; the output schema uses `detections`
  as a placeholder alongside the documented `page_number`, `page_size`, `total_number_of_items`,
  `total_pages`.
- The alert:* scopes are required by the alert pages but are absent from the documented scope table.
- Access-token lifetime is not stated; the connector refreshes on 401.
- update_detection has no documented success schema or success codes; the output schema is `{raw: ""}`.
- Success codes per operation are not documented (only 200 is defined).

## Tests

- Offline: `pytest tests/` with mocked HTTP.
- Live: `pytest tests/live/`, skipped unless AW_REGION, AW_APP_ID, AW_APP_SECRET, AW_TENANT_ID are set.

## License

[MIT](LICENSE)
