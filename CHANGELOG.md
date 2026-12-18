# Changelog

## 1.0.2 (2026-12-18)

- Same code as 1.0.1: re-release so a tenant that already held a half-registered 1.0.1 agent install gets a clean one.

## 1.0.1 (2026-12-18)

- Ingestion no longer fails on alert creation: the detection time is mapped from a new `detection_epoch` field (epoch seconds), because FortiSOAR datetime fields reject ISO strings.

## 1.0.0 (2026-12-17)

- Initial release.
- Data Ingestion playbook set (Init Macros, Fetch, Ingest), generated from playbooks/ingestion_spec.py.
- fetch_alerts_since fails instead of returning a partial window when the page cap is hit (allow_partial opts out), so the ingestion watermark never skips unread alerts.
- update_detection accepts any case for status and names the allowed values.
- Region "Custom URL" with a Server URL field, for a corporate proxy or a test double.
- Operations: list_alert_groups, list_alerts_in_group, get_alert, list_detections, get_detection, update_detection, delete_detection (soft delete), get_device, fetch_alerts_since (scheduled ingestion with cursor pagination and a page cap).
- Auth: HS256 JWT (standard library only) exchanged at /auth/v2/token; access token cached in memory, re-authenticated once on 401; 429 waits 60 seconds and retries once.
- Known gaps: detections list wrapper key and access-token lifetime are not documented by the vendor (verify live).
