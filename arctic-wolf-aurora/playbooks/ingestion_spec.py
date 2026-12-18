#!/usr/bin/env python3
"""Generate playbooks/ingestion.yaml: the Data Ingestion Wizard collection for Arctic Wolf Aurora.

Built from fsr_playbooks.ingestion_template (Init Macros, Fetch, Ingest). Nothing here is hand-written
playbook logic: the spec only says which connector operation to call and how an Aurora alert maps to a
FortiSOAR alert.

* Fetch calls ONE connector op, fetch_alerts_since, with the watermark as ``start``. The op walks the alert
  groups and the alerts inside each group by cursor, and puts the group's title, priority, product and type
  on each alert as flat fields (alert_title, alert_priority, alert_product, alert_type).
* Create Record upserts on sourceId ("aw-" plus the Aurora alertId), so re-reading a window never duplicates.
  State and status are create-only: an analyst's triage in FortiSOAR is never reset by a re-read.
* Maximum Records Per Run is a hard cap: a window over it fails the run instead of silently truncating.

Regenerate with the framework's interpreter (it owns the template and the YAML dumper):

    ~/PycharmProjects/fsr-playbook-framework/.venv/bin/python playbooks/ingestion_spec.py

Then run ``python3 playbooks/build.py`` to compile the YAML into playbooks.json.
"""
from __future__ import annotations

import json
import pathlib
import sys

import yaml
from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, ingestion_template

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = HERE / "ingestion.yaml"
INFO = ROOT / "info.json"

CONNECTOR = "arctic-wolf-aurora"
LABEL = "Arctic Wolf Aurora"
INGESTION_COLLECTION_NAME = "Sample - Arctic Wolf Aurora Ingestion - 1.0.2"

# Aurora alert group priority (documented values) -> FortiSOAR Severity.
SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Low",
}

SAMPLE_ALERT = {
    "alertId": "00000000-0000-4000-8000-000000000001",
    "alertGroupId": "00000000-0000-4000-8000-0000000000aa",
    "alert_title": "Suspicious PowerShell execution (preview)",
    "alert_priority": "high",
    "alert_product": "edr",
    "alert_type": "behavioral",
    "detectionTime": "2026-01-01T00:00:00Z",
    "processedTime": "2026-01-01T00:00:05Z",
    "status": "new",
    "device": {
        "deviceId": "00000000-0000-4000-8000-0000000000bb",
        "hostname": "sample-host",
        "networkInterfaces": [{"ipAddress": "198.51.100.10"}],
    },
    "user": {"username": "sample.user", "emailAddress": "sample.user@example.invalid"},
    "tenantId": "00000000-0000-4000-8000-0000000000cc",
}

NAME_TEMPLATE = (
    "{{ vars.item.alert_title | default('Aurora alert ' ~ (vars.item.alertId | default('', true) | string), true) "
    "| truncate(250) }}"
)

DESCRIPTION_TEMPLATE = (
    "Arctic Wolf Aurora alert {{ vars.item.alertId | default('', true) }} "
    "(group {{ vars.item.alertGroupId | default('', true) }}), product "
    "{{ vars.item.alert_product | default('', true) }}, device "
    "{{ (vars.item.device | default({}, true)).hostname | default('', true) }}."
)

EXTRA_FIELDS = {
    "sourceTool": "Arctic Wolf Aurora",
    "subSource": "{{ vars.item.alert_product | default('', true) }}",
    "hostName": "{{ (vars.item.device | default({}, true)).hostname | default('', true) }}",
    "hostIP": ("{{ ((vars.item.device | default({}, true)).networkInterfaces | default([], true) "
               "| map(attribute='ipAddress') | list | first) | default('', true) }}"),
    "alertDetectionDate": "{{ vars.item.detection_epoch | default('', true) }}",
}

FETCH_DESCRIPTION = (
    "Reads the last-pull-time watermark and fetches the Aurora alerts detected since then "
    "(fetch_alerts_since). The op walks alert groups and the alerts in each group by cursor and "
    "returns every alert with its group's title, priority, product and type as flat fields."
)

FETCH_COMMENT = (
    "fetch_alerts_since on Arctic Wolf Aurora: start is the watermark (or now minus the backfill on a "
    "cold start). The Alerts API documents start and end as the query time range but not which "
    "timestamp they filter, so Create Record upserts on sourceId and a re-read of a window is safe. "
    "The op stops at its page cap and reports truncated; Maximum Records Per Run is a hard cap the "
    "run refuses to exceed. Status and state are create-only, so local triage is never reset."
)

FETCH_PARAMS = {
    "start": "{{ vars.window_from }}",
    "page_cap": "50",
}


def build_spec(version: str) -> IngestionSpec:
    return IngestionSpec(
        slug=CONNECTOR,
        label=LABEL,
        module="alerts",
        source_id_field="alertId",
        source_id_prefix="aw-",
        records_path="alerts",
        name_template=NAME_TEMPLATE,
        description_template=DESCRIPTION_TEMPLATE,
        extra_fields=EXTRA_FIELDS,
        severity_field="alert_priority",
        severity_map=SEVERITY_MAP,
        default_severity="Medium",
        sample_record=SAMPLE_ALERT,
        backfill_days=1,
        max_items=2000,
        lag_seconds=60,
        version=version,
        # pinned, not version-derived: the wizard binds its source to this collection NAME.
        collection=INGESTION_COLLECTION_NAME,
        fetch_connector=CONNECTOR,
        fetch_operation="fetch_alerts_since",
        fetch_params=FETCH_PARAMS,
        fetch_description=FETCH_DESCRIPTION,
        fetch_comment=FETCH_COMMENT,
    )


def render() -> str:
    version = json.loads(INFO.read_text())["version"]
    doc = ingestion_template(build_spec(version))
    header = (
        f"# Data ingestion playbooks for {LABEL} ({CONNECTOR}).\n"
        "# Generated by playbooks/ingestion_spec.py from fsr_playbooks.ingestion_template.\n"
        "# Fetch is the connector's fetch_alerts_since operation; Create Record upserts alerts on\n"
        "# sourceId (aw- plus the Aurora alertId).\n\n"
    )
    return header + yaml.dump(doc, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100)


def main() -> int:
    OUT.write_text(render(), encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
