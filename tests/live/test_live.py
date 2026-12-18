"""Live tests against a real Aurora tenant.

Skipped unless AW_REGION, AW_APP_ID, AW_APP_SECRET and AW_TENANT_ID are set.
Never run with real credentials in CI. These tests create no data; they only
read (list/get) and, for update_detection, do nothing unless
AW_LIVE_DETECTION_ID is also set.
"""
import os
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    not all(os.environ.get(k) for k in ("AW_REGION", "AW_APP_ID", "AW_APP_SECRET", "AW_TENANT_ID")),
    reason="AW_REGION/AW_APP_ID/AW_APP_SECRET/AW_TENANT_ID not set; skipping live tests",
)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "arctic-wolf-aurora"))

from conftest import load_operations  # noqa: E402

ops = load_operations()

CONFIG = {
    "region": os.environ.get("AW_REGION", "North America"),
    "application_id": os.environ.get("AW_APP_ID", ""),
    "application_secret": os.environ.get("AW_APP_SECRET", ""),
    "tenant_id": os.environ.get("AW_TENANT_ID", ""),
    "verify_ssl": True,
}


def test_live_check_health():
    assert ops.check_health(CONFIG) is True


def test_live_list_alert_groups():
    result = ops.list_alert_groups(CONFIG, {"max": 1})
    assert isinstance(result, dict)


def test_live_list_detections():
    result = ops.list_detections(CONFIG, {"page": 1, "page_size": 1})
    assert isinstance(result, dict)


def test_live_fetch_alerts_since():
    result = ops.fetch_alerts_since(CONFIG, {"start": "2000-01-01T00:00:00Z", "page_cap": 1})
    assert result["pages_used"] == 1


@pytest.mark.skipif(not os.environ.get("AW_LIVE_DETECTION_ID"),
                    reason="AW_LIVE_DETECTION_ID not set; refusing to modify a detection")
def test_live_update_detection_comment():
    result = ops.update_detection(CONFIG, {"detection_id": os.environ["AW_LIVE_DETECTION_ID"],
                                           "comment": "connector live-test comment"})
    assert isinstance(result, dict)
