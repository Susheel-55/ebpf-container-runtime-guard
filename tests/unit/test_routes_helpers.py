"""Unit tests for routes helper functions -- timestamp normalization and JSON-safe serialization.

Lesson from v0.6.7: NaN values in pandas rows passed directly into responses cause json.dumps
to raise "Out of range float values are not JSON compliant", resulting in HTTP 500.
Both alert_detail and queue endpoints hit this issue; this test pins down the behavior.
"""
import math

import pandas as pd
import pytest


def _row_to_dict():
    from server.routes import _row_to_dict as f
    return f


class TestNormTs:
    @pytest.mark.parametrize("raw,expected", [
        ("2026-11-19 22:20:08.926", "2026-11-19T22:20:08.926"),
        ("2026-11-19T22:20:08.926000", "2026-11-19T22:20:08.926"),
        ("2026-11-19T22:20:08", "2026-11-19T22:20:08"),
    ])
    def test_norm(self, raw, expected):
        from server.routes import _norm_ts
        assert _norm_ts(raw) == expected

    def test_events_and_ai_formats_meet(self):
        """events (microseconds) and ai_results (milliseconds) must match after normalization -- otherwise AI alerts can never be correlated."""
        from server.routes import _norm_ts
        assert _norm_ts("2026-11-19T22:24:57.046000") == _norm_ts("2026-11-19T22:24:57.046")


class TestRowToDict:
    def test_nan_becomes_none(self):
        f = _row_to_dict()
        row = pd.Series({"rule": "x", "tier2_confidence": float("nan"),
                         "escalation": None})
        out = f(row)
        assert out["tier2_confidence"] is None
        assert out["escalation"] is None
        assert out["rule"] == "x"

    def test_timestamp_to_str(self):
        """pandas Timestamp must be converted to string, and equal the original value after normalization.

        str(Timestamp) is space-separated ("2026-11-19 22:20:08.926000"),
        which is unified by _norm_ts when sent back by the frontend; this pins down "serializable + normalized equivalence".
        """
        from server.routes import _norm_ts
        f = _row_to_dict()
        row = pd.Series({"timestamp": pd.Timestamp("2026-11-19T22:20:08.926")})
        out = f(row)
        assert isinstance(out["timestamp"], str)
        assert _norm_ts(out["timestamp"]) == "2026-11-19T22:20:08.926"

    def test_result_is_json_serializable(self):
        """Core assertion: rows containing NaN must be json.dumps-serializable after _row_to_dict."""
        import json
        f = _row_to_dict()
        row = pd.Series({"a": float("nan"), "b": pd.NaT, "c": 1, "d": "s"})
        json.dumps(f(row))   # passes if no exception is raised
