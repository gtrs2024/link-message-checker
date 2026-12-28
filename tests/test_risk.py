"""The score, the labels, and what happens when checks are missing."""
import json
from pathlib import Path

import pytest

from app import scan
from app.checks.calibration import stretch
from app.checks.finding import FAILED, Finding
from app.risk import decide, label_for, raw_score


def test_the_example_in_the_brief():
    assert decide(0.7, 0.8, 0.6).score == 92


@pytest.mark.parametrize("score, label", [(0, "none"), (30, "none"), (31, "suspicious"), (60, "suspicious"), (61, "high"), (100, "high")])
def test_labels(score, label):
    assert label_for(score) == label


def test_round_first_then_label():
    assert (decide(0.3395).score, decide(0.3395).label) == (31, "suspicious")        # 30.555 rounds to 31


def test_missing_checks_are_left_out():
    assert decide(0.5).score == decide(0.5, None, None).score == 45
    assert decide(None, None, None).label == "unknown"


def test_blocklist_minimum():
    assert decide(0.0, 0.0, listed=True).score == 95


def test_failures_never_look_good():
    r = decide(0.1, 0.0, age_and_lists_failed=True, any_failed=True)
    assert r.label == "unknown" and r.partial
    assert decide(0.9, 0.5, age_and_lists_failed=True).label == "high"
    assert decide(0.1, any_failed=True).partial


def test_a_shortened_link_is_not_called_clean(lists, registry):
    r = scan.scan_url("https://bit.ly/abc")
    assert (r["label"], r["advice"], r["partial"]) == ("unknown", "hidden", False)
    assert scan.scan_message("Hello, the class notes are here: https://bit.ly/abc")["advice"] == "hidden"


def test_more_risk_never_lowers_the_score():
    steps = [i / 10 for i in range(11)]
    for other in steps:
        for a, b in zip(steps, steps[1:]):
            assert raw_score(a, other, other) <= raw_score(b, other, other)
    for kind in ("url", "email"):
        values = [stretch(kind, i / 200) for i in range(201)]
        assert values == sorted(values) and values[0] == 0 and values[-1] <= 1


def test_weights_are_never_shown():
    assert "weight" not in Finding("age", "age_new", FAILED, 0.4).public()
    assert "0.4" not in json.dumps(Finding("age", "age_new", FAILED, 0.4).public())


def test_mixed_message_uses_the_riskiest_link(lists, registry):
    r = scan.scan_message("Notes are at https://www.wikipedia.org/wiki/India and also http://listed.example/login ok")
    assert r["subject"]["worst_domain"] == "listed[.]example" and r["score"] >= 95


def test_paste_box_tells_links_from_messages(registry):
    assert scan.scan_anything("https://a.example/")["kind"] == "url"
    assert scan.scan_anything("Please call me when you get home")["kind"] == "email"
    for text, code in (("hello", "no_domain"), ("javascript:alert(1)", "scheme"), (" ", "empty")):
        with pytest.raises(ValueError) as error:
            scan.scan_anything(text)
        assert error.value.code == code


def test_published_figures_belong_to_the_installed_model():
    models = Path(__file__).resolve().parents[1] / "models"
    metrics = json.loads((models / "metrics.json").read_text())
    assert metrics["version"] == scan.model_version()
    x = metrics["links"]["test"]
    assert x["recall"] == round(x["true_positive"] / (x["true_positive"] + x["false_negative"]), 4)
    assert x["false_positive_rate"] == round(x["false_positive"] / (x["false_positive"] + x["true_negative"]), 4)
