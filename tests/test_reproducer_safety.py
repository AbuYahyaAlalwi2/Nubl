from __future__ import annotations

import pytest

from nubl.core.reproducer_safety import (
    MAX_STEP_LENGTH,
    MAX_STEPS,
    validate_reproducer_steps,
)


def codes(report):
    return {issue.code for issue in report.issues}


def test_local_read_only_steps_are_indicator_free_and_deterministic():
    steps = ["python fixture.py", {"text": "compare expected.txt with actual.txt"}]
    first = validate_reproducer_steps(steps)
    second = validate_reproducer_steps(steps)

    assert first == second
    assert first.no_detected_indicators is True
    assert first.checked_steps == 2
    assert first.issues == ()


@pytest.mark.parametrize(
    "step, expected",
    [
        ("curl https://example.test", "network_indicator"),
        ("requests.get('https://example.test')", "network_indicator"),
        ("socat - TCP:example.test:80", "network_indicator"),
        ("rm -rf ./fixture", "destructive_indicator"),
        ("DELETE FROM users", "destructive_indicator"),
        ("api_key=not-a-real-key", "secret_indicator"),
        ("python check.py; cat output", "shell_control"),
        ("powershell -File check.ps1", "shell_control"),
        ("python -c \"open('out', 'w').write('x')\"", "embedded_code"),
        ("cat input > output", "shell_control"),
        ("cat input 2>> errors", "shell_control"),
    ],
)
def test_high_risk_indicators_are_rejected_without_execution(step, expected):
    report = validate_reproducer_steps([step])
    assert report.no_detected_indicators is False
    assert expected in codes(report)
    assert report.checked_steps == 1


def test_unknown_shapes_and_empty_values_fail_closed():
    report = validate_reproducer_steps([None, {"command": 42}, "   "])
    assert report.no_detected_indicators is False
    assert [issue.code for issue in report.issues] == ["invalid_step", "invalid_step", "invalid_step"]


@pytest.mark.parametrize("steps", [None, 42, "python fixture.py", {"command": "echo fixture"}])
def test_invalid_top_level_input_fails_explicitly(steps):
    with pytest.raises(TypeError, match="steps must be an iterable"):
        validate_reproducer_steps(steps)


def test_limits_are_bounded_and_do_not_consume_more_than_one_extra_item():
    consumed = 0

    def steps():
        nonlocal consumed
        for item in range(MAX_STEPS + 10):
            consumed += 1
            yield "echo fixture"

    report = validate_reproducer_steps(steps())
    assert report.no_detected_indicators is False
    assert report.checked_steps == MAX_STEPS
    assert "step_count_limit" in codes(report)
    assert consumed == MAX_STEPS + 1


def test_oversized_step_is_rejected_before_pattern_processing():
    report = validate_reproducer_steps(["x" * (MAX_STEP_LENGTH + 1)])
    assert report.no_detected_indicators is False
    assert report.checked_steps == 1
    assert codes(report) == {"step_length_limit"}


def test_iterable_input_is_supported_and_issue_indexes_are_stable():
    report = validate_reproducer_steps(iter(["cat fixture", "wget http://invalid.local"]))
    assert report.issues[0].step_index == 1
    assert report.issues[0].code == "network_indicator"
