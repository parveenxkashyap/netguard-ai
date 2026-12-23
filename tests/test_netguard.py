from datetime import datetime, timedelta, timezone

import pytest

from netguard import AutonomousRemediator, combine_ensemble_probabilities


def test_combine_ensemble_probabilities():
    blended = combine_ensemble_probabilities([0.8, 0.2], [0.6, 0.4], ann_weight=0.5)
    assert blended == [0.7, 0.3]

    with pytest.raises(ValueError):
        combine_ensemble_probabilities([0.5], [0.5, 0.5])

    with pytest.raises(ValueError):
        combine_ensemble_probabilities([0.5], [0.5], ann_weight=1.5)


def test_remediator_blocks_respects_allowlist_and_cooldown():
    remediator = AutonomousRemediator(confidence_threshold=0.85, cooldown_seconds=300)
    t0 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)

    # Benign is allowed
    assert remediator.evaluate("192.168.1.50", "BENIGN", 0.99, now=t0).action == "ALLOW"

    # Allowlisted IP is never auto-blocked
    assert remediator.evaluate("127.0.0.1", "DDoS", 0.99, now=t0).action == "ALERT_ONLY"

    # Low confidence is monitored
    assert remediator.evaluate("10.0.0.5", "PortScan", 0.60, now=t0).action == "MONITOR"

    # High confidence blocks and enters cooldown
    assert remediator.evaluate("10.0.0.5", "DDoS", 0.95, now=t0).action == "BLOCK_IP"
    assert (
        remediator.evaluate("10.0.0.5", "DDoS", 0.95, now=t0 + timedelta(seconds=60)).action
        == "ALREADY_BLOCKED"
    )

    # After cooldown expires, re-evaluates normally
    assert (
        remediator.evaluate("10.0.0.5", "DDoS", 0.95, now=t0 + timedelta(seconds=301)).action
        == "BLOCK_IP"
    )


def test_remediator_rejects_invalid_ip():
    remediator = AutonomousRemediator()
    with pytest.raises(ValueError, match="Invalid IP"):
        remediator.evaluate("not-an-ip", "DDoS", 0.95)


def test_remediator_evaluate_batch():
    remediator = AutonomousRemediator()
    actions = remediator.evaluate_batch(
        [
            ("192.0.2.10", "BENIGN", 0.99),
            ("192.0.2.11", "DDoS", 0.95),
            ("192.0.2.11", "DDoS", 0.95),
        ]
    )
    assert [a.action for a in actions] == ["ALLOW", "BLOCK_IP", "ALREADY_BLOCKED"]


def test_probability_bounds_and_block_management():
    with pytest.raises(ValueError, match="between 0.0 and 1.0"):
        combine_ensemble_probabilities([1.2], [0.5])

    remediator = AutonomousRemediator(cooldown_seconds=100)
    t0 = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
    remediator.evaluate("198.51.100.2", "DDoS", 0.95, now=t0)
    assert remediator.active_blocks(now=t0 + timedelta(seconds=50)) == ["198.51.100.2"]
    assert remediator.active_blocks(now=t0 + timedelta(seconds=150)) == []
    assert remediator.unblock("198.51.100.2") is True
    assert remediator.unblock("198.51.100.2") is False
