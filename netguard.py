from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
from typing import Iterable


THREAT_LABELS = ("BENIGN", "DoS", "DDoS", "PortScan", "BruteForce", "Bot", "Infiltration")


@dataclass(frozen=True)
class RemediationAction:
    source_ip: str
    threat_label: str
    confidence: float
    action: str
    reason: str


def combine_ensemble_probabilities(
    ann_probs: Iterable[float],
    lstm_probs: Iterable[float],
    ann_weight: float = 0.5,
) -> list[float]:
    """Blend ANN and LSTM threat probability vectors into a single ensemble score."""
    if not (0.0 <= ann_weight <= 1.0):
        raise ValueError(f"ann_weight must be between 0 and 1, got {ann_weight}.")
    ann_list = list(ann_probs)
    lstm_list = list(lstm_probs)
    if len(ann_list) != len(lstm_list):
        raise ValueError("ANN and LSTM probability vectors must have the same length.")
    if any(not (0.0 <= p <= 1.0) for p in ann_list + lstm_list):
        raise ValueError("All probabilities must be between 0.0 and 1.0.")
    lstm_weight = 1.0 - ann_weight
    return [
        round(ann_weight * a + lstm_weight * l, 6)
        for a, l in zip(ann_list, lstm_list)
    ]


class AutonomousRemediator:
    """Rule- and confidence-driven remediation engine with allowlist and cooldown guards."""

    def __init__(
        self,
        confidence_threshold: float = 0.85,
        cooldown_seconds: int = 300,
        allowlist: Iterable[str] = ("127.0.0.1", "::1"),
    ) -> None:
        if not (0.0 <= confidence_threshold <= 1.0):
            raise ValueError("confidence_threshold must be between 0 and 1.")
        if cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be non-negative.")

        self.confidence_threshold = confidence_threshold
        self.cooldown = timedelta(seconds=cooldown_seconds)
        self.allowlist = set(allowlist)
        self.blocked_ips: dict[str, datetime] = {}

    def evaluate(
        self,
        source_ip: str,
        threat_label: str,
        confidence: float,
        now: datetime | None = None,
    ) -> RemediationAction:
        """Decide whether to block, alert, or allow traffic from source_ip."""
        try:
            ipaddress.ip_address(source_ip)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {source_ip!r}") from exc

        current_time = now or datetime.now(timezone.utc)

        if threat_label == "BENIGN":
            return RemediationAction(
                source_ip, threat_label, confidence, "ALLOW", "Benign traffic."
            )

        if source_ip in self.allowlist:
            return RemediationAction(
                source_ip,
                threat_label,
                confidence,
                "ALERT_ONLY",
                "IP is in allowlist; skipping automatic block.",
            )

        last_blocked = self.blocked_ips.get(source_ip)
        if last_blocked and (current_time - last_blocked) < self.cooldown:
            return RemediationAction(
                source_ip,
                threat_label,
                confidence,
                "ALREADY_BLOCKED",
                "IP is currently within remediation cooldown.",
            )

        if confidence >= self.confidence_threshold:
            self.blocked_ips[source_ip] = current_time
            return RemediationAction(
                source_ip,
                threat_label,
                confidence,
                "BLOCK_IP",
                f"Confidence {confidence:.2f} >= threshold {self.confidence_threshold:.2f}.",
            )

        return RemediationAction(
            source_ip,
            threat_label,
            confidence,
            "MONITOR",
            f"Confidence {confidence:.2f} below auto-block threshold.",
        )

    def evaluate_batch(
        self, events: Iterable[tuple[str, str, float]]
    ) -> list[RemediationAction]:
        """Evaluate a sequence of (source_ip, threat_label, confidence) events."""
        return [
            self.evaluate(ip, label, conf) for ip, label, conf in events
        ]

    def active_blocks(self, now: datetime | None = None) -> list[str]:
        """Return currently blocked IPs whose cooldown has not yet expired."""
        current_time = now or datetime.now(timezone.utc)
        return [
            ip
            for ip, blocked_at in self.blocked_ips.items()
            if (current_time - blocked_at) < self.cooldown
        ]

    def unblock(self, source_ip: str) -> bool:
        """Remove an IP from the active block map. Returns True if it was present."""
        return self.blocked_ips.pop(source_ip, None) is not None


def main() -> None:
    remediator = AutonomousRemediator(confidence_threshold=0.85, cooldown_seconds=300)
    sample_events = [
        ("192.168.1.10", "BENIGN", 0.99),
        ("127.0.0.1", "DDoS", 0.96),
        ("203.0.113.42", "PortScan", 0.72),
        ("203.0.113.42", "DDoS", 0.94),
        ("203.0.113.42", "DDoS", 0.91),
    ]
    for action in remediator.evaluate_batch(sample_events):
        print(
            f"[{action.action}] {action.source_ip} ({action.threat_label}, "
            f"conf={action.confidence:.2f}) -> {action.reason}"
        )


if __name__ == "__main__":
    main()
