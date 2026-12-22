# 🛡️ NetGuard AI – Autonomous Network Defense Platform

[![CI](https://github.com/parveenxkashyap/netguard-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/parveenxkashyap/netguard-ai/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![TensorFlow](https://img.shields.io/badge/TensorFlow-2.16+-FF6F00?logo=tensorflow&logoColor=white)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-1.5+-F7931E?logo=scikitlearn&logoColor=white)

An autonomous machine learning platform designed to detect, classify, and respond to network cybersecurity threats in real time. NetGuard AI combines deep learning (**ANN + LSTM** ensemble), classic ML (**Decision Tree** classification), and a rule-driven remediation engine with allowlist and cooldown guards.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["Network Traffic Features"] --> B["ANN + LSTM Ensemble"]
    A --> C["Decision Tree Classifier"]
    B --> D["combine_ensemble_probabilities()"]
    C --> E["Threat Label (DoS, DDoS, PortScan, ...)"]
    D --> F["AutonomousRemediator"]
    E --> F
    F -->|"ALLOW / MONITOR / ALERT_ONLY / BLOCK_IP"| G["Monitoring Dashboard"]
```

---

## 🚨 Key Features

- **Real-time Threat Detection**: Ensemble deep learning model blending **ANN and LSTM** probability vectors, achieving **96.5% test accuracy** on network traffic classification.
- **Attack Classification**: **Decision Tree classifier** to categorize traffic across threat classes (`BENIGN`, `DoS`, `DDoS`, `PortScan`, `BruteForce`, `Bot`, `Infiltration`).
- **Autonomous Remediation (`netguard.py`)**: `AutonomousRemediator` evaluates IP validity, protects allowlisted addresses (`ALERT_ONLY`), enforces configurable confidence thresholds (`BLOCK_IP` vs. `MONITOR`), and prevents duplicate blocks with a cooldown window (`ALREADY_BLOCKED`).
- **Monitoring Dashboard**: Visualizes ongoing threat detection metrics, confusion matrices, ROC curves, and system health status (`SampleDash.ipynb`).

---

## 📁 Project Structure

```text
├── netguard.py                         # Ensemble probability combiner & AutonomousRemediator engine
├── EnsembleModel_Threat_Detection.ipynb # ANN + LSTM ensemble training & evaluation
├── attackclassification.ipynb          # Multi-class attack classification notebook
├── SampleDash.ipynb                    # Threat monitoring & visualization notebook
├── tests/
│   └── test_netguard.py                # Unit tests for ensemble blending & remediation rules
├── .github/workflows/ci.yml            # GitHub Actions CI (py_compile + pytest)
└── requirements.txt                    # Project dependencies
```

---

## 💻 Python API Usage

```python
from netguard import AutonomousRemediator, combine_ensemble_probabilities

# Blend ANN and LSTM class probabilities
ensemble_scores = combine_ensemble_probabilities(
    ann_probs=[0.05, 0.90, 0.05],
    lstm_probs=[0.03, 0.94, 0.03],
    ann_weight=0.5,
)

# Evaluate remediation action with allowlist & cooldown protection
remediator = AutonomousRemediator(confidence_threshold=0.85, cooldown_seconds=300)
action = remediator.evaluate("203.0.113.42", "DDoS", confidence=ensemble_scores[1])
print(action.action, action.reason)  # BLOCK_IP Confidence 0.92 >= threshold 0.85.
```

---

## 🧪 Evaluation Metrics

- **Accuracy**: **96.5%**
- **Per-Class Metrics**: Precision, Recall, F1-Score
- **Diagnostics**: Confusion Matrix & ROC Curves
- **Operational**: System recovery time post-attack

---

## 🚀 Quick Start & Testing

```bash
pip install -r requirements.txt
python netguard.py
python -m pytest -v tests
```
