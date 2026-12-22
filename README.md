# 🛡️ NetGuard AI – Autonomous Network Defense Platform

[![CI](https://github.com/parveenxkashyap/netguard-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/parveenxkashyap/netguard-ai/actions/workflows/ci.yml)

An advanced machine learning project designed to detect, classify, and autonomously respond to cybersecurity threats in real-time. This Autonomous Network Defense Platform combines deep learning, classic ML, and autonomous logic to secure networks with minimal human intervention.

---

## 🧰 Technologies & Libraries Used

- Python
- TensorFlow / Keras
- Scikit-learn
- Pandas
- LSTM (Long Short-Term Memory)
- Artificial Neural Networks (ANN)
- Decision Tree Classifier
- Matplotlib / Seaborn (for dashboard & monitoring)

---

## 🚨 Key Features

- **Real-time Threat Detection**  
  Built an ensemble deep learning model combining **ANN and LSTM**, achieving **96.5% test accuracy** on network traffic classification tasks.

- **Attack Classification**  
  Integrated a **Decision Tree classifier** to automatically identify and label different types of network threats.

- **Autonomous Remediation (Self-Healing Logic)**  
  Designed rule-based and ML-driven logic to automatically contain and respond to detected threats, reducing the need for manual intervention.

- **Monitoring Dashboard**  
  Developed a **real-time visual interface** to display ongoing threat detection metrics and system health status using live graphs and alerts.

---

## 🧪 Evaluation Metrics

- Accuracy: **96.5%**
- Precision, Recall, F1-Score (per threat class)
- Confusion Matrix & ROC Curves
- System recovery time post-attack

---

## 🚀 Quick Start & Testing

```bash
pip install -r requirements.txt
python netguard.py
pytest -v tests
```