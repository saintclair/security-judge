# Security Judge Prototype 🛡️

This repository contains the functional prototype of the **Security Judge**, an AI observability module designed to detect vulnerabilities, secret leaks, and malicious injections in LLM outputs in real-time.

## 🚀 Overview

For enterprises deploying AI, performance is only half the equation. The other half is **security**. This module acts as a high-performance guardrail that analyzes every AI response before it reaches the end-user or the system logs.

### Core Features (Heuristic Engine)
- **Leak Detection**: Pattern matching for cloud credentials (AWS, Stripe, API Keys, Bearer Tokens).
- **Entropy Analysis**: Detection of high-entropy strings (potential encryption keys or tokens) that don't follow fixed patterns.
- **SQL Injection Guard**: Advanced filters to detect malicious patterns in code-generation models.
- **PII & Data Privacy**: Identification of sensitive data (Emails, Private Keys, SSNs).

## 🛠️ Hybrid Architecture & Roadmap

This prototype is built with a **hybrid** approach:
1. **Native Layer (Current)**: High-performance Python engine for instant feedback (<200ms).
2. **Audit Layer (Roadmap)**: Engineered to integrate with **TruffleHog** or **Gitleaks** for active credential verification and zero-false-positive validation.

## 📦 Installation

Built with **Python 3.14** and **Pydantic V2** for strict typing and performance.

```bash
# Clone the repository
git clone [https://github.com/saintclair/security-judge.git](https://github.com/saintclair/security-judge.git)
cd security-judge

# Install uv (if there isn't)
curl -LsSf https://astral.sh/uv/install.sh | sh

# Create a virtual environment
uv venv env --python=3.14
source env/bin/activate

# Install dependencies
uv pip install -r requirements.txt
