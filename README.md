![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![Semgrep](https://img.shields.io/badge/Semgrep-SAST-green?logo=semgrep&logoColor=white)
![Ollama](https://img.shields.io/badge/Ollama-LLM-purple?logo=ollama&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-yellow.svg)
![GitHub Actions](https://img.shields.io/badge/CI-GitHub%20Actions-blue?logo=githubactions&logoColor=white)

# AI-Powered Vulnerability Triage Engine

A tool that scans code for vulnerabilities and uses local AI (Ollama) to prioritize them based on business context—inspired by Yoni Ramon's work at Tesla and his startup, Pi.

## How It Works

1. Semgrep scans your codebase for security flaws.
2. Ollama re-ranks findings using a custom business_context.json.
3. Outputs a JSON report with actionable remediation steps.

## Quick Start

```bash
cd ai-vuln-triage
python3 -m venv venv --without-pip
source venv/bin/activate
curl -sSL https://bootstrap.pypa.io/get-pip.py | python
pip install semgrep requests python-dotenv
brew services start ollama
ollama pull llama3.1:8b
python triage_engine.py
```

## Customizing Business Context

Edit business_context.json to define your crown jewels, critical modules, and deprioritized areas.

## Example Output

```
🔥 HIGHEST: /app/auth/login.py - sql injection
   Reason: Exposes user credentials
   Fix: Use parameterized queries
```

## Dependencies

- Semgrep
- Ollama
- Python 3.10+

## License

MIT
