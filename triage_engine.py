import subprocess
import json
import os
import requests
from dotenv import load_dotenv

load_dotenv()

TARGET_CODEBASE = "./vulnerable_app"
BUSINESS_CONTEXT_FILE = "business_context.json"
OUTPUT_REPORT = "prioritized_findings.json"

AI_PROVIDER = os.getenv("AI_PROVIDER", "ollama")
OLLAMA_MODEL = "llama3.1:8b"
OPENAI_MODEL = "gpt-4"
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")

def run_semgrep_scan():
    print("[*] Running Semgrep scan on target codebase...")
    try:
        result = subprocess.run(
            ["semgrep", "--config", "auto", TARGET_CODEBASE, "--json"],
            capture_output=True,
            text=True,
            timeout=120
        )
        if result.stdout:
            return json.loads(result.stdout)
        else:
            print("[!] No output from Semgrep. Check if the path is correct.")
            return None
    except subprocess.TimeoutExpired:
        print("[!] Semgrep scan timed out.")
        return None
    except Exception as e:
        print(f"[!] Error running Semgrep: {e}")
        return None

def load_business_context():
    try:
        with open(BUSINESS_CONTEXT_FILE, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print("[!] business_context.json not found. Using default empty context.")
        return {"crown_jewels": [], "critical_modules": [], "deprioritized_areas": []}

def build_prompt(findings, context):
    limited_findings = findings.get("results", [])[:20]
    findings_json = json.dumps(limited_findings, indent=2)
    
    prompt = f"""
You are a senior security architect assisting a DevOps team. 
You have scanned their codebase and found the following security vulnerabilities (in JSON format):

{findings_json}

Here is the business context of this application (crown jewels, critical modules, and low-priority areas):
{json.dumps(context, indent=2)}

**Your Task:**
Re-rank these vulnerabilities. Do not just look at the CVSS score. Prioritize them based on:
1. If the vulnerable file is in a 'critical_module' -> mark as HIGHEST.
2. If the vulnerability exposes a 'crown_jewel' (like PII or payment) -> mark as HIGHEST.
3. If the vulnerability is in a 'deprioritized_area' -> mark as LOW.
4. Provide a concise, actionable remediation suggestion for each.

Return your answer as a JSON array of objects. Each object must have: 
{{"vulnerability_id": "finding.check_id", "file": "path", "priority": "HIGHEST|HIGH|MEDIUM|LOW", "business_reason": "Why this matters to the CEO", "remediation": "One-sentence fix"}}
Only return the JSON array, no other text.
"""
    return prompt

def call_ollama(prompt):
    print("[*] Sending to Ollama...")
    url = "http://localhost:11434/api/generate"
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json"
    }
    try:
        response = requests.post(url, json=payload)
        if response.status_code == 200:
            data = response.json()
            return json.loads(data['response'])
        else:
            print(f"[!] Ollama error: {response.text}")
            return None
    except Exception as e:
        print(f"[!] Error calling Ollama: {e}")
        return None

def call_openai(prompt):
    print("[*] Sending to OpenAI...")
    from openai import OpenAI
    client = OpenAI(api_key=OPENAI_API_KEY)
    try:
        completion = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"},
            temperature=0.2
        )
        return json.loads(completion.choices[0].message.content)
    except Exception as e:
        print(f"[!] Error calling OpenAI: {e}")
        return None

def save_report(prioritized_list):
    # If it's a dict (single item), wrap in a list
    if isinstance(prioritized_list, dict):
        prioritized_list = [prioritized_list]
    # If it's a string, try to parse as JSON
    elif isinstance(prioritized_list, str):
        try:
            parsed = json.loads(prioritized_list)
            if isinstance(parsed, dict):
                prioritized_list = [parsed]
            elif isinstance(parsed, list):
                prioritized_list = parsed
            else:
                prioritized_list = [{"error": "Unexpected response", "raw": prioritized_list}]
        except Exception:
            prioritized_list = [{"error": "Failed to parse", "raw": prioritized_list}]
    # If it's a list, ensure each item is a dict
    elif isinstance(prioritized_list, list):
        for i, item in enumerate(prioritized_list):
            if not isinstance(item, dict):
                prioritized_list[i] = {"raw": str(item)}
    else:
        prioritized_list = [{"error": "Unknown type", "raw": str(prioritized_list)}]

    with open(OUTPUT_REPORT, 'w') as f:
        json.dump(prioritized_list, f, indent=2)
    print(f"[✓] Report saved to {OUTPUT_REPORT}")

    print("\n" + "="*60)
    print("YONI-STYLE PRIORITIZED VULNERABILITIES")
    print("="*60)
    for item in prioritized_list:
        if not isinstance(item, dict):
            print(f"[!] Skipping non-dict item: {item}")
            continue
        priority = item.get('priority', 'UNKNOWN')
        symbol = "🔥" if priority == "HIGHEST" else "⚠️" if priority == "HIGH" else "📌" if priority == "MEDIUM" else "💤"
        print(f"{symbol} {priority}: {item.get('file', 'N/A')} - {item.get('vulnerability_id', 'N/A')}")
        print(f"   Reason: {item.get('business_reason', 'N/A')}")
        print(f"   Fix: {item.get('remediation', 'N/A')}\n")

if __name__ == "__main__":
    scan_data = run_semgrep_scan()
    if not scan_data or len(scan_data.get('results', [])) == 0:
        print("[!] No vulnerabilities found or scan failed. Exiting.")
        exit(0)
    
    print(f"[*] Found {len(scan_data['results'])} potential issues.")
    context = load_business_context()
    prompt = build_prompt(scan_data, context)
    
    if AI_PROVIDER == "ollama":
        prioritized = call_ollama(prompt)
    else:
        prioritized = call_openai(prompt)
    
    if not prioritized:
        print("[!] AI did not return a valid response. Saving raw scan as fallback.")
        prioritized = scan_data.get('results', [])
    
    save_report(prioritized)
