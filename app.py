"""
Rug Shield — AI-Powered Smart Contract Auditor
Analyzes Ethereum contracts for rug pull risks, honeypots, and ownership red flags.
"""

import os
import re
import json
import hashlib
from datetime import datetime
from flask import Flask, render_template, jsonify, request
from flask_cors import CORS
from dotenv import load_dotenv
import requests

load_dotenv()

app = Flask(__name__)
CORS(app)

ETHERSCAN_API_KEY = os.getenv("ETHERSCAN_API_KEY", "YourApiKeyToken")
ETHERSCAN_BASE = "https://api.etherscan.io/api"

# ─── Risk Pattern Database ─────────────────────────────────────────────

HONEYPOT_PATTERNS = [
    {
        "pattern": r"function\s+transfer\s*\([^)]*\).*?(?:require|if)\s*\(.*?msg\.sender\s*==\s*owner",
        "name": "Owner-Only Transfer",
        "severity": "critical",
        "desc": "Transfer function restricted to owner only — classic honeypot."
    },
    {
        "pattern": r"blacklist\[.*?\]",
        "name": "Blacklist Mapping",
        "severity": "high",
        "desc": "Contract has blacklist mechanism — can block specific sellers."
    },
    {
        "pattern": r"function\s+(?:setFee|updateFee|changeFee)\s*\([^)]*\).*?(?:onlyOwner|require\s*\(.*?owner)",
        "name": "Mutable Fee",
        "severity": "high",
        "desc": "Owner can change fees at will — risk of 100% sell tax."
    },
    {
        "pattern": r"maxTxAmount\s*=\s*0|maxTransactionAmount\s*=\s*0",
        "name": "Zero Max Transaction",
        "severity": "critical",
        "desc": "Max transaction set to zero — blocks all trades."
    },
    {
        "pattern": r"function\s+(?:pause|unpause|halt)\s*\(",
        "name": "Pausable Contract",
        "severity": "medium",
        "desc": "Contract can be paused — trading can be frozen."
    },
    {
        "pattern": r"selfdestruct|self\.destruct|suicide\s*\(",
        "name": "Self-Destruct",
        "severity": "critical",
        "desc": "Contract has self-destruct — can be permanently destroyed."
    },
    {
        "pattern": r"delegatecall\s*\(",
        "name": "Delegate Call",
        "severity": "high",
        "desc": "Uses delegatecall — can execute arbitrary external code."
    },
    {
        "pattern": r"function\s+setSwapAndLiquify\s*\(|swapAndLiquifyEnabled\s*=\s*false",
        "name": "Swap Control",
        "severity": "medium",
        "desc": "Owner controls swap/liquify — can disable auto-liquidity."
    },
    {
        "pattern": r"_balances\[.*?\]\s*=\s*0|balanceOf\[.*?\]\s*=\s*0",
        "name": "Balance Zeroing",
        "severity": "critical",
        "desc": "Can directly zero out holder balances."
    },
    {
        "pattern": r"function\s+(?:mint|_mint)\s*\([^)]*\).*?(?:public|external)",
        "name": "Public Mint",
        "severity": "high",
        "desc": "Anyone can mint tokens — infinite supply risk."
    },
    {
        "pattern": r"hidden\s*owner|undisclosed|backdoor",
        "name": "Hidden Owner Reference",
        "severity": "critical",
        "desc": "Code comments reference hidden ownership or backdoors."
    },
    {
        "pattern": r"tx\.origin",
        "name": "tx.origin Usage",
        "severity": "medium",
        "desc": "Uses tx.origin for auth — vulnerable to phishing attacks."
    },
]

OWNERSHIP_PATTERNS = [
    {
        "pattern": r"onlyOwner",
        "name": "Owner-Restricted Functions",
        "category": "access"
    },
    {
        "pattern": r"renounceOwnership",
        "name": "Renounce Ownership Available",
        "category": "positive"
    },
    {
        "pattern": r"transferOwnership",
        "name": "Transfer Ownership",
        "category": "access"
    },
    {
        "pattern": r"Ownable",
        "name": "OpenZeppelin Ownable",
        "category": "library"
    },
    {
        "pattern": r"AccessControl",
        "name": "Access Control (Role-Based)",
        "category": "positive"
    },
    {
        "pattern": r"TimelockController|Timelock",
        "name": "Timelock",
        "category": "positive"
    },
    {
        "pattern": r"MultiSig|GnosisSafe",
        "name": "Multi-Signature",
        "category": "positive"
    },
]

# ─── Analysis Engine ────────────────────────────────────────────────────

def fetch_contract_source(address):
    """Fetch verified contract source from Etherscan."""
    try:
        resp = requests.get(ETHERSCAN_BASE, params={
            "module": "contract",
            "action": "getsourcecode",
            "address": address,
            "apikey": ETHERSCAN_API_KEY
        }, timeout=15)
        data = resp.json()
        
        if data.get("status") == "1" and data.get("result"):
            result = data["result"][0]
            source = result.get("SourceCode", "")
            contract_name = result.get("ContractName", "Unknown")
            compiler = result.get("CompilerVersion", "Unknown")
            verified = bool(source)
            proxy = result.get("Proxy", "0") == "1"
            implementation = result.get("Implementation", "")
            
            return {
                "source": source,
                "contract_name": contract_name,
                "compiler": compiler,
                "verified": verified,
                "proxy": proxy,
                "implementation": implementation
            }
    except Exception as e:
        print(f"Error fetching source: {e}")
    
    return None


def fetch_contract_info(address):
    """Fetch contract balance and transaction count."""
    info = {"balance_eth": 0, "tx_count": 0, "creation_date": None}
    
    try:
        # Get balance
        resp = requests.get(ETHERSCAN_BASE, params={
            "module": "account",
            "action": "balance",
            "address": address,
            "tag": "latest",
            "apikey": ETHERSCAN_API_KEY
        }, timeout=10)
        data = resp.json()
        if data.get("status") == "1":
            info["balance_eth"] = int(data["result"]) / 1e18
        
        # Get tx count
        resp = requests.get(ETHERSCAN_BASE, params={
            "module": "proxy",
            "action": "eth_getTransactionCount",
            "address": address,
            "tag": "latest",
            "apikey": ETHERSCAN_API_KEY
        }, timeout=10)
        data = resp.json()
        if data.get("result"):
            info["tx_count"] = int(data["result"], 16)
            
    except Exception as e:
        print(f"Error fetching info: {e}")
    
    return info


def analyze_source_code(source_code):
    """Run pattern matching analysis on source code."""
    findings = []
    
    # Check honeypot patterns
    for pat in HONEYPOT_PATTERNS:
        matches = re.findall(pat["pattern"], source_code, re.IGNORECASE | re.DOTALL)
        if matches:
            findings.append({
                "type": "honeypot",
                "name": pat["name"],
                "severity": pat["severity"],
                "description": pat["desc"],
                "matches": len(matches)
            })
    
    # Check ownership patterns
    ownership = []
    for pat in OWNERSHIP_PATTERNS:
        if re.search(pat["pattern"], source_code, re.IGNORECASE):
            ownership.append({
                "name": pat["name"],
                "category": pat["category"]
            })
    
    # Additional heuristic checks
    lines = source_code.split("\n")
    total_lines = len(lines)
    
    # Check for obfuscated code
    obfuscated = sum(1 for l in lines if len(l.strip()) > 300 and " " not in l.strip()[:50])
    if obfuscated > 5:
        findings.append({
            "type": "warning",
            "name": "Obfuscated Code",
            "severity": "high",
            "description": f"Found {obfuscated} heavily obfuscated lines — may hide malicious logic.",
            "matches": obfuscated
        })
    
    # Check for external calls
    external_calls = len(re.findall(r"\.(call|send|transfer)\s*\(", source_code))
    if external_calls > 10:
        findings.append({
            "type": "warning",
            "name": "Excessive External Calls",
            "severity": "medium",
            "description": f"{external_calls} external calls found — increases attack surface.",
            "matches": external_calls
        })
    
    # Check contract size
    source_size = len(source_code)
    if source_size > 24576:
        findings.append({
            "type": "info",
            "name": "Large Contract",
            "severity": "low",
            "description": f"Contract is {source_size:,} bytes — exceeds deployment limit.",
            "matches": 1
        })
    
    return findings, ownership


def calculate_risk_score(findings, contract_info, source_data):
    """Calculate overall risk score 0-100."""
    score = 50  # Start neutral
    
    severity_weights = {
        "critical": 25,
        "high": 15,
        "medium": 8,
        "low": 3
    }
    
    # Add risk from findings
    for f in findings:
        if f["type"] == "honeypot":
            score += severity_weights.get(f["severity"], 5)
        elif f["type"] == "warning":
            score += severity_weights.get(f["severity"], 5) * 0.7
    
    # Unverified = huge risk
    if not source_data or not source_data.get("verified"):
        score += 30
    
    # Proxy contract = elevated risk
    if source_data and source_data.get("proxy"):
        score += 10
    
    # Cap at 0-100
    score = max(0, min(100, int(score)))
    
    return score


def get_risk_label(score):
    """Get risk label and color."""
    if score <= 20:
        return "SAFE", "#00ff88"
    elif score <= 40:
        return "LOW RISK", "#88ff00"
    elif score <= 60:
        return "MEDIUM RISK", "#ffaa00"
    elif score <= 80:
        return "HIGH RISK", "#ff6600"
    else:
        return "CRITICAL", "#ff0044"


def analyze_contract(address):
    """Full contract analysis pipeline."""
    # Validate address
    if not re.match(r"^0x[0-9a-fA-F]{40}$", address):
        return {"error": "Invalid Ethereum address format."}
    
    # Fetch data
    source_data = fetch_contract_source(address)
    contract_info = fetch_contract_info(address)
    
    if not source_data:
        return {
            "address": address,
            "error": "Could not fetch contract data. Contract may not be verified on Etherscan.",
            "risk_score": 85,
            "risk_label": "HIGH RISK",
            "risk_color": "#ff6600",
            "verified": False,
            "findings": [{
                "type": "warning",
                "name": "Unverified Contract",
                "severity": "high",
                "description": "Source code not verified — cannot perform static analysis.",
                "matches": 1
            }],
            "ownership": [],
            "contract_info": contract_info
        }
    
    # Analyze
    findings, ownership = analyze_source_code(source_data["source"])
    risk_score = calculate_risk_score(findings, contract_info, source_data)
    risk_label, risk_color = get_risk_label(risk_score)
    
    # Count by severity
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.get("severity", "low")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    return {
        "address": address,
        "contract_name": source_data.get("contract_name", "Unknown"),
        "compiler": source_data.get("compiler", "Unknown"),
        "verified": source_data.get("verified", False),
        "proxy": source_data.get("proxy", False),
        "implementation": source_data.get("implementation", ""),
        "risk_score": risk_score,
        "risk_label": risk_label,
        "risk_color": risk_color,
        "findings": findings,
        "ownership": ownership,
        "severity_counts": severity_counts,
        "contract_info": contract_info,
        "source_lines": len(source_data.get("source", "").split("\n")),
        "source_size": len(source_data.get("source", "")),
    }


# ─── Routes ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json()
    address = data.get("address", "").strip()
    
    if not address:
        return jsonify({"error": "No address provided."}), 400
    
    result = analyze_contract(address)
    return jsonify(result)


@app.route("/api/demo", methods=["GET"])
def api_demo():
    """Return demo analysis for UI testing without API key."""
    return jsonify({
        "address": "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984",
        "contract_name": "UniswapToken",
        "compiler": "v0.8.4+commit.c7e474f2",
        "verified": True,
        "proxy": False,
        "risk_score": 18,
        "risk_label": "SAFE",
        "risk_color": "#00ff88",
        "findings": [],
        "ownership": [
            {"name": "OpenZeppelin Ownable", "category": "library"},
            {"name": "Renounce Ownership Available", "category": "positive"},
            {"name": "Access Control (Role-Based)", "category": "positive"}
        ],
        "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "contract_info": {"balance_eth": 0, "tx_count": 2847593},
        "source_lines": 412,
        "source_size": 18923
    })


if __name__ == "__main__":
    port = int(os.getenv("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=True)
