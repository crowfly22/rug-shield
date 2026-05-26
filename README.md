# 🛡️ Rug Shield

**AI-Powered Smart Contract Auditor** — Detect rug pulls, honeypots, and scam tokens before you invest.

<p align="center">
  <img src="https://img.shields.io/badge/Built_with-Python%20%2B%20JS-00ff88?style=for-the-badge&logo=shield&logoColor=00ff88" alt="Tech Stack" />
  <img src="https://img.shields.io/badge/Chain-Ethereum-627eea?style=for-the-badge&logo=ethereum&logoColor=627eea" alt="Ethereum" />
  <img src="https://img.shields.io/badge/Analysis-AI%20Static-red?style=for-the-badge" alt="AI Analysis" />
</p>

---

## ✨ Features

- 🔍 **Smart Contract Scanning** — Deep static analysis of Solidity source code
- 🍯 **Honeypot Detection** — 12+ patterns for owner-only transfers, blacklists, mutable fees
- 🔐 **Ownership Analysis** — Renounce, timelock, multi-sig, access control detection
- 📊 **Risk Scoring** — 0-100 risk score with severity breakdown
- 🎯 **One-Click Audit** — Paste address, get instant results
- 🌙 **Dark Cinematic UI** — Glassmorphism, animated gauge, clean UX

## 🚀 Quick Start

```bash
# Clone
git clone https://github.com/Punkrose/rug-shield.git
cd rug-shield

# Install
pip install -r requirements.txt

# Set API key (optional — demo mode works without it)
cp .env.example .env
# Edit .env with your Etherscan API key

# Run
python app.py
```

Open `http://localhost:5000` → paste any Ethereum contract address → hit ANALYZE.

## 🧪 What It Detects

| Pattern | Severity | Description |
|---------|----------|-------------|
| Owner-Only Transfer | 🔴 Critical | Transfer restricted to owner |
| Self-Destruct | 🔴 Critical | Contract can be destroyed |
| Balance Zeroing | 🔴 Critical | Can zero out holder balances |
| Hidden Owner | 🔴 Critical | Backdoor references in code |
| Blacklist Mapping | 🟠 High | Can block specific sellers |
| Mutable Fee | 🟠 High | Owner can set 100% sell tax |
| Public Mint | 🟠 High | Anyone can mint tokens |
| Delegate Call | 🟠 High | Executes arbitrary code |
| Pausable Contract | 🟡 Medium | Trading can be frozen |
| tx.origin Usage | 🟡 Medium | Phishing vulnerability |
| Swap Control | 🟡 Medium | Can disable auto-liquidity |
| Obfuscated Code | 🟠 High | Heavily obfuscated lines |

## 🏗️ Tech Stack

- **Backend:** Python / Flask — contract analysis engine
- **Frontend:** Vanilla JS — zero dependencies, fast load
- **API:** Etherscan API for contract data
- **Styling:** Pure CSS — glassmorphism, animated SVG gauge

## 📁 Structure

```
rug-shield/
├── app.py                  # Flask backend + analysis engine
├── requirements.txt        # Python dependencies
├── .env.example            # Environment config
├── templates/
│   └── index.html          # Main page
└── static/
    ├── css/style.css       # Dark theme styles
    └── js/app.js           # Frontend logic
```

## ⚠️ Disclaimer

Rug Shield performs static analysis based on pattern matching. It does **NOT** guarantee safety. Always DYOR. This is not financial advice.

## 📄 License

MIT License — Built with 🛡️
