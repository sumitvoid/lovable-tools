<p align="center">
  <b>Terminal Lovable.dev Cookie Checker &amp; Plan Sorter</b><br>
  Validate loginable Lovable.dev cookies in parallel, detect workspace plans, and sort active accounts into plan folders — all from one <code>lovable</code> command.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/UI-Terminal-FF4D8D" alt="Terminal UI">
  <img src="https://img.shields.io/badge/Multi--Threaded-Fast-FF4D8D" alt="Multi-Threaded">
</p>

---

## ⚡ Quick Install

**Linux / macOS**
```sh
curl -fsSL https://raw.githubusercontent.com/sumitvoid/lovable-tools/main/install.sh | sh
```

**Start Using**
```sh
lovable
```

---

## 🚀 Usage

Drop your `.txt` / `.json` cookie files (Netscape, JSON, or raw `Cookie:` header) into `lovable-tools/cookies/`, then run:

```sh
lovable                        # Launch interactive terminal UI
lovable --auto                 # Immediately check all cookies in cookies/
lovable --auto -w 32           # Run with 32 worker threads
lovable --auto --free-proxies  # Rotate free GitHub HTTP proxies
```

### Sorted Output Structure

Results are streamed in real time as cookies are checked:

```text
lovable-tools/
├── cookies/                  # Input cookie files
├── results/
│   ├── active/               # Verified loginable cookies, sorted by plan
│   │   ├── lovable_free/
│   │   ├── lovable_starter/
│   │   ├── lovable_launch/
│   │   ├── lovable_scale/
│   │   ├── lovable_pro/
│   │   ├── lovable_teams/
│   │   ├── lovable_business/
│   │   └── lovable_enterprise/
│   ├── dead/                 # Expired, unauthorized, or non-loginable cookies
│   ├── active_accounts.txt
│   └── dead_accounts.txt
└── scripts/
    ├── run.py
    ├── check_lovable_cookies.py
    ├── proxy_pool.py
    └── test_check_lovable_cookies.py
```
