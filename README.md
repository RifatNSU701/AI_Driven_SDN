<div align="center">

<img src="./assets/nest_logo.png" alt="NEST Logo" width="140" />

# NEST — AI-Driven SDN Security Ecosystem

### Automated Threat Detection, Explainable AI Forensics & OpenFlow 1.3 Enforcement Suite (`v4.0.0`)

[![Live Web App](https://img.shields.io/badge/LIVE_WEB_APP-AI--DRIVEN--SDN.VERCEL.APP-0EA5E9?style=for-the-badge&logo=vercel&logoColor=white)](https://ai-driven-sdn.vercel.app/)
[![Download Windows EXE](https://img.shields.io/badge/DOWNLOAD_WINDOWS-V4.0.0_(.EXE)-2563EB?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/RifatNSU701/AI_Driven_SDN/releases/download/v4.0.0/NEST_CyberSOC.exe)
[![Download Android APK](https://img.shields.io/badge/DOWNLOAD_APK-V4.0.0_(ANDROID)-10B981?style=for-the-badge&logo=android&logoColor=white)](https://github.com/RifatNSU701/AI_Driven_SDN/releases/download/v4.0.0/NEST_v4.0_Android.apk)

[![GitHub Release](https://img.shields.io/badge/GITHUB_RELEASE-V4.0.0_LATEST-111827?style=for-the-badge&logo=github&logoColor=white)](https://github.com/RifatNSU701/AI_Driven_SDN/releases/latest)
[![License](https://img.shields.io/badge/LICENSE-ALL_RIGHTS_RESERVED-DC2626?style=for-the-badge)](#8-license--proprietary-rights)

[![Backend](https://img.shields.io/badge/Backend-FastAPI_%2B_Scikit--Learn-3776AB?style=flat-square&logo=python&logoColor=white)](#6-system-architecture-protocols--tech-stack)
[![SDN](https://img.shields.io/badge/SDN_Control-OpenFlow_1.3_(Ryu_%2B_OVS)-0F766E?style=flat-square)](#6-system-architecture-protocols--tech-stack)
[![Mobile](https://img.shields.io/badge/Mobile-Flutter_Android-02569B?style=flat-square&logo=flutter&logoColor=white)](#5-access--installation-guide)
[![Security](https://img.shields.io/badge/Security-JWT_RBAC_(Admin_%7C_Analyst)-EA580C?style=flat-square)](#part-d-testing-security-roles-admin-vs-analyst)
[![Benchmarks](https://img.shields.io/badge/Robustness-9%2F9_Pass_%7C_608k_Flows%2Fs-16A34A?style=flat-square)](#verified-laboratory-benchmarks)

</div>

---

## Quick Access & Project Deliverables

| Deliverable | Format | Direct Access Link | Description |
| :--- | :--- | :--- | :--- |
| **1. Live Web Application** | Web (Desktop & Mobile Browsers) | [**Launch NEST Web Dashboard**](https://ai-driven-sdn.vercel.app/) | Instant zero-install Enterprise NOC portal hosted on Vercel with persistent Supabase Cloud storage, Light/Dark themes, orthogonal topology schematic, `.pcap` ingestion, and JWT RBAC. |
| **2. Windows Desktop App (`v4.0.0`)** | Windows 10/11 (`.exe` & `.zip`) | [**Download `NEST_CyberSOC.exe`**](https://github.com/RifatNSU701/AI_Driven_SDN/releases/download/v4.0.0/NEST_CyberSOC.exe)<br>[**Download `NEST_CyberSOC_Windows_x64.zip`**](https://github.com/RifatNSU701/AI_Driven_SDN/releases/download/v4.0.0/NEST_CyberSOC_Windows_x64.zip) | Standalone Light NOC desktop suite with embedded FastAPI ML engine, auto-loaded `.env` Supabase Cloud sync, and automatic local SQLite fallback (`~/.ai_sdn_cybersoc/sdn_soc.db`). |
| **3. Android Mobile App (`v4.0.0`)** | Android OS (`.apk` Installer) | [**Download `NEST_v4.0_Android.apk`**](https://github.com/RifatNSU701/AI_Driven_SDN/releases/download/v4.0.0/NEST_v4.0_Android.apk)<br>[**View v4.0.0 Release Notes**](https://github.com/RifatNSU701/AI_Driven_SDN/releases/latest) | Material 3 Light/Dark mobile NOC app featuring Supabase-backed persistent flow history, manual firewall controls, XAI attribution sheets, and one-tap Local USB PC mode. |
| **4. SDN Research Testbed & Source** | Python / OpenFlow 1.3 / Mininet | [**Browse Repository Source**](https://github.com/RifatNSU701/AI_Driven_SDN) | Reproducible closed-loop SDN lab integrating Mininet 2.3.0, Open vSwitch 2.17.12, Ryu 4.34, 5 ML models, Prometheus metrics, and automated 13-subsystem verification tests. |

---

## Table of Contents

1. [Overview & Problem Statement](#1-overview--problem-statement)
2. [Key Features (`v4.0.0`)](#2-key-features-v400)
3. [Visual Identity & Interface Showcase](#3-visual-identity--interface-showcase)
4. [Complete User Manual (Step-by-Step Guide)](#4-complete-user-manual-step-by-step-guide)
5. [Access & Installation Guide](#5-access--installation-guide)
6. [System Architecture, Protocols & Tech Stack](#6-system-architecture-protocols--tech-stack)
7. [Author & Project Information](#7-author--project-information)
8. [License & Proprietary Rights](#8-license--proprietary-rights)
9. [Academic & Technical References](#9-academic--technical-references)

---

## 1. Overview & Problem Statement

### Why Does NEST Exist? (Explained Simply)

Imagine a school, hospital, or office computer network is a **busy city full of roads**. Every message, video call, or website request is a **car** driving from one house (a computer) to another.

* **Normal traffic** is like friendly delivery vans and family cars obeying traffic rules.
* **Cyber attacks** are like troublemakers who suddenly send **thousands of fake cars** to jam the road so nobody else can move (a **Flood Attack**), or walk down the street **rattling every locked front door** looking for an open window to break in (a **Port Scan**).

### What Is the Problem With Older Network Security?
Traditional network guards use **fixed, written checklists** (called *static firewall rules*). If a hacker slightly changes how they attack—for example, walking slowly instead of running, or disguising attack packets to look bigger—static rules either **miss the hacker completely** or **accidentally block innocent people** doing big normal downloads. Even when an older tool notices an attack, it usually just rings an alarm and waits for a tired human to wake up and block the hacker manually.

### How NEST Really Helps
**NEST** replaces slow, static checklists with a **closed-loop AI Security Guard** that protects modern programmable networks (**Software-Defined Networks / SDN**):

1. **Sees Everything Centrally:** Watches live network flow behavior from a single smart command center.
2. **Thinks Like a Panel of 5 Experts:** Feeds every traffic window into **5 different Machine Learning models** simultaneously so sneaky or brand-new attacks cannot slip past.
3. **Protects Without Punishing Good Users:** Proven to allow legitimate high-speed file transfers (`iperf3`, database backups) with **0% packet loss** while dropping **100%** of confirmed attacker traffic.
4. **Acts Automatically in Milliseconds:** Sends a direct **OpenFlow 1.3** order to the network switch (`actions=drop` or rate-limiting) to quarantine the attacker immediately—no waiting for manual typing.
5. **Explains Every Single Decision (Explainable AI):** Never acts like a mysterious "black box." For every alert, NEST shows exact mathematical percentages explaining *which clues* triggered the block.
6. **Accessible Everywhere:** Runs as a **Live Website**, an offline **Windows `.exe` Desktop App**, and an **Android `.apk` Mobile App**, all secured with **Role-Based Access Control (Admin vs. Analyst)**.

---

## 2. Key Features (`v4.0.0`)

* **Dual-Mode Persistence (Supabase PostgreSQL + Local SQLite Fallback):** Persists all flow telemetry (`flow_telemetry`), firewall rules (`firewall_rules`), and audit logs (`audit_logs`) to Supabase PostgreSQL via HTTPS PostgREST (`httpx` supporting both `sb_secret_*` and `eyJ*` keys) when `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` are configured, with automatic offline fallback to `~/.ai_sdn_cybersoc/sdn_soc.db`.
* **Full Manual History & Firewall Control APIs:** Paginated flow history (`GET /api/history/flows`) with live rule status enrichment, single-row and bulk flow deletion (`DELETE /api/history/flows/{id}`), manual `QUARANTINE` / `RATE_LIMIT` / `WHITELIST` rule upserts (`POST /api/firewall/rule`), unblock overrides (`DELETE /api/firewall/rule/{target_ip}`), and `400` protection locks on core infrastructure hosts (`10.10.10.1`, `10.0.0.1`, `10.0.0.4`).
* **Humanized Light/Dark Enterprise NOC UI:** Commercial networking console aesthetic (Ubiquiti UniFi / Cloudflare / Tailscale style) with a Light-first default (`#F6F8FA` / `#FFFFFF` / `#1D4ED8` cobalt), matte slate Dark mode toggle, dismissible Quick Orientation guide, orthogonal L2/L3 SVG topology schematic with interactive Host Drawer, and Material 3 Android app.
* **5-Model AI Ensemble & Live Model Switching:** Switch in real time between *Ensemble Voting (All 5 Models)*, *Random Forest*, *Gradient Boosting*, *Deep Neural Network (MLP)*, *Isolation Forest*, and *Baseline Threshold*.
* **Closed-Loop OpenFlow 1.3 Containment:** Automatically installs `priority=100, actions=drop` quarantine rules on malicious source IPs, supports bandwidth **Rate-Limiting** (`kbps`), protects critical servers via **Whitelisting** (`priority=200`), and lets Admins unblock hosts in one click.
* **Mathematical Per-Flow Explainable AI (XAI):** Breaks down every evaluated flow into percentage attributions across all 6 behavioral features with plain-English tooltips, calculates a live **Drift Z-Score**, and displays consensus votes from all 5 AI detectors.
* **One-Click 6-Class Traffic & Attack Simulator + Real Binary `.pcap` Ingestion:** Safely test 8 network scenarios or evaluate bundled and custom binary `.pcap` packet captures inside a sandboxed environment.
* **Enterprise JWT Role-Based Access Control (RBAC) & Full Observability:** Strict Bearer JWT enforcement separating **Admin** from **Analyst** (`403 Forbidden` on mutations/deletes), persistent Audit Trail (`/api/history/audit`), **Prometheus** `/metrics/prometheus`, **9-Scenario Robustness Suite**, and downloadable **Executive Markdown Reports**.

---

## 3. Visual Identity & Interface Showcase

<div align="center">
  <img src="./assets/nest_logo_banner.png" alt="NEST — AI-Driven SDN Security Banner" width="760" />
</div>

NEST delivers a unified **Light-first Enterprise NOC** interface (`#F6F8FA` canvas, `#FFFFFF` elevated panels, `#1D4ED8` cobalt accent, and optional matte slate `#0B1120` Dark mode) across **Web**, **Windows Desktop**, and **Android**:

| Workspace View | Available On | What You See & Control |
| :--- | :--- | :--- |
| **Overview & Topology** | Web, Windows `.exe`, Android `.apk` | Dismissible Quick Orientation guide, runtime/storage sync pills (`Supabase Cloud` vs `Local SQLite`, `Simulation Sandbox` vs `Live OpenFlow`), KPI counters, interactive orthogonal L2/L3 topology schematic & host control drawer, 8-scenario Traffic Test Bench, `.pcap` ingestion, and live telemetry chart. |
| **Traffic History** | Web, Windows `.exe`, Android `.apk` | Paginated persistent flow history (`GET /api/history/flows`) with search, action filter pills, live host policy badges, inline `Quarantine` / `Limit` / `Unblock` / `Delete` actions, CSV/Executive Report export, and Admin `Clear All History`. |
| **Access Rules (Firewall)** | Web, Windows `.exe`, Android `.apk` | Manual Rule Builder (`Quarantine`, `Rate-Limit`, `Whitelist`), Active Custom Rules table with one-tap unblock controls, and a locked Protected System Infrastructure table (`10.10.10.1`, `10.0.0.1`, `10.0.0.4`). |
| **AI Detection & XAI** | Web, Windows `.exe`, Android `.apk` | Inspect any flow's 6-feature attribution bars with plain-English explanations, Drift Z-Score, 5-detector consensus voting matrix, and the 5-algorithm benchmark table. |
| **Audit Log & Benchmarks** | Web, Windows `.exe`, Android `.apk` | Persistent timestamped RBAC Audit Trail (`/api/history/audit` with Admin clear), Prometheus scrape link, and 9-scenario Adversarial Evasion & False-Positive verification scorecard. |

---

## 4. Complete User Manual (Step-by-Step Guide)

> **Zero Tech Background Needed!** This manual is written from the ground up so **anyone—even a 10-year-old who has never studied networking or coding—can understand how the internet works, what NEST does, and how to operate every screen with confidence.**

### Part A: How the Internet, Networks & NEST Work (Zero Knowledge Required)

Before clicking buttons, here is every big word in NEST explained using everyday life:

| Term | Simple Everyday Meaning (Age 10 Explanation) | What It Actually Does in NEST |
| :--- | :--- | :--- |
| **The Internet / Network** | A giant city of roads connecting computers, phones, and servers so they can pass notes to each other. | Connects hosts (`h1`–`h4`, Kali, Mint) through a central switch (`s1`). |
| **IP Address** (e.g., `10.10.10.2`) | A computer's **home street address**. Without it, messages wouldn't know where to go or who sent them. | Identifies who sent the traffic (`src_ip`) and who received it (`dst_ip`). |
| **Packet & Flow** | A **packet** is one postcard sent through the mail. A **flow** is a short summary counting a whole bundle of postcards sent between two houses in a few seconds. | NEST inspects flows instead of reading private messages, keeping analysis lightning-fast. |
| **Port** (e.g., Port 80, 443, 22) | Think of a computer like an apartment building with **65,535 numbered doors**. Websites use door `80`/`443`; remote login uses door `22`. | If one stranger knocks on 40 different doors in 2 seconds (`unique_dst_ports`), NEST knows they are doing a **Port Scan**. |
| **TCP SYN & UDP** | **TCP SYN** is knocking politely to start a phone call ("Hello, can we talk?"). **UDP** is throwing flyers over a fence without waiting for an answer. | Hackers abuse these in a **SYN Flood** (knocking 300+ times/second and running away) or **UDP Flood** (dumping huge piles of junk data). |
| **SDN (Software-Defined Networking)** | Normally, every street intersection has its own separate traffic guard who doesn't talk to the others. **SDN** puts **one master smart brain** in charge of every intersection at once. | Lets NEST monitor the whole network from one place and instantly reprogram switches. |
| **OpenFlow 1.3** | The **walkie-talkie language** the master brain (Ryu Controller) uses to give orders to the street intersections (Open vSwitch). | When NEST spots an attacker, it speaks OpenFlow 1.3 to install an instant `actions=drop` rule. |
| **Machine Learning (AI) & 5-Model Ensemble** | Instead of trusting 1 judge, NEST asks **5 trained AI judges** (Random Forest, Gradient Boosting, Neural Network, Isolation Forest, and Baseline) to look at 6 traffic clues and vote together. | Catches sneaky, disguised, or brand-new attacks while keeping false alarms near zero. |
| **Explainable AI (XAI)** | Imagine a teacher giving you an F without telling you why—frustrating! **XAI** makes the AI show its math homework. | Displays exact `%` bars showing *why* a flow was flagged (e.g., `syn_ratio: 42%`, `unique_dst_ports: 35%`). |
| **PCAP File (`.pcap`)** | A **dashcam video recording** of real network traffic packets saved into a binary file. | NEST can open real `.pcap` files, extract flow math, and catch attacks hidden inside them. |
| **Quarantine / Rate-Limit / Whitelist** | **Quarantine** = lock the bad guy's gate completely. **Rate-Limit** = put a speed bump on their road. **Whitelist** = give a trusted friend a VIP pass so they are never blocked. | Active OpenFlow enforcement policies managed automatically or by an Admin. |
| **JWT RBAC (Admin vs. Analyst)** | **Security badges** at a building entrance. An **Admin** badge opens all doors; an **Analyst** badge lets you watch the security cameras, but the alarm door stays locked (`403 Forbidden`). | Prevents junior operators or unauthorized sessions from deleting logs or disabling blocks. |

---

### Part B: Meet Your 4 Main Controls (Web, Windows & Android)

1. **Command Tab (Main Control Room):** Send safe traffic or simulated attacks, ingest real `.pcap` files, switch the active AI brain, see who is currently quarantined, and watch every alert arrive live.
2. **XAI Lab (The "Why?" Detective Screen):** Inspect any alert card to see the 6 feature bars, the Drift Z-Score (how weird the traffic looks compared to normal), and all 5 AI detector votes.
3. **Firewall Tab (The Rulebook):** Manually type any IP address (like `10.0.0.3`), pick an action (`Quarantine`, `Rate-Limit`, or `Whitelist`), and install or remove OpenFlow rules.
4. **Robustness & Audit Tab (The Report Card & Security Camera Log):** Re-run the 9-scenario stress test to prove NEST catches stealth/evasion attacks, and scroll through the Audit Trail showing every operator action with timestamps.

---

### Part C: Your First 5-Minute Live Mission (Try It Right Now!)

Follow these 5 simple steps on the **[Live Website](https://ai-driven-sdn.vercel.app/)**, the **Windows `.exe` App**, or the **Android `.apk` App**:

#### Step 1 — Confirm Everything Is Green & Healthy
* Open NEST.
* Check the top status pills: it shows **`Network Healthy`** in green along with your active runtime mode (**`Simulation Sandbox`**) and storage sync status (**`Supabase Cloud Synced`** or **`Local SQLite`**).

#### Step 2 — Send Friendly Normal Traffic
1. In the **Command** section, find the **6-Class SDN Traffic & Attack Generator**.
2. Click or tap **`Normal (h2)`**, then try **`iperf3 Burst`** (a big, fast, legitimate file download).
3. **What Happens:** Both flows are marked green **`ALLOW`**. Notice that even though `iperf3 Burst` sends huge amounts of data (`609 KB/s`), NEST is smart enough to recognize it as a friendly download and does **not** falsely block it!

#### Step 3 — Launch a Safe Sandbox Attack
1. Click or tap **`Kali Attack`** (you can also try **`Nmap Scan`**, **`Stealth Scan`**, **`SYN Flood`**, or **`UDP Flood`**).
2. **What Happens Instantly:**
   * The top banner flips to bright red: **`THREAT CONTAINED`**.
   * Attacker **`10.10.10.2`** is automatically placed under **Active Containment (QUARANTINED)**, turning red in the network map.

#### Step 4 — Ask the AI "Why Did You Block Them?" (XAI Forensics)
1. Click or tap the newest red alert card in the Live Telemetry feed (on Android, tapping any card jumps straight into the **XAI Lab** tab).
2. Read the AI's full forensic proof:
   * **6 Feature Bars:** See the exact percentage each clue (like `pkt_rate`, `unique_dst_ports`, `syn_ratio`) contributed.
   * **Drift Z-Score:** See how far this traffic drifted away from normal behavior.
   * **5-Detector Consensus:** Confirm which of the 5 AI models voted **`ANOMALY`**.

#### Step 5 — Test Real Binary `.pcap` Files & Unblock the Host
1. Return to **Command** and click/tap **`Ingest 4 Binary Lab .pcap Captures`**.
2. Wait 1–2 seconds—NEST reads 4 real binary packet capture files, scores all 4 flows, and displays a confirmation notification (*`Parsed 4 binary .pcap files (4 flows evaluated)`*).
3. Finally, click or tap **`Unblock 10.10.10.2`** under **Active Containment** (or in the **Firewall** tab). The quarantine rule is lifted cleanly and the network returns to **`NETWORK HEALTHY`**!

---

### Part D: Testing Security Roles (Admin vs. Analyst)

NEST ships with two built-in demo accounts so you can test real enterprise **JWT RBAC** security:

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `Admin@SDN2026` | Full control: switch AI models, install/remove OpenFlow rules, unblock hosts, clear telemetry logs. |
| **SOC Analyst** | `analyst` | `Analyst@SDN2026` | Monitor & test only: view live dashboards, run simulations, inspect XAI forensics. Blocked (`403 Forbidden`) from modifying firewall rules, switching models, or clearing logs. |

#### Try the 30-Second RBAC Security Lock Test:
1. Click/tap the **Account / Login** icon in the top-right corner.
2. Sign in as **Analyst** (`analyst` / `Analyst@SDN2026` — on Android, just tap **`Fill Analyst (RBAC)`** → **`Authenticate & Sync`**).
3. Try clicking/tapping the **Trash / Reset Telemetry** button (or try switching the AI model).
4. **Result:** NEST blocks the action and displays **`RBAC 403 Forbidden: Analyst role cannot clear SOC logs.`**
5. Open the **Account** icon again, sign back in as **Admin** (`admin` / `Admin@SDN2026` — on Android, tap **`Fill Admin`** → **`Authenticate & Sync`**), and retry—Admin control succeeds and logs the action in the Audit Trail.

---

### Part E: Switching Android Between Online Cloud & Local PC Mode

By default, the **NEST Android App** connects directly to **`https://ai-driven-sdn.vercel.app`**, so it works anywhere over Wi-Fi or mobile data without needing a computer turned on.

Want your Android phone to control your **Windows `NEST_CyberSOC.exe` Desktop App** directly over USB instead?
1. Launch `NEST_CyberSOC.exe` on your Windows PC and connect your phone via USB (`adb reverse tcp:8000 tcp:8000`).
2. In the **NEST** Android app, tap the **Account icon** (top-right).
3. Tap **`Local USB`** (switches the endpoint to `http://127.0.0.1:8000`) and tap **`Authenticate & Sync`**.
4. To return to the online cloud anytime, open the same modal and tap **`Vercel Cloud`**.

---

### Part F: Quick Troubleshooting

| Problem | Simple Fix |
| :--- | :--- |
| **Windows Defender SmartScreen says "Windows protected your PC"** when opening `NEST_CyberSOC.exe` | Normal for independent research `.exe` builds without a paid Microsoft signing certificate. Click **More info** → **Run anyway**. |
| **`NEST_CyberSOC.exe` takes ~8–10 seconds to appear on first launch** | The single-file bundle unpacks its built-in Python + Scikit-learn AI runtime on startup. Wait 10 seconds and the standalone NEST window opens automatically. |
| **Android top status dot stays orange** | Check that Wi-Fi or mobile data is on, tap the **Account icon** (top-right), tap **`Vercel Cloud`**, and tap **`Authenticate & Sync`**. |
| **Red banner says `RBAC 403 Forbidden`** | You are logged in as **Analyst**. Open the **Account icon**, sign in as **Admin** (`admin` / `Admin@SDN2026`), and retry. |
| **Web dashboard logs reset when running without Supabase** | If `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` are unset, Vercel uses temporary `/tmp/sdn_soc.db` storage. Configure Supabase env vars in Vercel (or place `.env` beside `NEST_CyberSOC.exe` / in `~/.ai_sdn_cybersoc/.env`) for permanent PostgreSQL persistence, or run locally for `~/.ai_sdn_cybersoc/sdn_soc.db`. |

---

## 5. Access & Installation Guide

### Option 1: Instant Web App (Any Device, Zero Install)
1. Open **[https://ai-driven-sdn.vercel.app/](https://ai-driven-sdn.vercel.app/)** in Chrome, Edge, Firefox, or Safari.
2. Start testing immediately—no downloads or configuration needed.

### Option 2: Windows 10 / 11 Standalone Desktop Software (`.exe`)
1. Download **[`NEST_CyberSOC.exe`](https://github.com/RifatNSU701/AI_Driven_SDN/releases/download/v4.0.0/NEST_CyberSOC.exe)** (or download and extract **[`NEST_CyberSOC_Windows_x64.zip`](https://github.com/RifatNSU701/AI_Driven_SDN/releases/download/v4.0.0/NEST_CyberSOC_Windows_x64.zip)**).
2. Optional Cloud Sync: Place a `.env` file containing `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` alongside `NEST_CyberSOC.exe` (or in `%USERPROFILE%\.ai_sdn_cybersoc\.env`). Without `.env` or internet access, the app automatically falls back to persistent local SQLite (`%USERPROFILE%\.ai_sdn_cybersoc\sdn_soc.db`).
3. Double-click **`NEST_CyberSOC.exe`** (if SmartScreen appears, click **More info → Run anyway**).
4. Wait ~8–10 seconds for the built-in FastAPI AI server (`http://127.0.0.1:8000`) to pass `/health`. NEST opens in a Light Enterprise NOC desktop window (`#F6F8FA`). Closing the window (`X`) cleanly terminates the background server.

### Option 3: Android Mobile App (`.apk`)
1. Download **[`NEST_v4.0_Android.apk`](https://github.com/RifatNSU701/AI_Driven_SDN/releases/download/v4.0.0/NEST_v4.0_Android.apk)** directly on your Android phone (Android 5.0 / API 21+).
2. Open **Files → Downloads**, tap **`NEST_v4.0_Android.apk`**, allow *Install unknown apps* if prompted, and tap **Install**.
3. Launch **NEST** from your home screen (or install via USB ADB from a PC with `adb install -r NEST_v4.0_Android.apk`).

### Option 4: Run Locally From Source (For Developers & Researchers)

```bash
# 1. Clone the repository
git clone [https://github.com/RifatNSU701/AI_Driven_SDN.git](https://github.com/RifatNSU701/AI_Driven_SDN.git)
cd AI_Driven_SDN

# 2. Create and activate a Python virtual environment
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Linux / macOS:
# source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the 13-subsystem automated verification suite
python tests/test_production_suite.py

# 5. Start the local FastAPI Cyber-SOC server
uvicorn src.api_server:app --host 0.0.0.0 --port 8000 --reload
```

Open `http://127.0.0.1:8000` in your browser (interactive Swagger API docs are available at `http://127.0.0.1:8000/docs`).

---

## 6. System Architecture, Protocols & Tech Stack

### Closed-Loop SDN Security Pipeline

```text
+-------------------------------------------------------------------------+
|                    DATA PLANE (Mininet 2.3.0 + OVS 2.17.12)             |
|   [h1 Target] --- [Open vSwitch s1 (OpenFlow 1.3)] --- [h2 Benign]      |
|                                  |                 --- [h3 Attacker]    |
+----------------------------------|--------------------------------------+
                                   |  1. OpenFlow 1.3 Telemetry / .pcap
                                   v
+-------------------------------------------------------------------------+
|              CONTROL PLANE (Ryu 4.34 SDN Controller)                    |
|     Flow Stats Collection  <=========>  Dynamic Flow-Mod Enforcement    |
|                                         (priority=100, actions=drop)    |
+----------------------------------|--------------------------------------+
                                   |  2. 6-Feature Window JSON (REST)
                                   v
+-------------------------------------------------------------------------+
|            NEST INTELLIGENCE & ENFORCEMENT API (FastAPI v4.0)           |
|  [5-Model ML Ensemble] -> [Per-Flow XAI & Drift Z-Score] -> [JWT RBAC]  |
|  [Supabase / SQLite]   -> [Prometheus /metrics]          -> [Audit Log] |
+----------------------------------|--------------------------------------+
                                   |  3. Real-Time HTTPS / JSON Sync
          +------------------------+------------------------+
          v                        v                        v
  [Vercel Web SOC]       [Windows NEST_CyberSOC.exe]   [Android Flutter APK]
```

### Core Technologies & Protocols Explained

| Layer | Technologies & Protocols | Role in NEST |
| :--- | :--- | :--- |
| **SDN Data & Control Plane** | **Mininet 2.3.0**, **Open vSwitch (OVS) 2.17.12**, **Ryu 4.34**, **OpenFlow 1.3 (`OFP13`)** | Virtualizes hosts/switches and executes sub-millisecond hardware/software flow-table drops (`actions=drop`) and rate policies. |
| **Network Traffic Protocols** | **IPv4**, **TCP (SYN flags)**, **UDP**, **ICMP**, **Binary `.pcap` (`libpcap` format)** | Monitored protocols parsed live or from binary `.pcap` captures into 6 statistical flow features without payload snooping. |
| **AI / Machine Learning & XAI** | **Python**, **Scikit-learn**, **NumPy**, **Pandas** (*Random Forest, Gradient Boosting, MLP Neural Network, Isolation Forest, Ensemble Voting*) | Classifies 6 traffic classes, detects zero-day/evasion anomalies, computes per-flow feature attribution (`%`), and tracks statistical drift (`Z-Score`). |
| **Backend API & Persistence** | **FastAPI**, **Uvicorn**, **Pydantic**, **httpx** (`Supabase PostgREST`), **SQLAlchemy** (`SQLite` fallback), **PyJWT**, **bcrypt** | High-speed REST API enforcing Bearer JWT RBAC, dual-mode cloud/local persistence, and manual history/firewall overrides. |
| **Observability & Reporting** | **Prometheus** (`/metrics/prometheus`), **Executive Markdown Reports**, **psutil / ctypes** | Exposes live control-plane CPU/RAM/flow metrics and auto-generates incident summaries. |
| **Web, Desktop & Mobile UI** | **HTML5 / Enterprise NOC CSS / Chart.js**, **PyInstaller + PyWebView/Chromium**, **Material 3 Flutter**, **Vercel** | Delivers unified Light/Dark Enterprise NOC consoles across Web, Windows `.exe`, and Android `.apk`. |

### The 6 Behavioral Flow Features Extracted

| Feature | What It Measures | Primary Threat Signal |
| :--- | :--- | :--- |
| `flow_count` | Number of active flow entries in the time window | Spikes sharply during scans and multi-connection floods |
| `pkt_rate` | Packets per second (`pkts/s`) | Distinguishes volumetric SYN/UDP floods from normal browsing |
| `byte_rate` | Bytes per second (`B/s`) | Separates high-payload legitimate transfers (`iperf3`) from tiny-packet floods |
| `mean_pkt_size` | Average packet size in bytes | Tiny `45–60 B` packets indicate SYN floods or port probes; `~1450 B` indicates bulk data |
| `unique_dst_ports` | Distinct destination ports targeted | Primary signature of aggressive Nmap and low-and-slow stealth port scans |
| `syn_ratio` | Fraction of packets carrying TCP `SYN` flags | Approaches `0.85–1.0` during TCP SYN floods and half-open scans |

### Verified Laboratory Benchmarks

| Evaluation Metric | Verified Result |
| :--- | :--- |
| **Automated Subsystem Test Suite (`test_production_suite.py`)** | **13 / 13 Passing** (0 errors) |
| **Robustness, Unseen Evasion & False-Positive Suite** | **9 / 9 Scenarios Passed (100%)** |
| **False-Positive Stress (`iperf3` 610 KB/s & DB Backup 850 KB/s)** | **0% False Positives** (Benign traffic allowed cleanly) |
| **Live OVS OpenFlow 1.3 Containment** | **100% Attacker Drop** (`priority=100, actions=drop`) / **0% Benign Packet Loss** |
| **Batch ML Inference Throughput** | **608,420 flows/sec** |

---

## 7. Author & Project Information

| Field | Details |
| :--- | :--- |
| **Author & Architect** | **Md Rifat Khan Rabbi (Rifat Khan)** |
| **Academic Affiliation** | B.Sc. in Computer Science and Engineering (CSE), **North South University (NSU)** |
| **Organization** | Founder & CEO, **OrionTech** |
| **Project Category** | Cybersecurity × Software-Defined Networking (SDN) × Applied Machine Learning |
| **Portfolio Website** | [https://www.rifatkhan.tech/](https://www.rifatkhan.tech/) |
| **GitHub Profile** | [@RifatNSU701](https://github.com/RifatNSU701) |

> **Ethical & Safety Scope:** All attack simulations, traffic generators, and `.pcap` captures inside NEST execute strictly within isolated, authorized laboratory and sandbox environments for cybersecurity research and defensive education.

---

## 8. License & Proprietary Rights

**Copyright © 2026 Md Rifat Khan Rabbi (Rifat Khan). All Rights Reserved.**

This project—including its source code, trained ML pipeline configurations, UI assets, NEST branding, compiled Windows/Android binaries, and documentation—is **proprietary software**. Viewing this repository for academic evaluation, portfolio review, or running the official releases for authorized personal/educational demonstration is permitted. Unauthorized copying, redistribution, commercial use, sublicensing, or derivative publication without prior written permission from the author is strictly prohibited. See the [`LICENSE`](./LICENSE) file for complete terms.

---

## 9. Academic & Technical References

1. McKeown, N., Anderson, T., Balakrishnan, H., Parulkar, G., Peterson, L., Rexford, J., Shenker, S., & Turner, J. (2008). *OpenFlow: Enabling Innovation in Campus Networks*. ACM SIGCOMM Computer Communication Review, 38(2), 69–74.
2. Kreutz, D., Ramos, F. M. V., Veríssimo, P. E., Rothenberg, C. E., Azodolmolky, S., & Uhlig, S. (2015). *Software-Defined Networking: A Comprehensive Survey*. Proceedings of the IEEE, 103(1), 14–76.
3. Open Networking Foundation (ONF). *OpenFlow Switch Specification, Version 1.3.5*.
4. Breiman, L. (2001). *Random Forests*. Machine Learning, 45(1), 5–32.
5. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). *Isolation Forest*. Proceedings of the 8th IEEE International Conference on Data Mining (ICDM), 413–422.
6. Lundberg, S. M., & Lee, S.-I. (2017). *A Unified Approach to Interpreting Model Predictions (SHAP)*. Advances in Neural Information Processing Systems (NeurIPS), 30.
7. Pfaff, B., Pettit, J., Koponen, T., Jackson, E. J., Zhou, A., Rajahalme, J., et al. (2015). *The Design and Implementation of Open vSwitch*. USENIX NSDI.