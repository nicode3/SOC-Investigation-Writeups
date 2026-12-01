# Suspicious Account Activity Investigation
**Platform:** MYDFIR | **Category:** Endpoint & Identity Forensics | **Tools:** Splunk (SIEM), Windows Security Event Logs, Sysmon

---

## Lab Overview
This lab simulates a real-world **Tier 1/Tier 2 SOC alert triage** scenario focused on detecting unauthorized local account provisioning, privilege escalation, and persistence on a Windows endpoint. Starting from suspicious authentication and account management telemetry, the objective was to reconstruct the attacker's kill chain, identify the compromised source account, extract exact command-line artifacts, and determine how elevated privileges were established.

---

## Tools & Telemetry Used
* **Splunk (SIEM):** Used to ingest, filter, and correlate host-level logs across multiple event sources using SPL (Search Processing Language) and `Logon_ID` pivoting.
* **Windows Security Event Logs:** Analyzed native Windows audit logs to track user account creation (`4720`), password reset attempts (`4724`), and local security group modifications (`4732`).
* **Sysmon (System Monitor):** Examined `Event ID 1` (*Process Creation*) to capture exact command-line arguments (`net user`) hidden from standard Security event logs.

---

## Executive Summary & Attack Timeline
On **2024-02-11 at 16:11:14 UTC**, host telemetry captured unauthorized account manipulation originating from the user account **`schan`**, who was tied to activity involving the built-in **`Administrator`** account. During this session, the **`Administrator`** context was used to create a rogue local user (`sql_admin`), set its password (`P@ssw0rd!`), elevate it into the local **`Administrators`** group, and add `Administrator` itself to **`Remote Desktop Users`** for remote persistence.

### MITRE ATT&CK Mapping
| Tactic | Technique | ID | Observed Activity |
| :--- | :--- | :--- | :--- |
| **Privilege Escalation** | Valid Accounts: Local Accounts | `T1078.003` | `schan` linked to built-in `Administrator` activity |
| **Persistence** | Create Account: Local Account | `T1136.001` | Created local user `sql_admin` via `net user` |
| **Persistence** | Account Manipulation | `T1098` | Added `sql_admin` to `Administrators` & `Administrator` to `Remote Desktop Users` |

---

## Key Findings & Lab Answers

| Investigation Question | Finding / Artifact |
| :--- | :--- |
| **Account Created & Timestamp** | **`sql_admin`** created by `Administrator` on **`2024-02-11 16:11:14 UTC`** |
| **Originating / Source Account** | **`schan`** was tied to the creation/activity surrounding `Administrator` |
| **Execution Command** | `net user sql_admin P@ssw0rd! /add` |
| **Assigned Password** | `P@ssw0rd!` |
| **Password Reset Timestamp** | **`2024-02-11 16:11:14 UTC`** (logged immediately upon creation) |
| **Privilege Group Assigned** | **`Administrators`** (local privilege escalation) |

---

## Core Concepts & Skills Learned

### 1. Windows Event ID Correlation
Understanding how individual Windows Security Event IDs tell a complete story when chained together:
* **`Event ID 4720` (User Account Created):** Identifies *who* created an account (`Subject`), *what* account was created (`Target`), and whether it is local or domain-joined (comparing `Account_Domain` to `ComputerName`).
* **`Event ID 4724` (Password Reset Attempt):** Highlights credential changes or forced password assignments—often triggered automatically during `net user /add` execution.
* **`Event ID 4732` (Member Added to Local Group):** Tracks privilege escalation (`Administrators`) and remote access enablement (`Remote Desktop Users`).

### 2. Pivoting with `Logon_ID` & Security Identifiers (SIDs)
* **Session Correlation:** In active enterprise environments, routine IT admin activity can blend in with malicious behavior. Filtering by `Logon_ID` isolates every action taken within a single authenticated session.
* **SID / RID Verification:** Comparing the last four digits (Relative ID / RID) of the **Subject SID** and **Member SID** in `Event ID 4732` proved that `Administrator` added *itself* to `Remote Desktop Users`.

### 3. Command-Line Visibility via Sysmon
* Native Windows Security logs confirm *that* an account was created, but **Sysmon Event ID 1** exposes *how* it was done—revealing the exact `net user` binary execution and cleartext password flag passed in the CLI.

### 4. Behavioral Triage & Time-Window Scoping
* Whenever an unauthorized password reset or privileged group change appears, effective SOC triage requires auditing the source account's activity within a **±15-minute window** around the alert to uncover initial access or lateral movement.

---

## Indicators of Compromise (IOCs)
* **Compromised User Account:** `schan`
* **Rogue Local Account:** `sql_admin`
* **Suspicious Command:** `net user sql_admin P@ssw0rd! /add`
* **Modified Local Groups:** `Administrators`, `Remote Desktop Users`

## Remediation & Detection Engineering
1. **Containment:** Disable/delete `sql_admin`, remove `Administrator` from `Remote Desktop Users`, and force password resets + session revocations for `schan` and `Administrator`.
2. **Detection Rule Idea:** Trigger a high-severity SIEM alert whenever `Event ID 4720` is followed within **5 minutes** by `Event ID 4732` targeting `Administrators` or `Remote Desktop Users` from the same `Logon_ID`.
