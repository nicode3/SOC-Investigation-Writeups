# Suspicious Account Activity Investigation
**Platform:** MYDFIR | **Focus:** Windows Event Logs, Privilege Escalation, Persistence | **Tools:** SIEM / Splunk, Sysmon

---

## Executive Summary
An investigation into suspicious Windows host activity revealed unauthorized local account creation, privilege escalation, and persistence mechanisms. By correlating Windows Security Event Logs (`4720`, `4724`, `4732`) with Sysmon process creation telemetry (`Event ID 1`), we determined that the compromised user account **`schan`** was leveraged to elevate privileges via the built-in **`Administrator`** account, subsequently creating a rogue **`sql_admin`** local administrator account and enabling Remote Desktop access.

### Attack Timeline & MITRE ATT&CK Mapping
* **Initial Privilege Escalation (`T1078`):** User `schan` was involved in activity tied to the built-in `Administrator` account.
* **Account Creation (`T1136.001`):** `Administrator` created a new local account named `sql_admin`.
* **Group Modification (`T1098`):** `sql_admin` was added to the local `Administrators` group, and `Administrator` added itself to `Remote Desktop Users`.
* **Credential Manipulation (`T1098`):** A password reset attempt was executed against `sql_admin` under the `Administrator` context.

---

## Investigation Walkthrough

### 1. Unauthorized Account Creation (Event ID 4720)
To identify new user accounts created on the host, we filtered Windows Security logs for **Event ID 4720** (*A user account was created*) alongside `administrator` to isolate privileged account activity.

<img width="428" height="90" alt="Query for Event ID 4720" src="https://github.com/user-attachments/assets/6f62b93c-daa3-49fd-af27-8eea339de8c4" />

<img width="389" height="86" alt="Filtered query with administrator" src="https://github.com/user-attachments/assets/8de36b5b-6e1e-41d3-b171-2f9faa6e4ede" />

The search returned two relevant events:
1. **Creation of `sql_admin`:** The `Administrator` account created a new user named **`sql_admin`**. Because the `Account_Domain` matches the host's `ComputerName`, this is confirmed to be a local account rather than a domain account.

<img width="780" height="638" alt="Log showing sql_admin creation" src="https://github.com/user-attachments/assets/cbd9fb64-9185-49fb-819b-8b9ccc72deb5" />

<img width="785" height="665" alt="Account domain details" src="https://github.com/user-attachments/assets/c0b12c47-396a-4ee9-b3fc-8b6efeb9cdfc" />

2. **Involvement of `schan`:** The second log indicates that the standard user **`schan`** was involved in the activity surrounding the `Administrator` account.

<img width="751" height="851" alt="Log showing user schan involvement" src="https://github.com/user-attachments/assets/a0d28ddc-8f8c-435c-aef4-7eb835052187" />

---

### 2. Command & Process Execution Analysis (Sysmon Event ID 1)
To inspect the exact commands executed during account creation, we queried Sysmon **Event ID 1** (*Process Creation*) filtered for `sql_admin` and `Administrator`.

<img width="624" height="65" alt="Sysmon Event ID 1 query" src="https://github.com/user-attachments/assets/b8a1a4ff-1af9-4cbc-9edb-b52281c62756" />

**Findings:**
* Captured the exact CLI commands used to provision `sql_admin`.
* Confirmed that `sql_admin` was immediately added to the local **`Administrators`** group for privilege escalation.

<img width="1274" height="275" alt="Process creation CLI results" src="https://github.com/user-attachments/assets/8c2ac3ce-bd05-44ab-828f-bf6348c8515c" />

---

### 3. Password Reset & Credential Activity (Event ID 4724)
Next, we queried **Event ID 4724** (*An attempt was made to reset an account's password*) to check for credential tampering or brute-force behavior.

<img width="406" height="54" alt="Event ID 4724 query" src="https://github.com/user-attachments/assets/05b82bfc-db33-4e9e-8659-256b5ac35139" />

**Findings:**
* An attempt was logged under the `Administrator` account to reset the password for `sql_admin`.
* Correlating the `Logon_ID` and `Subject` fields confirmed this action was executed during the same administrative session.

<img width="1002" height="660" alt="Password reset log details" src="https://github.com/user-attachments/assets/dd041608-2896-4abe-8b50-1d211b302ff8" />

---

### 4. Local Group Enumeration & Persistence (Event ID 4732)
Finally, we investigated **Event ID 4732** (*A member was added to a security-enabled local group*) to identify any additional privilege or remote-access changes.

<img width="554" height="73" alt="Event ID 4732 query" src="https://github.com/user-attachments/assets/c68c0dd0-2d41-4cd8-8d9e-1c3a8ffd19cf" />

**Findings:**
* Out of 24 hits, the primary event showed the `Administrator` account modifying group membership.
* Comparing the **Subject Security ID (SID)** and **Member Security ID (SID)** revealed identical last four digits (RID), confirming that `Administrator` added **itself** to the local **`Remote Desktop Users`** group to establish remote persistence.

<img width="704" height="508" alt="SID comparison in Event ID 4732" src="https://github.com/user-attachments/assets/a6e47ad5-b1b5-4205-8346-0259c48cd853" />

---

## Indicators & Artifacts Summary
| Artifact Type | Value / Identifier | Context |
| :--- | :--- | :--- |
| **Compromised User** | `schan` | Tied to initial `Administrator` activity |
| **Rogue Account** | `sql_admin` | Local account added to `Administrators` |
| **Privilege Group** | `Administrators` | Local privilege escalation target |
| **Persistence Group** | `Remote Desktop Users` | `Administrator` added self via SID match |
| **Key Event IDs** | `4720`, `4724`, `4732`, `Sysmon 1` | Account creation, password reset, group add, CLI |

## Remediation Recommendations
1. **Disable/Delete Rogue Accounts:** Immediately disable `sql_admin` and audit all local accounts across the host.
2. **Revoke Unauthorized Group Memberships:** Remove `Administrator` from `Remote Desktop Users` and verify `Administrators` group membership.
3. **Credential Reset:** Force password resets for `schan` and the local `Administrator` account, and revoke active sessions.
4. **Detection Engineering:** Create a SIEM alert correlating `Event ID 4720` followed within 5 minutes by `Event ID 4732` (addition to `Administrators` or `Remote Desktop Users`).
