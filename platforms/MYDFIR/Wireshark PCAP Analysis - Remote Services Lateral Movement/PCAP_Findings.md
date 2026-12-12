# Wireshark Traffic Analysis: Network Service Discovery & Lateral Movement
 
**Lab:** MYDFIR Forge, Month 3 (Lateral Movement)
 
## Executive Summary
 
Analysis of the packet capture shows SMB activity from `192.168.1.101` (`DESKTOP-SALES`) to `192.168.1.104` (`DESKTOP-CEO`) involving the account `kporter`:
 
- Network shares on `DESKTOP-CEO` were enumerated.
- Three text files (`Maple.txt`, `Orbis.txt`, `Zakum.txt`) containing sensitive data were retrieved.
- PsExec was used through the `ADMIN$` share to create a service named `googleupdate` on `DESKTOP-CEO`.
 
## Hosts and Accounts
 
| Item | Value | Role |
|---|---|---|
| `192.168.1.101` | `DESKTOP-SALES` | Source of the activity |
| `192.168.1.104` | `DESKTOP-CEO` | Target host |
| `kporter` | User account | Used to authenticate from `.101` to `.104` |
 
---
 
## 1. Capture File Properties
 
I started with **Capture File Properties** to record the timeframe of the traffic:
 
- **First packet captured:** Feb 02, 2024 @ 10:43 AM EST
- **Last packet captured:** Feb 02, 2024 @ 10:44 AM EST
 
<img width="598" height="425" alt="image" src="https://github.com/user-attachments/assets/0a2639e3-7c5d-4780-8c88-3f1b5c01c572" />
 
---
 
## 2. Protocol Hierarchy
 
I reviewed the **Protocol Hierarchy** to identify protocols of interest:
 
- **Noted protocols:** `LLDP`, `DNS`, `HTTP`, `TLS`, `ARP`, `SMB`
 
<img width="931" height="662" alt="image" src="https://github.com/user-attachments/assets/df860be7-18da-4fe2-8c5c-dce750d07c44" />
 
---
 
## 3. Internal Traffic and Conversations
 
Reviewing **Conversations** for internal communication showed a higher volume of data being sent from `192.168.1.101` to `192.168.1.104`.
 
The **TCP** tab reinforced this suspicion, showing communication between the two hosts on **port 445 (SMB)**, which attackers commonly use to move laterally across a network.
 
<img width="726" height="580" alt="image" src="https://github.com/user-attachments/assets/fd0a7420-92d5-490f-8868-0b7757623b65" />
 
<img width="723" height="369" alt="image" src="https://github.com/user-attachments/assets/c6d164df-5e32-4794-b8f3-5fdebce10653" />
 
---
 
## 4. SMB2 Activity
 
**Key fields:** `Tree Connect Request`, `Create Request`, `Session Setup Request`, `NetShareGetInfo`
 
<img width="358" height="31" alt="image" src="https://github.com/user-attachments/assets/1a5b62db-9b67-4e1b-9124-5f0fa0f10d4d" />
<img width="212" height="18" alt="image" src="https://github.com/user-attachments/assets/3458fb99-ea5a-4977-a1c6-c773e8247f1b" />
<img width="180" height="20" alt="image" src="https://github.com/user-attachments/assets/0b6e6a7a-c8cb-4e80-aa98-ebe60e8225a8" />
 
**Packet 54** shows a `Tree Connect Request` to `DESKTOP-CEO`. I added this field and the file name as columns for better visibility.

---
 
<img width="989" height="51" alt="image" src="https://github.com/user-attachments/assets/5d646e7a-55c6-4cfb-acb2-0f5723f878f3" />
 
**Packet 56** shows the named pipe `srvsvc`. Named pipes let processes communicate with each other, either on the same computer or across a network over SMB. `srvsvc` is the interface to the Windows Server service, which handles share queries. I also added the file name to the columns.

---
 
<img width="825" height="30" alt="image" src="https://github.com/user-attachments/assets/ba0bc73a-5fdb-4875-905d-539f4401f3dc" />
<img width="388" height="116" alt="image" src="https://github.com/user-attachments/assets/96388e5c-b93f-4036-a87a-ce606e3cae94" />
 
**Packet 64** is a `NetShareEnumAll` request directed at the server `desktop-ceo`. This shows the `srvsvc` named pipe being used to enumerate the network shares on that host.

---
 
<img width="579" height="24" alt="image" src="https://github.com/user-attachments/assets/7424d0ef-ab47-49f5-a8a9-5aa99fef8162" />
<img width="358" height="285" alt="image" src="https://github.com/user-attachments/assets/e50bb54e-a7ac-4436-a2bf-672144344d5d" />
 
**Packet 91** is a `NetShareGetInfo` request for the share name `client`, indicating that a network share called `client` exists on `DESKTOP-CEO`.

---
 
### 4.2 File Access and Data Retrieval

<img width="1006" height="43" alt="image" src="https://github.com/user-attachments/assets/a03abc8c-3c0e-4d88-863d-0a6f95d5da57" />

 
**Packet 136** shows three files involved in a transfer from `192.168.1.104` to `192.168.1.101`. Activity like this lets an analyst identify which files are being moved.
 
> **Investigative question:** Should the user on `.101` have access to these three files?
 
<img width="291" height="41" alt="image" src="https://github.com/user-attachments/assets/97743a23-b1fc-4a9e-a7c4-fc167517d76b" />
 
`Create Response File` entries show which files are being opened, read, or transferred.
 
<img width="1069" height="31" alt="image" src="https://github.com/user-attachments/assets/f76a805c-e64d-4f5d-bba5-0dc4dbd4c4f0" />
<img width="1053" height="29" alt="image" src="https://github.com/user-attachments/assets/965903ad-7f95-4b0f-b163-af8a6d98f14f" />
 
`192.168.1.101` sends a `Read Request` to `192.168.1.104` for `Maple.txt`. The next packet is the `Read Response`, in which `.104` returns the file contents to `.101`.

---
 
<img width="1113" height="233" alt="image" src="https://github.com/user-attachments/assets/e0421755-c267-4d23-92da-8185211214b8" />
<img width="821" height="163" alt="image" src="https://github.com/user-attachments/assets/bff55ec3-0cf0-45eb-ac50-5f7f2c5cd7e1" />
 
Inspecting the packet bytes and TCP stream reveals sensitive information inside the file, showing how data can move laterally within the network.
 
<img width="1068" height="52" alt="image" src="https://github.com/user-attachments/assets/d8ece2af-30ae-4272-b989-739478a920ac" />
<img width="1102" height="225" alt="image" src="https://github.com/user-attachments/assets/aa8d07e9-8a0e-42c7-ae58-f70db07d2ea7" />
 
Similar `Read Request` and `Read Response` activity appears for the information belonging to **Jessie Kingston**.

---
 
### 4.3 Authentication

<img width="1063" height="39" alt="image" src="https://github.com/user-attachments/assets/f214b4cf-fdd1-4144-8a78-09e75d40c8a9" />
<img width="609" height="167" alt="image" src="https://github.com/user-attachments/assets/54100004-5869-4ffa-a9c2-d4183032af4c" />
 
A `Session Setup Request` shows the account `kporter` attempting to authenticate, meaning it is logging on to `192.168.1.104` over SMB. Expanding the SMB protocol details shows that the client, `.101`, has the host name `DESKTOP-SALES`.

---
 
### 4.4 Executable Transfer and Service Creation

<img width="1197" height="49" alt="image" src="https://github.com/user-attachments/assets/42819ab3-bc88-4a66-a948-d5a120125eb9" />
<img width="339" height="64" alt="image" src="https://github.com/user-attachments/assets/56a9770f-3ecd-4b2d-a0a7-f19a5db1a723" />
 
A `Write Request` begins transferring a file to `.104`. Following the TCP stream reveals an `MZ` header, which indicates a Windows executable.
 
<img width="1131" height="47" alt="image" src="https://github.com/user-attachments/assets/945c2fbe-cff1-496e-829a-5d88da1fc757" />
<img width="707" height="225" alt="image" src="https://github.com/user-attachments/assets/92db35f4-8ced-4564-b411-e5451b794dd1" />
 
A service was then created on `.104`.
 
<img width="1208" height="46" alt="image" src="https://github.com/user-attachments/assets/1d993d7c-9069-4ced-a1d4-e84c6c724c50" />
 
My initial assessment was that `googleupdate` was most likely PsExec or related to it.

---

### 4.5 Deeper Investigation and Findings
 
<img width="732" height="447" alt="image" src="https://github.com/user-attachments/assets/8e728dba-4886-4feb-a4ca-0d246516909c" />
<img width="962" height="258" alt="image" src="https://github.com/user-attachments/assets/600e0ac0-d856-484d-8160-8551b4776089" />
<img width="1858" height="691" alt="image" src="https://github.com/user-attachments/assets/bdd3f56c-d793-4b04-a97d-a107667d4a8c" />
<img width="159" height="143" alt="image" src="https://github.com/user-attachments/assets/455dc2b5-7804-4803-9f62-8324978c9003" />
 
I exported `googleupdate.exe` from Wireshark and researched its hash, which confirmed that it is the PsExec service binary (`psexesvc.exe`).
 
---
 
## Recap of Findings
 
- **Data retrieval:** Three text files (`Maple.txt`, `Orbis.txt`, `Zakum.txt`) were retrieved from `192.168.1.104` by `192.168.1.101`, requested on `2024-02-02 15:43:12 UTC`.
- **Sensitive data:** The files contained information about users, job roles, phone numbers, and credit cards.
- **Remote execution:** PsExec was used from `.101` against `.104` with the account `kporter`, creating a service named `googleupdate`.
- **Masquerading:** The executable `googleupdate.exe` is `psexesvc.exe` under a name that resembles a Google updater.
 
### Indicators of Compromise
 
| Type | Value |
|---|---|
| Source IP | `192.168.1.101` |
| Target IP | `192.168.1.104` |
| Account | `kporter` |
| Service name | `googleupdate` |
| File name | `googleupdate.exe` (`psexesvc.exe`) |
| SHA-256 | `cc14df781475ef0f3f2c441d03a622ea67cd86967526f8758ead6f45174db78e` |
 
> PsExec is a legitimate Microsoft Sysinternals tool, so its hash alone does not prove malicious activity. The context (account, source host, service name, and data access) is what makes it suspicious.
 
## Timeline and Attack Chain
 
Events are grouped by stage. Only the file request has a recorded timestamp, so the row order should not be read as exact chronology.
 
| Stage | Activity | Evidence |
|---|---|---|
| Authentication | `kporter` logs on from `DESKTOP-SALES` to `DESKTOP-CEO` | `Session Setup Request` |
| Share discovery | Connection to the host and enumeration of its shares | Packets 54, 56, 64, 91 |
| Collection | Three text files retrieved (`15:43:12 UTC`) | Packet 136, `Read Request` / `Read Response` |
| Admin share access | `kporter` accesses `ADMIN$` (`C:\Windows`) | SMB2 `Tree Connect` |
| Tool transfer | `googleupdate.exe` written to the target | `Write Request`, `MZ` header |
| Execution | `googleupdate` service created on `.104` | Service control traffic |
 
---
 
## Lab Takeaways
 
SMB2 traffic in a PCAP can quickly become confusing and overwhelming. Knowing the key fields makes it much easier to follow the chain of events and interpret the data.
 
| Field | Meaning |
|---|---|
| `Tree Connect Request` | Client requests access to a particular share on the server |
| `Create Request` | Client requests to create or access a file |
| `OpenServiceW` | Opens a Windows service (a Service Control RPC call carried over SMB) |
| `Session Setup Request` | Client requests a new authenticated SMB2 session |
| `NetShareGetInfo` | Obtains information about a requested network share (an RPC call carried over SMB) |
 
- **Learn named pipes.** Malware and post-exploitation tools, such as Cobalt Strike, commonly use them for communication between processes.
- **Export files for further analysis.** Wireshark can extract transferred files (**File → Export Objects → SMB**) for hashing, OSINT, or deeper analysis.
