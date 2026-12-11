# Wireshark Traffic Analysis – Network Service Discovery

## 1. Capture File Properties
We take a look at the **Capture File Properties** to record the timeframe of the traffic:
* **First Packet Captured:** Feb 02, 2024 @ 9:40 AM EST
* **Last Packet Captured:** Feb 02, 2024 @ 9:40 PM EST

<img width="771" height="725" alt="Capture File Properties" src="https://github.com/user-attachments/assets/c78ed68b-2ece-477f-afdc-dd3aae9d9e55" />

---

## 2. Protocol Hierarchy
We inspect the **Protocol Hierarchy** to identify any protocols that may interest us:
* **Noted Protocols:** `TCP/UDP`, `DNS`, `HTTP`

<img width="936" height="333" alt="Protocol Hierarchy" src="https://github.com/user-attachments/assets/b40c5826-0c13-4dbf-8c82-4ef103a9319d" />

---

## 3. Conversations & Internal Traffic
We review **Conversations** to look for internal IP communication and uncover how the **Network Service Discovery** technique was used. 
* We focus our attention on the highlighted red box, which indicates internal communication since both IPs are private.

<img width="1218" height="339" alt="Internal IP Conversations" src="https://github.com/user-attachments/assets/b22d8520-4364-4f0b-b77a-4bbabd5ba91f" />

---

## 4. TCP Port Scan Analysis
Moving to the **TCP** tab, we see a pattern showing a **Port Scan** originating from `192.168.1.212` targeting internal IPs ending in `.101` through `.104`. This confirms the Network Service Discovery activity.

<img width="1397" height="698" alt="TCP Port Scan Pattern" src="https://github.com/user-attachments/assets/7f979e71-3e11-4259-830f-9bb9582a44af" />

Next, we filter for traffic that responded back to the suspicious IP (`192.168.1.212`) with a `(SYN, ACK)` flag to see which ports were open:

<img width="662" height="1056" alt="SYN ACK Filter Results" src="https://github.com/user-attachments/assets/74410d6b-e616-4e0e-add5-4f69bfdbd72b" />

---

## 5. Discovered Open Ports
From the scan responses, we identify all open ports across the target hosts:

| Target IP | Open Ports | Notable Services |
| :--- | :--- | :--- |
| `192.168.1.101` | `135`, `139`, `445` | RPC, NetBIOS, SMB |
| `192.168.1.102` | `135`, `139`, `445`, `3389` | RPC, NetBIOS, SMB, **RDP** |
| `192.168.1.103` | `135`, `139`, `445` | RPC, NetBIOS, SMB |
| `192.168.1.104` | `135`, `139`, `445`, `3389` | RPC, NetBIOS, SMB, **RDP** |

> **Key Takeaway:** Hosts `.102` and `.104` both have **RDP (Port 3389)** open, which attackers commonly leverage for lateral movement once inside a network.

<img width="1318" height="382" alt="Open Ports Summary" src="https://github.com/user-attachments/assets/6ba0e2c8-05a0-41ec-af53-90fe7a70f11f" />

