# Wireshark Traffic Analysis – Network Service Discovery

## 1. Capture File Properties
We take a look at the **Capture File Properties** to record the timeframe of the traffic:
* **First Packet Captured:** Feb 02, 2024 @ 10:43 AM EST
* **Last Packet Captured:** Feb 02, 2024 @ 10:44 PM EST

<img width="598" height="425" alt="image" src="https://github.com/user-attachments/assets/0a2639e3-7c5d-4780-8c88-3f1b5c01c572" />

---

## 2. Protocol Hierarchy
We inspect the **Protocol Hierarchy** to identify any protocols that may interest us:
* **Noted Protocols:** `LLDP`, `DNS`, `HTTP`, `TLS`, `ARP`, `SMB`

<img width="931" height="662" alt="image" src="https://github.com/user-attachments/assets/df860be7-18da-4fe2-8c5c-dce750d07c44" />


## 3. Internal Traffic & Port Scans

We review **Conversations** to look for internal IP communication and we see higher amounts of data being sent from IP of 192.168.1.101 to 192.168.1.104

The TCP tab confirms the suspicious even more as there was communication between the IPs on Port 445 (SMB), which attackers commonly use to move laterally across the network. 

<img width="726" height="580" alt="image" src="https://github.com/user-attachments/assets/fd0a7420-92d5-490f-8868-0b7757623b65" />

<img width="723" height="369" alt="image" src="https://github.com/user-attachments/assets/c6d164df-5e32-4794-b8f3-5fdebce10653" />

### 4. Taking a look at SMB2 Activity

Key Fields: Tree Connect Request, Create Request, Session Setup Request, NetShareGetInfo

<img width="358" height="31" alt="image" src="https://github.com/user-attachments/assets/1a5b62db-9b67-4e1b-9124-5f0fa0f10d4d" />
<img width="212" height="18" alt="image" src="https://github.com/user-attachments/assets/3458fb99-ea5a-4977-a1c6-c773e8247f1b" />
<img width="180" height="20" alt="image" src="https://github.com/user-attachments/assets/0b6e6a7a-c8cb-4e80-aa98-ebe60e8225a8" />

Packet No. 54 shows us a Tree Connect Request to DESKTOP-CEO and we add this and file name to column for more visibility

<img width="989" height="51" alt="image" src="https://github.com/user-attachments/assets/5d646e7a-55c6-4cfb-acb2-0f5723f878f3" />

Packet No. 56 give us a named pipe "srvsvc" which are used to communicate between processes on the same computer. We'll also add the filename to the column.





