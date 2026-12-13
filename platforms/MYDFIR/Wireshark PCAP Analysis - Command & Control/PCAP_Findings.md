# Wireshark Traffic Analysis – Command & Control (Application Layer Protocol: Web Protocols)

## 1. Capture File Properties
We take a look at the **Capture File Properties** to record the timeframe of the traffic:
* **First Packet Captured:** Feb 02, 2024 @ 11:07 AM EST
* **Last Packet Captured:** Feb 02, 2024 @ 11:15 AM EST

<img width="601" height="330" alt="image" src="https://github.com/user-attachments/assets/fcd41a33-a91c-4259-be13-7a446374400f" />

---

## 2. Protocol Hierarchy
We inspect the **Protocol Hierarchy** to identify any protocols that may interest us for Command & Control:
* **Noted Protocols:** `SMB`, `HTTP`, `ICMP`

<img width="511" height="741" alt="image" src="https://github.com/user-attachments/assets/fe95bb42-6d83-46a9-9818-d12c71d2e452" />

---

## 3. Conversations & Internal Traffic
We review **Conversations** to look for any Command & Control server communication and we find IP Address of 192.168.1.101 communicating with the external IP 138.197.170.15
We will note down the external IP address (138.197.170.15) to prefrom OSINT as this can possibly be the C2 server

<img width="723" height="495" alt="image" src="https://github.com/user-attachments/assets/12229804-e00b-4ae9-be1f-b54a00bc3e02" />

We will also note down these two external IPs that appeared in the TCP tab to preform OSINT
IPs: 23.196.185.50 & 13.85.23.206

<img width="729" height="278" alt="image" src="https://github.com/user-attachments/assets/73d15b6a-7806-4c37-ad32-05359b7e5ce6" />

---

## 4. IP OSINT 

<img width="697" height="748" alt="image" src="https://github.com/user-attachments/assets/0daa8099-7242-4387-89c6-9eb8472642b8" />

### IP Reputation Summary: `23.196.185.50`

* **ISP / Owner:** Akamai Technologies, Inc. (AS20940) — Data Center/Web Hosting/Transit
* **Domain / Hostname:** `akamai.com` (`a23-196-185-50.deploy.static.akamaitechnologies.com`)
* **Location:** New York City, New York, United States
* **Reputation:** 0% Abuse Confidence Score (Low Risk, no reports on AbuseIPDB): 4]

<img width="483" height="801" alt="image" src="https://github.com/user-attachments/assets/ccc39404-857c-48ab-8a69-1bf732da6651" />

---

### IP Reputation Summary: `13.85.23.206`

* **ISP / Owner:** Microsoft Corporation (AS8075) — University/College/School
* **Domain:** `microsoft.com`
* **Location:** San Antonio, Texas, United States
* **Reputation:** 0% Abuse Confidence Score (Low Risk) — 8 historical reports across 5 reporters, with the most recent report 11 months ago and none in the last 60 days

---

# 5. TCP/TLS Certificate Analysis 

<img width="188" height="45" alt="image" src="https://github.com/user-attachments/assets/6d6eff26-e08a-47bf-92cf-78495cc5d00f" />
<img width="1126" height="508" alt="image" src="https://github.com/user-attachments/assets/89d375dd-aba0-4753-9e60-ad6feb0f4d08" />

---

### Traffic & TLS Analysis: `23.196.185.50`

* **Wireshark Filter:** Filtered traffic using `ip.addr == 23.196.185.50` to isolate general communication involving this IP address.
* **Protocol & Encryption:** Traffic runs over TCP and TLS (such as TLS 1.2), meaning the application payload itself is encrypted.
* **SNI Extraction:** **SNI** stands for **Server Name Indication** (the domain name the client requests during the TLS handshake). Because this handshake uses TLS 1.2, the `server_name` extension is sent in cleartext in the `Client Hello`, revealing **`oneclient.sfx.ms`**.

<img width="1127" height="200" alt="image" src="https://github.com/user-attachments/assets/7bdd87d6-fcfc-4c72-a96e-faa8ef284c36" />

---

### TLS Certificate Analysis: `23.196.185.50`

* **Certificate Details (from `signedCertificate`):**
  * **Version:** v3 (2)
  * **Serial Number:** `0x3300b7fa3d506507ff4f803289000000b7fa3d`
  * **Signature Algorithm:** `sha384WithRSAEncryption`
  * **Issuer (`rdnSequence`):**
    * **Common Name (`CN`):** `Microsoft Azure TLS Issuing CA 05`
    * **Organization Name (`O`):** `Microsoft Corporation`
    * **Country Name (`C`):** `US`
  * **Certificate Length:** 2140 bytes (additional sections such as `validity`, `subject`, and `subjectPublicKeyInfo` are collapsed in this view)
* **SOC / Threat Hunting Takeaway:** Threat actors setting up command-and-control (C2) or malicious infrastructure often cut corners on certificate fields—leaving default/placeholder values, mismatched or generic subjects, self-signed issuers, or inconsistent metadata—when trying to blend in with legitimate traffic. By aggregating and baselining certificate fields (such as issuers, subjects, and serial patterns) across network telemetry, defenders can spot outliers and uncover strong starting points for deeper traffic investigations.

---

# 6. OSINT on Possible C2 Server

### Potential C2 & Data Exfiltration Analysis: `138.197.170.15`

* **IP Reputation & Past Activity:** Hosted on DigitalOcean (`AS14061`, Toronto, Canada), `138.197.170.15` currently shows a 0% Abuse Confidence Score due to no reports in the last 60 days, but has **46 historical abuse reports** across 39 reporters (most recently 2 months ago). Past reports flag this IP for malicious activity—specifically **SSH Brute-Force** (`sshd`) and **Port Scanning** (Port 22)—showing it has previously been used for unauthorized access attempts.

<img width="489" height="820" alt="image" src="https://github.com/user-attachments/assets/5a25faa6-3fe2-41e4-bf43-02a9a8fda81e" />
<img width="469" height="732" alt="image" src="https://github.com/user-attachments/assets/be801f18-b9a1-459b-801c-b4612e784970" />

---

* **Suspicious Outbound Traffic (`HTTP POST`):** Filtering Wireshark for `138.197.170.15` reveals an unencrypted HTTP `POST` request (`POST /oauth2/db/database/api/php/db`) sent from internal host `192.168.1.101` to the external IP over port 80.
* **Why It Matters:** Because an HTTP `POST` sends data from a client to a server, an internal machine posting directly to an external IP with a history of malicious activity is a strong indicator of potential **C2 (Command and Control) communication** or **data exfiltration**—meaning sensitive information may have been uploaded out of the network.

<img width="914" height="32" alt="image" src="https://github.com/user-attachments/assets/d5e40b38-a812-4420-909b-a0764a57026e" />

---

### Outbound HTTP GET & Stream Analysis: `138.197.170.15`

* **Wireshark Filter:** Applied `(http.request.method == "GET") && (ip.dst == 138.197.170.15)` to see what resources the internal host (`192.168.1.101`) was requesting or attempting to retrieve (such as scripts or tools) from the external server.

<img width="359" height="51" alt="image" src="https://github.com/user-attachments/assets/2836f024-06c7-4d2e-9ba2-df42897bf152" />

---
  
* **Observed Requests:** The host sent multiple HTTP `GET` requests over port 80 for JavaScript-style paths (`/bundles/backbone.js?g=73960091`, `/bootstrap.min.js?q=900f61547`, `/scripts/route.js?q=93493267`).

<img width="918" height="59" alt="image" src="https://github.com/user-attachments/assets/a719ba57-cad5-414d-aae6-083d3df8cc22" />

---

* **HTTP Stream Inspection:** Following the HTTP stream (`tcp.stream eq 50`) revealed encoded/encrypted-looking payload strings (such as `eTKfaaaaaaacZ...`) inside the traffic—meaning the actual contents cannot be confirmed from plaintext alone without decoding or decryption.

<img width="951" height="746" alt="image" src="https://github.com/user-attachments/assets/ce28a6d5-c60a-401a-aaab-2cc170f53239" />

---

## Lab Takeaways

* **PCAP Alone Isn't Always Enough:** A packet capture can highlight suspicious signs—like outbound `HTTP POST` requests to an IP with past abuse reports or encoded payloads—but it can't confirm on its own that a host is acting as a C2 server.
* **Next Step with Zeek & Suricata:** Using **Zeek** for rich network connection/HTTP metadata and **Suricata** for signature/alert detection will help validate suspicious traffic patterns across the capture.
* **Confirming with EDR & Endpoint Telemetry:** Pairing network data with an **EDR** and endpoint telemetry—such as process creation (Sysmon Event ID 1) and network connection events (Sysmon Event ID 3)—shows which exact process initiated the connection, turning a hunch into solid confirmation.




