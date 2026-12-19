# Wireshark Traffic Analysis – Command & Control (Application Layer Protocol: Web Protocols)

## SHA256 HASH DIGEST VERIFICATION

<img width="621" height="116" alt="image" src="https://github.com/user-attachments/assets/cf677d38-61aa-4a38-820c-01fd179da07e" />

<img width="817" height="117" alt="image" src="https://github.com/user-attachments/assets/cbc0472e-00dc-46c8-b1ae-35ea44acb7c4" />

---

## 1. Capture File Properties
We take a look at the **Capture File Properties** to record the timeframe of the traffic:
* **First Packet Captured:** Feb 03, 2024 @ 11:20 AM EST
* **Last Packet Captured:** Feb 02, 2024 @ 11:22 PM EST

<img width="336" height="108" alt="image" src="https://github.com/user-attachments/assets/e2fe9b8f-56d7-4982-9b07-729504e41898" />

---

## 2. Protocol Hierarchy
We inspect the **Protocol Hierarchy** to identify any protocols that may interest us:
* **Noted Protocols:** `TCP/UDP`, `SMB`, `HTTP`, `ICMP`

<img width="501" height="519" alt="image" src="https://github.com/user-attachments/assets/f52700ea-2e2a-4097-b21f-d0dbd3234498" />

---

## 3. Conversations & Internal Traffic
We review **Conversations** to look for any Exfiltration activity and we find IP Address of 192.168.100.200 communicating data with multiple external endpoints
We will note down the external IP address (182.150.49.96) to prefrom OSINT since this is the server with the highest upload size

<img width="1020" height="366" alt="image" src="https://github.com/user-attachments/assets/c48e128d-1017-4917-b8a9-151cba8f0025" />

Many IP Port scans for 443 and 80 on multiple public addresses

<img width="389" height="452" alt="image" src="https://github.com/user-attachments/assets/6deedac6-1476-40bd-8171-a812545567dc" />

---

## 4. IP OSINT 

<img width="1247" height="487" alt="image" src="https://github.com/user-attachments/assets/40c91ca3-165d-4b43-8019-1f204aeccb72" />
<img width="1689" height="139" alt="image" src="https://github.com/user-attachments/assets/996cc0b3-0876-41dc-a1af-b844f4cbc883" />

### IP Reputation: `184.150.49.96`

* **ISP / Owner:** Bell Canada (AS577), Fixed Line ISP
* **Domain / Hostname:** `bell.ca`
* **Location:** Montreal, Quebec, Canada1
* **Reputation:** 0% Abuse Confidence Score (Low Risk, Neutral Activity). 1 report total from 1 anonymous reporter on 2026-03-10, categorized as "Hacking" with the comment "Potential malicious connection". No reports in the last 60 days.
* **Source:** AbuseIPDB (ISP and location data via IPinfo)
* **Assessment:** Low risk. The lone report is old and unverified, and the score has decayed to 0%. This is an ISP-assigned address, not a hosting or data center range, so it is worth correlating against local logs rather than treating as clean or malicious.

### Analysis: `184.150.49.96`

**Verdict:** Benign (Microsoft Edge update traffic via BITS)

**Evidence**
* Host `192.168.100.200` sent HTTP requests to `184.150.49.96`: a `HEAD`, then a `GET`, to `/filestreamingservice/files/<GUID>`
* `Host:` header was `msedge.b.tlu.dl.delivery.mp.microsoft.com`, Microsoft's Edge update delivery domain
* `User-Agent:` was `Microsoft BITS/7.8`, the Windows Background Intelligent Transfer Service
* The HEAD then GET pattern matches how BITS checks file size before downloading
* Traffic flowed mainly inbound (download), which does not match exfiltration behavior

<img width="966" height="116" alt="image" src="https://github.com/user-attachments/assets/6542dbe0-e76e-4740-89d4-5b55358a1f63" />
<img width="1448" height="131" alt="image" src="https://github.com/user-attachments/assets/14bcea89-632c-4bae-af70-c6aa51301628" />

**Conclusion:** Legitimate update traffic. No further action needed.

---

## Pivot: `192.168.100.101` (DNS, port 53)

<img width="373" height="199" alt="image" src="https://github.com/user-attachments/assets/019b1088-deba-4dee-9aaf-2cab389a9f38" />
<img width="1913" height="148" alt="image" src="https://github.com/user-attachments/assets/7116e25f-6198-4bcb-94ba-42da466a866d" />

Found a DNS Query Request + Response which contained "passwords.txt".

After decoding it from Hex we got the data being Exfiltrated:

<img width="950" height="567" alt="image" src="https://github.com/user-attachments/assets/b98562d0-fe82-4d7b-8010-93f2e3456af9" />

---

## Lab Takeaways:

This PCAP demonstrates a known technique attackers use called DNS Exfiltration which is used to blend in with normal traffic. 
One method of detection is to add a rule that alerts when a query contains a input length of 30 or more. There are false positives but that is part of the analysis.


Additionally, its important to note that not all activity that contains high data transfer are confirmed malicious. It is important to look at other services and get comfortable at recognizing what normal activity looks like in the environment.
