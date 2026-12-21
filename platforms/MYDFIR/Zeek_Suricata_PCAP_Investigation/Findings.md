# Zeek-Suricata PCAP Analysis

## Copying PCAP File from Host to VM

<img width="1091" height="119" alt="image" src="https://github.com/user-attachments/assets/4903fd8a-ebe5-4bd3-a427-f5fde575883f" />

<img width="512" height="241" alt="image" src="https://github.com/user-attachments/assets/d14aeae1-57d6-46e5-8bd7-e39c7c3003e8" />

## Analyzing the PCAP

<img width="651" height="148" alt="image" src="https://github.com/user-attachments/assets/6083ee62-bd94-406f-8cb2-9a78ab35fd63" />

**eve.json:** Traffic Logs
**fast.log:** Any signatures that will trigger
**stats.log:** Operational Logs that provide details about Execution
**suricata.log:** Operational Logs that provide details about Execution

---

### Transforming Data

We want to transform the Data and focus on the Signature found called "Malware Darkgate Stealer CnC Checkin" from IP 10.1.30[.]101 Port 59053 over to 94.131.101[.]186 Port 8094

<img width="1293" height="166" alt="image" src="https://github.com/user-attachments/assets/cab7d599-e5ef-4702-81b8-fa7834f90a39" />

Commands to transform Data:

*wc -l fast.log* 

*awk '{ split($(NF-2), ip, ":"); print ip[1] }' fast.log | sort | uniq -c | sort -nr*

The awk command only outputs the source IP and the commands after pipe removed duplicated IPs and sorted them in highest to lowest IP counts

<img width="1037" height="50" alt="image" src="https://github.com/user-attachments/assets/6d5fcf02-5e99-416b-b93c-e94ccf747aec" />

We save this output into a new file

<img width="1169" height="50" alt="image" src="https://github.com/user-attachments/assets/6aee857b-a1af-47d6-9316-cea36bc3105c" />

---

### Feeding PCAP into Zeek

For some reason zeek on its own wasn't working so I used the Absolute File Path.

<img width="711" height="47" alt="image" src="https://github.com/user-attachments/assets/885dbf06-fbdc-4e6e-9968-e90b91a23f24" />

**New Files Created:**

**conn.log:** Contains Traffic Related to Network Connections
**dns.log:** Contains DNS Queries and Responses
**files.log:** Are Traffic that contains files
**http.log:** HTTP Traffic
**eve.json:** Contains Suricata alerts, network events, and telemetry in JSON format
**packet_filter.log:** Contains Zeek records of packets accepted or dropped by capture filters
**ssl.log:** Contains TLS/SSL handshake metadata, certificates, and encryption details

**Fields:**

<img width="1245" height="474" alt="image" src="https://github.com/user-attachments/assets/fdebcb81-6038-42bd-8482-787500691b34" />

**ts:** Timestamp
**orig:** Source (initiator of the connection)
**resp:** Destination (responder to the connection)
**h:** Host (IP address)
**p:** Port

**Parsing the Data:**

#### conn.log file

<img width="928" height="372" alt="image" src="https://github.com/user-attachments/assets/cefae55a-1c64-477a-a291-4c44ee130c6c" />

#### dns.log file

<img width="1263" height="333" alt="image" src="https://github.com/user-attachments/assets/120b83e1-b3d7-49d6-840f-c4903c6eda18" />
<img width="1030" height="90" alt="image" src="https://github.com/user-attachments/assets/62b85448-333e-4644-acb3-bbfed3d78fe4" />




