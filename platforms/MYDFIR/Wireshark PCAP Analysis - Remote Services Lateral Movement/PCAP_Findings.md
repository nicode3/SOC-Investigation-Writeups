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

<img width="825" height="30" alt="image" src="https://github.com/user-attachments/assets/ba0bc73a-5fdb-4875-905d-539f4401f3dc" />
<img width="388" height="116" alt="image" src="https://github.com/user-attachments/assets/96388e5c-b93f-4036-a87a-ce606e3cae94" />

Packet No. 64 gives us a NetShareEnumAll request pointing to the server "desktop-ceo". Saying the named pipe for the service was used to enumaerate a network share pointing to desktop-ceo

<img width="579" height="24" alt="image" src="https://github.com/user-attachments/assets/7424d0ef-ab47-49f5-a8a9-5aa99fef8162" />
<img width="358" height="285" alt="image" src="https://github.com/user-attachments/assets/e50bb54e-a7ac-4436-a2bf-672144344d5d" />

Packet No. 91 gives us a NetShareGetInfo request, which a share name of client which means there is a network share name of client on the computer DESKTOP-CEO

<img width="1006" height="43" alt="image" src="https://github.com/user-attachments/assets/a03abc8c-3c0e-4d88-863d-0a6f95d5da57" />

Packet No. 136 shows us 3 files being transferred from 192.168.1.104 to 192.168.1.101. We are able to identify files being moved around with activity like this. 

Should the user on 101 should have access to those 3 files? 

<img width="291" height="41" alt="image" src="https://github.com/user-attachments/assets/97743a23-b1fc-4a9e-a7c4-fc167517d76b" />

Create Response File will show you activity of files being transferred or read

<img width="1069" height="31" alt="image" src="https://github.com/user-attachments/assets/f76a805c-e64d-4f5d-bba5-0dc4dbd4c4f0" />
<img width="1053" height="29" alt="image" src="https://github.com/user-attachments/assets/965903ad-7f95-4b0f-b163-af8a6d98f14f" />

We have a Read Request from 192.168.1.101 to 192.168.1.104 for the Maple.txt file and the next packe shows us a Read Response meaning that the IP of .104 opening the file so .101 can read it

<img width="1113" height="233" alt="image" src="https://github.com/user-attachments/assets/e0421755-c267-4d23-92da-8185211214b8" />
<img width="821" height="163" alt="image" src="https://github.com/user-attachments/assets/bff55ec3-0cf0-45eb-ac50-5f7f2c5cd7e1" />


Taking a look at the bytes and TCP stream we see sensitive information within the file and we are now seeing how information can be moving laterally within the network.

<img width="1068" height="52" alt="image" src="https://github.com/user-attachments/assets/d8ece2af-30ae-4272-b989-739478a920ac" />
<img width="1102" height="225" alt="image" src="https://github.com/user-attachments/assets/aa8d07e9-8a0e-42c7-ae58-f70db07d2ea7" />

Here we see the similar Read Request and Response Activity for the information of Jessie Kingston

<img width="1063" height="39" alt="image" src="https://github.com/user-attachments/assets/f214b4cf-fdd1-4144-8a78-09e75d40c8a9" />
<img width="609" height="167" alt="image" src="https://github.com/user-attachments/assets/54100004-5869-4ffa-a9c2-d4183032af4c" />


Session Setup Reuest , user kporter is trying to authenticate. We expand on the SMB protocol and find that .101 has the Host Name of DESKTOP-SALES

<img width="1197" height="49" alt="image" src="https://github.com/user-attachments/assets/42819ab3-bc88-4a66-a948-d5a120125eb9" />
<img width="339" height="64" alt="image" src="https://github.com/user-attachments/assets/56a9770f-3ecd-4b2d-a0a7-f19a5db1a723" />

Write Request to start downloading the file. We Open TCP Stream to see a message with a MZ header that indicated it is an executable

<img width="1131" height="47" alt="image" src="https://github.com/user-attachments/assets/945c2fbe-cff1-496e-829a-5d88da1fc757" />
<img width="707" height="225" alt="image" src="https://github.com/user-attachments/assets/92db35f4-8ced-4564-b411-e5451b794dd1" />

A service was created on the host of .104

<img width="1208" height="46" alt="image" src="https://github.com/user-attachments/assets/1d993d7c-9069-4ced-a1d4-e84c6c724c50" />

Googleupdate is most likely a psexec or related to it

<img width="732" height="447" alt="image" src="https://github.com/user-attachments/assets/8e728dba-4886-4feb-a4ca-0d246516909c" />
<img width="962" height="258" alt="image" src="https://github.com/user-attachments/assets/600e0ac0-d856-484d-8160-8551b4776089" />
<img width="1858" height="691" alt="image" src="https://github.com/user-attachments/assets/bdd3f56c-d793-4b04-a97d-a107667d4a8c" />
<img width="159" height="143" alt="image" src="https://github.com/user-attachments/assets/455dc2b5-7804-4803-9f62-8324978c9003" />


We download googleupdate.exe from Wireshark to find more information from its hash.

We find that is it related to PsExec

---

Recap and Entire timeline

On the IP 192.168.1.101 (DESKTOP-SALES) it authenticated using the username of kporter towards the IP of 192.168.1.104. 

Once the authentication is successful , kporter requested to view the ADMIN$ (C:\Windows).

Kporter then beagn to upload a file called googleupdate.exe
