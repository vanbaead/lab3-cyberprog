## **Lab 3 Report**
##### CSCY 4742: Cybersecurity Programming and Analytics, Spring 2026

**Name & Student ID**: Adam Vanbaelinghem, 110367801

---

## **Part 1: Developing a Network Sniffer with Python**

### **Task 1: Capturing Raw Packets**
#### **Screenshot**:  
![Task 1 Screenshot](screenshots/task1.png)
#### **Answer to Questions**:  
**Why do we need sudo to run the program?**
Raw sockets (`SOCK_RAW`) allow a process to bypass the normal TCP/IP stack and interact directly with the network interface. This capability could be abused for malicious purposes (like sniffing sensitive data or spoofing packets), so most operating systems (including Linux) restrict raw socket creation to users with administrative privileges (root/sudo).

---

### **Task 2: Dissecting Ethernet Frames**
#### **Screenshot**:  
![Task 2 Screenshot](screenshots/task2:3.png)
#### **Answer to Questions**:  
**Explanation of how MAC addresses and protocol types are extracted and formatted:**
MAC addresses are extracted as 6-byte strings using `struct.unpack`. They are then formatted into a human-readable hexadecimal string separated by colons (e.g., `00:0C:29:XX:XX:XX`). The protocol type (EtherType) is extracted as a 2-byte unsigned short from the end of the 14-byte Ethernet header.

**What does the !6s6sH format in struct.unpack signify?**
The `!` character specifies Network Byte Order (Big-Endian). The `6s` represents a 6-byte string (one for the destination MAC and one for the source MAC). The `H` represents an unsigned short (2 bytes) which corresponds to the EtherType/Protocol field.

**What is the purpose of socket.htons when returning the protocol type?**
`socket.htons()` (Host to Network Short) ensures that the protocol number is correctly converted to network byte order. In this context, it is often used to ensure consistency when comparing the protocol against standard constants (like 8 for IPv4) across different hardware architectures.

---

### **Task 3: Decoding IPv4 Headers**
#### **Screenshot**:  
![Task 3 Screenshot](screenshots/task2:3.png)
#### **Answer to Questions**:  
**Explanation of how IP addresses and protocol types are extracted:**
The IPv4 header is unpacked using `struct.unpack` with the format `!BBHHHBBH4s4s`. The source and destination IP addresses are captured as 4-byte strings and then formatted into the standard dotted-decimal notation (e.g., `192.168.1.1`) by mapping each byte to its string representation. The protocol field (1 byte) identifies the next-level protocol (e.g., 6 for TCP, 17 for UDP).

**What does the !BBHHHBBH4s4s format in struct.unpack represent?**
- `!`: Network Byte Order (Big-Endian)
- `BB`: Two 1-byte unsigned chars (Version/IHL and Type of Service)
- `HHH`: Three 2-byte unsigned shorts (Total Length, Identification, and Flags/Fragment Offset)
- `BB`: Two 1-byte unsigned chars (Time to Live and Protocol)
- `H`: One 2-byte unsigned short (Header Checksum)
- `4s4s`: Two 4-byte strings (Source and Destination IP Addresses)

**What does the 0x0800 value signify in Ethernet protocol?**
The `0x0800` value is the EtherType for the Internet Protocol version 4 (IPv4). It indicates that the data following the Ethernet header is an IPv4 packet.

---

### **Task 4: Parsing Transport Layers (TCP/UDP)**
#### **Screenshot**:  
![Task 4 Screenshot 1](screenshots/task4_1.png)
![Task 4 Screenshot 2](screenshots/task4_2.png)
#### **Answer to Questions**:  
**Explanation of TCP flags and header length calculation:**
TCP flags (like SYN, ACK, FIN, RST) are extracted from a 16-bit field that also contains the Data Offset. We use bitwise AND operations (e.g., `flags & 0x02` for SYN) to check if specific bits are set. The TCP header length is calculated from the "Data Offset" field (the first 4 bits of the 14th/15th bytes). Since this value represents the number of 32-bit words, we shift it right by 12 bits and multiply by 4 to get the length in bytes.

**How is the TCP header length calculated from the offset field?**
The Data Offset field is 4 bits wide. We extract it by shifting the 16-bit offset/reserved/flags value right by 12 bits. We then multiply this 4-bit value by 4 (because it counts 4-byte words) to get the total size of the TCP header in bytes.

**Why is the UDP header simpler than TCP?**
UDP is a connectionless, "best-effort" protocol that does not provide reliability, flow control, or error recovery. Therefore, it only needs enough information to route the packet to the correct application (ports) and verify integrity (checksum/length), resulting in a much smaller 8-byte header compared to TCP's 20-byte minimum header.

**What are the differences between TCP and UDP in terms of packet structure and reliability?**
TCP is connection-oriented and provides reliable, ordered, and error-checked delivery. Its header includes sequence numbers and acknowledgment numbers to track data. UDP is connectionless and provides no guarantee of delivery or ordering. Its header is minimal, containing only port numbers, length, and a checksum, making it faster but less reliable.

---

### **Task 5: Dissecting ICMP Packets**
#### **Screenshot**:  
![Task 5 Screenshot](screenshots/task5.png)
#### **Answer to Questions**:  
**What are the common types of ICMP messages, and how are they used in networking?**
Common types include:
- **Type 8 (Echo Request)**: Used by `ping` to request a response from a host.
- **Type 0 (Echo Reply)**: The response sent to an Echo Request.
- **Type 3 (Destination Unreachable)**: Indicates that a packet could not be delivered to its destination.
- **Type 11 (Time Exceeded)**: Used by `traceroute` when a packet's TTL reaches zero.

**Why is the checksum field critical in ICMP packets?**
The checksum is used for error-checking the ICMP header and data. Since ICMP is primarily used for reporting network errors and diagnostics, ensuring the integrity of the diagnostic message itself is vital to avoid misleading information.

**How can analyzing ICMP traffic help in network diagnostics and security?**
In diagnostics, ICMP helps determine if a host is alive (`ping`) and identify the path to a destination (`traceroute`). In security, unusual ICMP traffic can signal network scanning (reconnaissance), ICMP flooding (DoS), or unauthorized network redirections (Man-in-the-Middle attacks).

---

### **Task 6: Parsing HTTP and DNS Packets**
#### **Screenshot**:  
![Task 6 Screenshot (HTTP)](screenshots/task6.png)
![Task 7 Screenshot (DNS)](screenshots/task7.png)
#### **Answer to Questions**:  
**What does the decoded payload reveal about the HTTP request/response structure?**
The decoded payload reveals that HTTP is a plain-text protocol. It shows the request method (e.g., `GET`, `POST`), the resource path, the HTTP version, and various headers such as `Host` or `User-Agent`. Responses show status codes (e.g., `200 OK`) and server information.

**Identify any HTTP request methods or response status codes captured in the payload. What do they indicate?**
- `GET`: Indicates the client is requesting data from the server.
- `200 OK`: Indicates the server successfully processed the request and is returning the data.
- `POST`: Indicates the client is sending data to the server (e.g., form submission).

**How does the transaction ID ensure queries are matched to their corresponding responses in DNS communication?**
The 16-bit Transaction ID is a unique identifier generated by the client for each query. The DNS server must include the same ID in its response. This allows the client to match multiple concurrent queries to their respective answers, even though UDP is connectionless.

**What do the flags in DNS packets indicate about the type of query or response (e.g., authoritative, recursive)?**
DNS flags provide metadata:
- **QR**: Distinguishes between a query (0) and a response (1).
- **AA (Authoritative Answer)**: Indicates if the responding server is the authority for the domain.
- **RD (Recursion Desired)**: Set by the client if it wants the server to resolve the query recursively.

**Why might DNS fallback to using TCP instead of UDP in specific cases?**
DNS typically uses UDP for speed. However, it falls back to TCP if the response size exceeds 512 bytes (the limit for standard DNS over UDP), which can happen with large DNSSEC records or zone transfers.

---

### **Part 1 Summary and Analysis**  
In Part 1 of this lab, I developed a raw network sniffer using Python's `socket` library. This process provided a deep, hands-on understanding of the TCP/IP stack by requiring manual dissection of packets from the Data Link layer up to the Application layer.

One of the primary observations during the exercise was the variety of background traffic present on a network interface. Even without active scanning, the sniffer captured various ARP and local discovery packets. When traffic was generated using `nmap`, the sniffer clearly displayed the progression from Ethernet frames (identifying MAC addresses) to IPv4 headers (showing source and destination IPs), and finally to the Transport layer. For TCP traffic, observing the flag transitions—specifically the SYN/ACK sequences during a scan—reinforced the mechanics of the three-way handshake and how different scanning techniques exploit these states.

The implementation highlighted the importance of byte-level precision. Using Python's `struct` module was essential for unpacking raw binary data into human-readable formats. Calculating offsets, such as the TCP header length from bit-shifted fields, demonstrated how efficiently network protocols pack information into small bit-fields.

A significant challenge was handling the diversity of application-layer data. While HTTP is plain-text and relatively easy to decode, I implemented error handling (using `try-except` blocks for `UnicodeDecodeError`) to prevent the sniffer from crashing when encountering binary payloads or non-UTF-8 characters. Another challenge was correctly identifying protocol numbers (e.g., EtherType 0x0800 for IPv4) and ensuring the nested dissection functions were called in the correct order. Resolving these issues emphasized the "onion-like" nature of encapsulation in network communications. Overall, this task successfully bridged the gap between theoretical protocol knowledge and practical network analysis.

---

## **Part 2: Sniffing with Scapy**

### **Task 1: Capturing Packets with Scapy**
#### **Screenshot**:  
  *(Insert Screenshot)*  
#### **Answer to Questions**:  
  *(Provide answer here)*

---

### **Task 2: Parsing Ethernet and IP Layers**
#### **Screenshot**:  
  *(Insert Screenshot)*  
#### **Answer to Questions**:  
  *(Provide answer here)*

---

### **Task 3: Parsing Transport Layers**
#### **Screenshot**:  
  *(Insert Screenshot)*  
#### **Answer to Questions**:  
  *(Provide answer here)*

---

### **Task 4: Parsing ICMP Packets**
#### **Screenshot**:  
  *(Insert Screenshot)*  
#### **Answer to Questions**:  
  *(Provide answer here)*

---

### **Task 5: Parsing HTTP and DNS Packets**
#### **Screenshot**:  
  *(Insert Screenshot)*  
#### **Answer to Questions**:  
  *(Provide answer here)*

---

### **Part 2 Summary and Analysis**  


---
