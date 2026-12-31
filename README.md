# Part 1: UDP Exfiltration Malware Lab (Ghidra, Wireshark and Suricata)

Next: [Part 2: Authentication Logic Analysis and Patch](https://github.com/ezradoherty/ghidra-auth-logic-analysis)

**Ezra Doherty** | December 30, 2026 | Practice lab, not coursework

> The sample is a harmless practice program built to imitate UDP data exfiltration. It only sends to its own machine, and the "stolen" data is fake.

## Summary

`lab1_sample.exe` is a 64-bit Windows program that pretends to be an update service. While it prints update messages, it sends three unencrypted UDP messages to `127.0.0.1:31337`, two seconds apart. Each one carries the computer name, a message number, system uptime, and hardcoded fake account and card data. The destination IP is hidden with a one-byte XOR key.

I found this by reading the code in Ghidra and checked it against the packet capture that came with the lab. I then ran two provided Suricata rules on that capture. They alerted on all three messages.

I did not run the sample. The code findings come from static analysis, and the traffic findings come from the lab's capture.

**Tools:** Ghidra, Wireshark, Suricata 8.0.9

## Files

| File | What it is |
|---|---|
| [`lab1.rules`](lab1.rules) | The two provided Suricata rules |
| [`suricata-alerts.txt`](suricata-alerts.txt) | Alert output from running them |
| [`iocs.csv`](iocs.csv) | Indicators of compromise |

The sample and its capture are not included. Its SHA-256 is in the indicators table.

## 1. First look: imports and strings

I opened the sample in Ghidra, let it analyze, and looked through the functions it imports from `KERNEL32.DLL` and `WS2_32.DLL` to get a sense of what it could do.

| What I found | Why it stood out |
|---|---|
| `Sleep` | Often used by malware to space out beacons |
| `WSAStartup`, `socket`, `htons`, `inet_addr`, `sendto`, `closesocket`, `WSACleanup` | The program uses the network, and `sendto` pointed toward UDP |
| `GetComputerNameA`, `GetTickCount` | It collects information about the host |
| `Update service starting...` and `Update check complete.` | It presents itself as an update service |

![Sleep call in the listing](01-sleep-call.png)
*The `Sleep` call. `0x7d0` is 2000 milliseconds, and the comparison with `3` below it is the loop limit.*

**My first guesses from this:**

- It pretends to be an update while sending data over the network. *Confirmed in sections 4 and 5.*
- It uses `Sleep` to space out beacons. *Confirmed: 2 seconds.*
- No IP address showed up in the strings, so it was probably hidden on purpose to limit traceability. *Confirmed in section 3.*
- It might show the user a list of fake errors after the "update." *Not supported. The main function prints only the two update messages.*

## 2. Proving it uses UDP

![socket and sendto imports](02-socket-import.png)
*`socket` and `sendto` in the import table. The references on the right lead to the code that uses them.*

I followed the reference to `socket` into `FUN_1400016bf`, which turned out to hold the main logic. The call is `socket(2, 2, 0x11)`:

| Argument | Register | Value | Meaning |
|---|---|---|---|
| Family | `ECX` | `2` | `AF_INET` (IPv4) |
| Type | `EDX` | `2` | `SOCK_DGRAM` |
| Protocol | `R8D` | `0x11` (17) | `IPPROTO_UDP` |

![Assembly for the socket call](03-socket-arguments.png)
*The three arguments are loaded just before the call at `14000170e`.*

## 3. Finding the port and the hidden IP

**Port.** The code calls `htons(0x7a69)`. Converted from hex, that is **31337**, which is "elite" in hacker slang and a common CTF port.

![htons call](04-htons-port.png)
*`0x7a69` is loaded just before the `htons` call. The IP conversion with `inet_addr` comes right after.*

**IP.** The address passed to `inet_addr` is filled in by `FUN_14000151e`. That function reads 9 bytes from `140009000` and XORs each one with `0x37`:

| Byte | `06` | `05` | `00` | `19` | `07` | `19` | `07` | `19` | `06` |
|---|---|---|---|---|---|---|---|---|---|
| XOR `0x37` | 1 | 2 | 7 | . | 0 | . | 0 | . | 1 |

The result is **127.0.0.1**. That is the loopback address, so the traffic never leaves the machine. In real malware, this would normally be an address the attacker controls.

**Before:**

![Decoder before annotation](05-decoder-before.png)

**After:**

![Decoder after annotation](06-decoder-after.png)
*The IP decoder before and after I renamed and retyped it.*

**Before:**

![Data before labeling](07-data-before.png)

**After:**

![Data after labeling](08-data-after.png)
*The encoded IP and the `SXF1` marker, before and after labeling.*

## 4. What it sends

`FUN_1400015fe` builds each message with the format `%s|%s|%d|%lu|%s`. At first Ghidra showed only one of the five values. Correcting the signature of the text-formatting function to take a variable number of arguments brought back the rest.

| Field | Value | Source |
|---|---|---|
| 1 | `SXF1` | Fixed marker at `140009009` |
| 2 | Computer name | `GetComputerNameA` (`UNKNOWN` if it fails) |
| 3 | Message number | Loop counter, 1 to 3 |
| 4 | Uptime in milliseconds | `GetTickCount` |
| 5 | `acct=LAB-FAKE-0042;card=0000-TEST` | Hardcoded fake data |

**Before:**

![Message builder before annotation](09-message-before.png)

**After:**

![Message builder after annotation](10-message-after.png)
*The message builder. All five values are visible after the fix.*

## 5. How it all fits together

The main function runs in this order:

1. Starts Windows networking and creates the UDP socket.
2. Decodes the IP and sets the destination to `127.0.0.1:31337`.
3. Prints `Update service starting...`
4. Three times: builds a message, sends it, then waits with `Sleep(2000)`.
5. Prints `Update check complete.`, closes the socket and cleans up.

Nothing in this function checks for or installs an update. The two messages are only a cover story.

To make the code readable, I renamed the functions and variables, applied the `sockaddr_in` structure to the destination address, and added comments at the decoder, the loop and the sleep.

**Before:**

![Main function before annotation](11-main-before.png)

**After:**

![Main function after annotation](12-main-after.png)
*The main function before and after annotation.*

## 6. Checking it against the traffic

I opened the lab's capture in Wireshark and filtered with `udp contains "SXF1"`. It matched the code on every point:

| | Ghidra | Capture |
|---|---|---|
| Destination | `127.0.0.1:31337`, UDP | Same |
| Messages | 3 | 3 |
| Interval | 2 seconds | 2 seconds |
| First bytes | `53 58 46 31` | Same |
| Message numbers | 1, 2, 3 | Same |
| Account data | `acct=LAB-FAKE-0042;card=0000-TEST` | Same, in plain text |

![Three beacons in Wireshark](13-wireshark-packets.png)
*Three messages, two seconds apart.*

![Payload bytes in Wireshark](14-wireshark-payload.png)
*The payload starts with `SXF1`, the same marker found in Ghidra.*

![UDP stream](15-wireshark-stream.png)
*All three messages in plain text. Nothing was sent back.*

The capture shows the computer name `LAB-WIN10-VM`. It was generated for the lab, not recorded from a run.

## 7. Indicators of compromise

| Indicator | Value |
|---|---|
| File name | `lab1_sample.exe` |
| SHA-256 | `695d01c0ed5a64e2dc4ec47bf4abe74fa0eeb804d87b60d99d350350b27aedcf` |
| Destination IP | `127.0.0.1` (XOR-encoded with `0x37` at `140009000`) |
| Port / protocol | 31337 / UDP |
| Payload marker | `SXF1` (`53 58 46 31`) |
| Payload format | `SXF1\|<computer name>\|<number>\|<uptime ms>\|acct=...;card=...` |
| Beacon pattern | 3 messages, 2 seconds apart |
| Host data collected | Computer name and system uptime |
| Console strings | `Update service starting...`, `Update check complete.` |

The marker and payload format are the most useful for detection. The hash matches only this exact file, and `127.0.0.1` can't be blocked because every computer uses it for itself.

## 8. MITRE ATT&CK

| Technique | Evidence |
|---|---|
| T1036 Masquerading | Fake update messages |
| T1027 Obfuscated Files or Information | XOR-encoded IP |
| T1082 System Information Discovery | Computer name and uptime |
| T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol | Plain-text account data over one-way UDP |

I used T1048.003 instead of T1041 (Exfiltration Over C2 Channel) because the main function only sends. It never receives commands or replies.

## 9. Detection

I ran the two provided rules against the lab's capture. They are in [`lab1.rules`](lab1.rules).

| Rule | What it looks for | Alerts on the capture |
|---|---|---|
| 1000001 | The `SXF1` marker followed by the full message layout, on any port | 3 |
| 1000002 | Three `SXF1` messages from one source to port 31337 within 10 seconds | 1 |

```
suricata -r lab1_traffic.pcap -S lab1.rules -l logs -k none
```

![Suricata alerts](16-suricata-alerts.png)
*Three alerts from the first rule and one from the second.*

**Limits**

- The capture holds only the three malicious packets, so this shows the rules catch the beacon. It does not show how they behave on normal traffic.
- Changing the marker or encrypting the message would get past both rules.
- Rule 1000001 also needs the `acct=` and `card=` labels, so changing the data field would get past it. Rule 1000002 doesn't need them, but it depends on port 31337.
- A network sensor would not see loopback traffic. The rules would matter for a version that sends to a real address.

---

*Assisted by Claude and Google.*
