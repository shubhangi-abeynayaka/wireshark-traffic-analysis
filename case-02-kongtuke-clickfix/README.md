# Case 02: Kongtuke ClickFix Infection (Network Traffic Analysis)

In this case I investigated a packet capture (`.pcap`) from a Windows computer in an Active Directory domain that was infected through a **Kongtuke ClickFix** campaign. Working like an associate SOC analyst, I started with the known internal network layout, identified the infected computer and employee, and then inspected encrypted HTTPS handshakes to list the malicious domains involved.

**Exercise source:** [Malware-Traffic-Analysis.net, 2026-09-11 traffic analysis exercise](https://www.malware-traffic-analysis.net/2026/09/11/index.html). The scenario and packet capture come from the exercise. My investigation steps, reasoning, report, detection ideas, and recommendations are my own write-up.

---

## Quick terms

| Term | Meaning |
| :--- | :--- |
| **Active Directory (AD)** | A Windows network system that manages company computers and user logins centrally. |
| **ClickFix** | A social-engineering trick where a fake website popup convinces a user to copy and run a malicious command on their own PC. |
| **TLS Handshake / SNI** | Before HTTPS traffic is encrypted, the computer sends an unencrypted `Client Hello` message containing the website name (`Server Name Indication`) it wants to reach. |
| **Windows Browser Protocol** | A local Windows networking service that announces computer hostnames and domain roles on the subnet. |
| **Beaconing** | Automated, repeating check-in traffic sent from malware to its controller. |

---

## The scenario

We were investigating **Kongtuke ClickFix** activity inside a corporate Windows Active Directory environment (`overhands[.]org`). In a ClickFix attack, a compromised website displays a fake verification or browser-fix prompt that tricks the user into pasting and running a malicious command via the Windows Run dialog (`Win + R`).

**My job:** Analyze the network capture from the affected LAN segment and write an incident report identifying:
- the IP address of the infected Windows client
- its MAC address
- its hostname
- the Windows user account name
- the full name of the user
- the external domains and IP addresses contacted during the infection

---

## How I approached it: elimination and traffic pivoting

The capture contains **73,779 packets**, so inspecting packets manually one by one is not practical. Instead, I used the known network infrastructure (`10.9.11[.]1` gateway and `10.9.11[.]2` domain controller) to isolate the only active client machine on the subnet, and then pivoted from its IP address to its identity and external HTTPS connections:

```
Subnet layout  ->  infected host IP  ->  MAC + hostname  ->  user account + full name  ->  TLS SNI domains (IOCs)
```

---

## Environment

| Item | Details |
| :--- | :--- |
| Tool | Wireshark |
| LAN segment | `10.9.11[.]0/24` |
| Gateway | `10.9.11[.]1` |
| Domain | `overhands[.]org` (AD environment `OVERHANDS`) |
| Domain controller | `10.9.11[.]2` (`WIN-GTWXC9UYSE4`) |

---

## Investigation, step by step

### Step 1: Find the infected computer's IP address
- **Method:** `Statistics > Endpoints > IPv4`
- **What I did:** I opened the IPv4 endpoints summary to see all active IP addresses on the `10.9.11[.]0/24` subnet.
- **What I saw:** Aside from the router (`10.9.11[.]1`), the Domain Controller (`10.9.11[.]2`), and the broadcast address (`10.9.11[.]255`), only one internal host was communicating externally: **`10.9.11[.]135`**.

![Infected host IP in Endpoints](screenshots/01-victim-ip-endpoints.png)

### Step 2: Find the MAC address
- **Filter:** `ip.src == 10.9.11[.]135`
- **What I did:** I filtered for packets sent from the infected IP and expanded the **Ethernet II** header in the Packet Details pane to view the Layer 2 hardware address.
- **Result:** The MAC address is **`08:d4:0c:7a:29:1e`**.

![Infected host MAC address](screenshots/02-victim-mac-address.png)

### Step 3: Find the computer's hostname
- **Filter:** `browser.response_computer_name`
- **What I did:** Because NBNS packets in this capture only broadcast the domain workgroup name (`OVERHANDS`), I filtered for Windows Browser Protocol host announcements from `10.9.11[.]135`.
- **Result:** The infected computer's hostname is **`DESKTOP-6T17ZFM`**.

![Infected host computer name](screenshots/03-victim-hostname.png)

### Step 4: Find the Windows user account name
- **Filter:** `kerberos.CNameString`
- **What I did:** In an Active Directory domain, user login requests carry the account name inside Kerberos ticket requests (`AS-REQ` / `TGS-REQ`) sent to the Domain Controller (`10.9.11[.]2`). Ignoring the machine account ending in `$` (`DESKTOP-6T17ZFM$`), I extracted the employee's login username.
- **Result:** The user account name is **`gmcdowell`**.

![Kerberos username](screenshots/04-kerberos-username.png)

### Step 5: Find the user's full name
- **Filter:** `samr`
- **What I did:** I inspected the SAMR `QueryUserInfo` response (frame 71543) sent from the Domain Controller (`10.9.11[.]2`) back to `10.9.11[.]135` and expanded `samr_UserInfo > Info21 > Full Name`.
- **Result:** The employee's full name is **Gabriel McDowell**.

![SAMR user full name](screenshots/05-samr-full-name.png)

### Step 6: Trace the ClickFix infection chain over HTTPS (TLS SNI)
- **Filter:** `ip.src == 10.9.11[.]135 && tls.handshake.type == 1` (with routine Microsoft and local AD domains excluded)
- **What I did:** Unlike Case 01, this traffic uses encrypted HTTPS/TLS on port 443, so the HTTP message bodies cannot be read directly. However, the unencrypted `Client Hello` handshake packet reveals the requested domain in the **Server Name (SNI)** field. I added `Server Name` as a column to inspect the sequence of external domains contacted by `10.9.11[.]135`.
- **What I saw:**
  1. **Initial compromised site:** The user first visited `quadcinema[.]com` (`104.196.13[.]170`).
  2. **ClickFix gate:** Immediately afterward, the host contacted `aatthews[.]cfd` (`172.67.205[.]86`), a disposable `.cfd` domain used to serve the fake verification page.
  3. **Payload staging:** Following execution, the PC connected to `www.xos-aploq[.]com`, `jaw.xos-aploq[.]com`, and `soft.xos-aploq[.]com`, along with `nodejs[.]org` and `registry.npmjs[.]org` to retrieve runtime components.

![ClickFix and staging domains in TLS SNI](screenshots/06-clickfix-infection-chain.png)

### Step 7: Identify the repeating C2 beacon domains
- **What I saw:** After the staging connections, `10.9.11[.]135` entered a repetitive, automated loop sending fixed-size TLSv1.2 `Client Hello` packets (`500`, `504`, and `501` bytes) in rotation to three similarly structured domains:
  - `winrun2915[.]com`
  - `logincrypt8338[.]com`
  - `opscast3707[.]net`
- **Why it matters:** Normal human web browsing does not cycle endlessly between three unrelated domains with nearly identical packet lengths. This repeating pattern indicates automated C2 beaconing.

![Repeating C2 beacon connections](screenshots/07-rotating-c2-beacons.png)

---

## Results (IOCs)

Domains and IP addresses are defanged with `[.]` so they cannot be clicked accidentally.

| Category | Indicator | Notes / How Found |
| :--- | :--- | :--- |
| **Infected host IP** | `10.9.11[.]135` | IPv4 Endpoints summary |
| **MAC address** | `08:d4:0c:7a:29:1e` | Ethernet II header |
| **Hostname** | `DESKTOP-6T17ZFM` | Windows Browser Protocol (`browser.response_computer_name`) |
| **User account** | `gmcdowell` | Kerberos (`CNameString`) |
| **Full name** | `Gabriel McDowell` | SAMR `QueryUserInfo` response (frame 71543) |
| **Compromised site** | `quadcinema[.]com` (`104.196.13[.]170`) | Initial website visited before redirect |
| **ClickFix gate domain** | `aatthews[.]cfd` (`172.67.205[.]86`) | Fake verification / ClickFix lure domain |
| **Staging domains** | `www.xos-aploq[.]com`, `jaw.xos-aploq[.]com`, `soft.xos-aploq[.]com` | Resolved to `172.67.155[.]32` and `104.21.34[.]58` |
| **C2 beacon domains** | `winrun2915[.]com`, `logincrypt8338[.]com`, `opscast3707[.]net` | Resolved to `104.21.91[.]138`, `172.67.221[.]70`, `172.67.214[.]168`, `104.21.42[.]254`, `172.67.180[.]55`, `104.21.43[.]143` |

---

## MITRE ATT&CK mapping

| Technique | ID | What I saw |
| :--- | :--- | :--- |
| User Execution | T1204 | User tricked by a ClickFix verification prompt into executing a malicious command |
| Ingress Tool Transfer | T1105 | Secondary staging domains and runtime packages fetched after initial execution |
| Application Layer Protocol: Web Protocols | T1071.001 | Encrypted HTTPS (`TLSv1.2`) used for automated C2 check-in traffic |

---

## What I could not tell from this capture

- **The exact encrypted HTTP URLs and payloads:** Because the C2 traffic used TLS encryption and no decryption keys were provided, I could inspect the domain names via TLS SNI (`Client Hello`) but not the encrypted request bodies.
- **The exact command pasted into Windows Run:** Command execution happens locally on the host (`explorer.exe` / PowerShell / Node.js) and requires endpoint logs (such as Sysmon or Windows Event ID 4688) to confirm.

---

## Recommendations

**Contain now**
1. Isolate `DESKTOP-6T17ZFM` (`10.9.11[.]135` / MAC `08:d4:0c:7a:29:1e`) from the network.
2. Block all identified ClickFix, staging, and C2 domains (`aatthews[.]cfd`, `*.xos-aploq[.]com`, `winrun2915[.]com`, `logincrypt8338[.]com`, `opscast3707[.]net`) at the DNS resolver and firewall/proxy.
3. Reset Active Directory credentials for `gmcdowell` and revoke active sessions.

**Follow up**
4. Check Windows RunMRU registry keys, PowerShell history, and recently installed Node.js packages on `DESKTOP-6T17ZFM`, then re-image the workstation.
5. Search proxy and DNS logs across the `10.9.11[.]0/24` subnet to ensure no other hosts contacted the same domains.

**Detection ideas**
- Alert on newly registered or high-risk TLDs (such as `.cfd`) followed shortly by command-line process execution (`cmd.exe`, `powershell.exe`, `mshta.exe`) spawned by `explorer.exe`.
- Monitor for repetitive, fixed-size TLS handshakes cycling across multiple unfamiliar domains.

---

## What I learned

- Even when malware encrypts its traffic with HTTPS, **TLS `Client Hello` (SNI)** and **DNS** still expose the external domains the infected machine is contacting.
- Adding custom columns in Wireshark (such as `Server Name`) and filtering out routine Microsoft/local traffic turns hundreds of packets into a readable timeline.
- Combining Active Directory traffic (`Kerberos` and `SAMR`) with TLS metadata allows an analyst to connect external C2 domains directly to a specific workstation and employee.

---

## References

- [Exercise page: Malware-Traffic-Analysis.net, 2026-09-11](https://www.malware-traffic-analysis.net/2026/09/11/index.html)
- [MITRE ATT&CK](https://attack.mitre.org/)