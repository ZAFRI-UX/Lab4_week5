# Lab 4: Active Footprinting

**Individual Lab Report | Chapter 3, Week 5: Reconnaissance & Footprinting**

| | |
|---|---|
| **Name** | Muhammad Imran Zafri bin Mohd Suhaini |
| **Class** | IKB21403 L01-B03 |
| **Target** | DVWA (intentionally vulnerable web application) running in Docker on my own lab VM. No public or real systems were scanned. |

## Active Footprinting Activities (Index)

This report demonstrates **five distinct active footprinting activities**, each with its own evidence and interpretation:

1. **Host discovery scanning** (`nmap -sn`) — §3.2–3.3
2. **Service/version detection scanning** (`nmap -sV`) — §4.1, §4.3
3. **Scan-type comparison** (`-sT` connect scan vs `-sS` SYN scan vs `-sV` version scan) — §4.2
4. **Banner grabbing via HTTP** (`curl -I`) — §4.1, §4.4
5. **Cross-host verification from a second machine** (ping, `Test-NetConnection`, `curl.exe` from a Windows host) — §4.4

## 1. Objective and Scope

This lab asks for one safe, intentionally vulnerable target and a report. The report covers the target setup, my attacker machine, and the findings with evidence and limitations. Following the Week 5 briefing, I only tested systems I own and only used safe discovery and service-detection scans. I did not exploit, brute-force, keep access to, or damage anything.

## 2. Part 1: Lab Setup

### 2.1 Attacker host

The attacker is a Kali Linux virtual machine (VM) in VirtualBox with two network adapters. Adapter 1 (`eth0`) is on the VirtualBox host-only network. Adapter 2 (`eth1`) is on a NAT network.

![Figure 1: Kali VM, Adapter 1, Host-only Adapter, cable connected](evidence/fig01-adapter1-hostonly-running.png)
*Figure 1: Kali VM, Adapter 1: Host-only Adapter, cable connected (VM running, so fields are greyed out)*

![Figure 2: Kali VM settings (powered off), Adapter 1 Host-only, MAC 080027BBAD00](evidence/fig02-adapter1-hostonly-poweredoff-mac.png)
*Figure 2: Kali VM settings (VM powered off), Network, Adapter 1: Host-only Adapter, Intel PRO/1000 MT Desktop, MAC 080027BBAD00*

The MAC address in Figure 2, `080027BBAD00`, is the same as the eth0 MAC (`08:00:27:bb:ad:00`) seen later in Figure 6.

![Figure 3: Adapter 2, NAT, MAC 08002746BDAD](evidence/fig03-adapter2-nat-mac.png)
*Figure 3: Kali VM, Network, Adapter 2: NAT, Intel PRO/1000 MT Desktop, MAC 08002746BDAD, cable connected*

This is the adapter that appears as `eth1` (`10.0.3.15/24`) and whose IPv6 link-local address (seen later in Figure 6) is derived from the same MAC.

### 2.2 Target setup (victim)

I did not have a separate target VM, so I ran DVWA in Docker on the same Kali VM. I installed Docker from the Kali repositories and started the service.

![Figure 4: Installing Docker and starting the service](evidence/fig04-installing-docker.png)
*Figure 4: Installing Docker (docker.io) and starting the service with systemctl*

Then I downloaded the DVWA image and started it with port 80 published, so it can be reached on that port.

![Figure 5: docker run dvwa and docker ps showing it Up](evidence/fig05-docker-run-dvwa-ps.png)
*Figure 5: `sudo docker run -d -p 80:80 --name dvwa vulnerables/web-dvwa`, then `docker ps`: container dvwa is Up with `0.0.0.0:80->80/tcp`*

> **Important:** the attacker and the target are the same machine. This limits how far the results apply to other setups. See Section 5 (Limitations).

## 3. Part 2: Own Host and Discovered Hosts

### 3.1 Own interface and route (initial state)

At the start, `eth1` had the address `10.0.3.15/24` and used the gateway `10.0.3.2` (a NAT network). `eth0` was UP (turned on) but had no IPv4 address.

![Figure 6: ip -br addr and ip route showing eth1=10.0.3.15/24, eth0 no IPv4](evidence/fig06-ip-br-addr-route-initial.png)
*Figure 6: `ip -br addr` and `ip route`: eth1 = 10.0.3.15/24, default via 10.0.3.2; eth0 has no IPv4 address*

### 3.2 Active Footprinting Activity 1a — Host discovery (false positive)

I first ran `nmap -sn` (a host discovery scan) on `192.168.56.0/24`, the example range from the slides. At that time Kali had no address on that range. Nmap reported **all 256 addresses as up**, including `.0` and `.255`, with odd response times from `0.0002s` to `0.77s`. A /24 range cannot have 256 real hosts — the probes most likely went out through the NAT gateway, and something along that path answered for every address.

![Figure 7: nmap -sn on the wrong range — every address reports Host is up](evidence/fig07-nmap-sn-wrong-range-all-up.png)
*Figure 7: `nmap -sn 192.168.56.0/24` from a host with no address on that subnet: every address reports "Host is up"*

![Figure 8: 256 hosts up in 43.62 seconds — implausible result](evidence/fig08-nmap-sn-256-hosts-43sec.png)
*Figure 8: End of the same scan: "256 IP addresses (256 hosts up) scanned in 43.62 seconds", an implausible result*

This is a **false positive**, so this result was not used as discovery evidence. It is kept here because it demonstrates why a discovery scan's range must be checked against the machine's own address before the result is trusted — the corrected scan in §3.3 below is what was actually used.

### 3.3 Active Footprinting Activity 1b — Host discovery (correct range)

`eth0` was activated on the host-only network using `nmcli`, giving it the address `192.168.56.104/24`.

![Figure 9: nmcli connects eth0, giving 192.168.56.104/24](evidence/fig09-nmcli-connect-eth0-192-168-56-104.png)
*Figure 9: `sudo nmcli device connect eth0`: eth0 is now 192.168.56.104/24*

With `eth0` on the host-only network, `nmap -sn` found **3 of 256 addresses up** — a result that makes sense and confirms the earlier 256-host output was a false result.

![Figure 10: nmap -sn on the correct range finds 3 hosts up](evidence/fig10-nmap-sn-correct-range-3-hosts.png)
*Figure 10: `nmap -sn 192.168.56.0/24` from the host-only interface: 3 hosts up (.1, .100, .104)*

| Address | Likely role | Basis (inferred, not confirmed) |
|---|---|---|
| 192.168.56.1 | Host machine (VirtualBox host-only adapter) | First address of the host-only range; the MAC belongs to a virtual adapter |
| 192.168.56.100 | VirtualBox DHCP server | VirtualBox MAC prefix 08:00:27 (Oracle); the usual DHCP address in this range |
| 192.168.56.104 | My own Kali VM (and DVWA) | Matches `ip -br addr`; Nmap shows no MAC for the machine it runs on |

The roles above are guesses based on MAC prefixes and usual addresses — not confirmed. No separate target host appeared because DVWA runs on Kali itself.

## 4. Part 3: Services and Interpretation

### 4.1 Active Footprinting Activity 2a — First service scans

A `curl`, a discovery scan, and several `-sV` scans were run together against `192.168.56.104`. The `curl` output returned `302 Found` to `login.php` with `Server: Apache/2.4.25 (Debian)` — direct **banner grabbing** evidence (Activity 4). In the same minute, the discovery scan again found 3 hosts. The `-sV` scans of `192.168.56.104`, however, reported ports 80, 443 and 8080 as **filtered** — a port that answers an HTTP request cannot be filtered, so this result conflicts with the curl result above.

![Figure 11: curl banner grab and conflicting first scans](evidence/fig11-curl-and-first-scans-conflict.png)
*Figure 11: curl -I http://192.168.56.104 (302 to login.php, Apache/2.4.25 Debian) and the first scans: discovery shows 3 hosts; -sV reports 80/tcp filtered*

![Figure 12: remaining first-run output — all filtered](evidence/fig12-first-run-all-filtered.png)
*Figure 12: Remaining first-run output: 80, 443 and 8080 all reported as filtered, contradicting the curl result*

To settle this conflict directly, scan types were compared head-to-head (below), rather than trusting either result on its own.

### 4.2 Active Footprinting Activity 3 — Comparing scan types

A TCP connect scan (`-sT`), a SYN scan (`-sS`), and a version scan (`-sV`) were run on loopback (`127.0.0.1`), each with `--reason` and saved to separate files.

![Figure 13: -sT, -sS and -sV compared on loopback](evidence/fig13-sT-sS-sV-loopback-compare.png)
*Figure 13: nmap -sT, nmap -sS and nmap -sV on 127.0.0.1 with --reason, saved to separate files*

| Scan | Result | Interpretation |
|---|---|---|
| `-sT -Pn` on 192.168.56.104 | 80 open (syn-ack); 443 and 8080 closed (conn-refused) | **Trusted:** matches curl and shows real replies |
| `-sS -Pn` on 192.168.56.104 | 80, 443, 8080 all filtered (no-response) | **Not trusted:** raw probes to the machine's own IP get no visible reply — a scanning artifact, not a firewall |
| `-sV` on 127.0.0.1 | 80 open, Apache httpd 2.4.25 (Debian) | **Trusted for the version**; scanned on loopback, not on 192.168.56.104 |

This comparison resolves the conflict from §4.1: the `-sT` connect scan is the trustworthy result, and the earlier `-sS`-based "filtered" readings were an artifact of scanning the machine's own address, not a real firewall.

### 4.3 Active Footprinting Activity 2b — Final service scan

The final scan combines a connect scan with version detection on the target address. It reports port 80 open with Apache httpd 2.4.25 (Debian) and ports 443 and 8080 closed, with the reason for each — saved as `services_final.txt`, timestamp `2026-11-18 16:22 -0500`.

```
nmap -sT -sV -Pn --reason -p 80,443,8080 192.168.56.104
```

![Figure 14: Final combined scan result](evidence/fig14-final-scan-80-open-443-8080-closed.png)
*Figure 14: nmap -sT -sV -Pn --reason -p 80,443,8080 192.168.56.104: 80 open (syn-ack, Apache httpd 2.4.25 Debian); 443 and 8080 closed (conn-refused)*

A repeat scan at 16:29 gave the same result for port 80.

![Figure 15: Repeat scan at 16:29 — same result](evidence/fig15-repeat-scan-1629-80-open.png)
*Figure 15: Repeat scan, 2026-11-18 16:29 -0500: nmap -sT -sV -Pn -p 80 192.168.56.104 reports 80/tcp open, Apache httpd 2.4.25 (Debian)*

At 16:31 the container was checked again with `sudo docker ps` — still Up after 15 minutes — and the same scan was repeated with the same result. The result stayed consistent across three separate runs (16:22, 16:29 and 16:31).

![Figure 16: docker ps still up and third repeat scan at 16:31](evidence/fig16-docker-ps-repeat-scan-1631-80-open.png)
*Figure 16: sudo docker ps (dvwa Up 15 minutes, port 80 published) and nmap -sT -sV -Pn -p 80 192.168.56.104 at 16:31 -0500: 80/tcp open, Apache httpd 2.4.25 (Debian)*

### 4.4 Active Footprinting Activity 5 — Check from a separate machine (Windows host)

All Nmap scans above ran on Kali itself. To get an independent view from a different machine, the target was also tested from the Windows host, `192.168.56.1` on the same host-only network.

![Figure 17: Windows ping to the target succeeds](evidence/fig17-windows-ping-ttl64.png)
*Figure 17: Windows host: ping 192.168.56.104 — 3 of 4 replies, TTL=64, average 0 ms*

Nmap is not installed on the Windows host, so PowerShell `Test-NetConnection` was used instead — it connected to port 80 (`TcpTestSucceeded: True`), matching the Nmap result from Kali. Port 443 failed, which also matches.

![Figure 18: Test-NetConnection port 80 succeeds, 443 fails](evidence/fig18-windows-testnetconnection-port80-443.png)
*Figure 18: Windows PowerShell: Test-NetConnection 192.168.56.104 -Port 80 succeeds; -Port 443 fails (source 192.168.56.1)*

Port 8080 was tested the same way and also failed, matching the conn-refused (closed) result from Nmap.

![Figure 19: Test-NetConnection port 8080 fails](evidence/fig19-windows-testnetconnection-port8080-fail.png)
*Figure 19: Windows PowerShell: Test-NetConnection 192.168.56.104 -Port 8080 fails (source 192.168.56.1, ping succeeds)*

Finally, `curl.exe` from the Windows Command Prompt returned the same `302 Found` / Apache banner seen from Kali — a second, independent view of that banner from another machine (though not independent proof of the version, since it's reading the same banner).

![Figure 20: curl.exe from Windows returns the same banner](evidence/fig20-windows-curlexe-302-found.png)
*Figure 20: Windows Command Prompt: curl.exe -I http://192.168.56.104 returns 302 Found to login.php, Server: Apache/2.4.25 (Debian), Date 18 Nov 2026 21:41:01 GMT*

**Limits of this check:** `Test-NetConnection` only tests whether a TCP connection can be made — it does not identify the service or version, and a failed connection cannot distinguish a closed port from a filtered one.

### 4.5 Findings

| Port | State | Service / version | Evidence | Confidence |
|---|---|---|---|---|
| 80/tcp | open | http, Apache 2.4.25 (Debian) | Figures 14, 15, 16 (syn-ack); curl headers in Figure 11; loopback scan in Figure 13; Windows checks in Figures 18, 20 | High that it is open; medium for the version (banner-based) |
| 443/tcp | closed | https | Figure 14 (conn-refused); Windows check in Figure 18 (connection failed) | High |
| 8080/tcp | closed | http-proxy | Figure 14 (conn-refused); Windows check in Figure 19 (connection failed) | High |

**Interpretation:** a web server is open on port 80 and redirects to a login page. Two other ports often used for web services (443 and 8080) are not listening. Apache 2.4.25 looks like an old version, so in a real environment it should be checked against the application inventory and patched. This version is only a hint from the banner and is not a confirmed vulnerability, so nothing is called "confirmed" without further checking.

### 4.6 Saved scan output files

The Nmap output was saved with `-oN` so each result can be checked against the raw file.

![Figure 21: ls of saved scan output files and cat of services_final.txt](evidence/fig21-ls-services-final-txt.png)
*Figure 21: ls -l *.txt in the Kali home folder (timestamps 18 Nov) and cat services_final.txt, which records the command and the 16:22:04 scan start*

Files provided: `discovery_final.txt` (16:20), `services_final.txt` (16:22), `services_connect.txt` and `services_loopback.txt` (16:21), `services_syn.txt` (16:21), and the first-run files `services_web.txt`, `services_webports.txt` and `services_http.txt` (16:20). `discovery.txt` (16:06) is the earlier correct 3-host scan; the wrong-network 256-host scan was overwritten when the name `discovery.txt` was reused, so it is shown only by the screenshots in Figures 7 and 8. `services_syn.txt` is owned by root because it was run with `sudo`.

All raw files are in [`evidence/scan-output/`](evidence/scan-output/).

## 5. Part 4: Limitations and Risks

- The attacker and the target are the same machine (DVWA in Docker on Kali), so there is no real network path between them. Firewall and filtering behaviour is not like a separate host. The TCP check from the Windows host (§4.4) helps a little, but it only tests connections to ports 80, 443 and 8080.
- The SYN scan reported every port as filtered, while the connect scan and curl showed port 80 open. Raw probes sent to the machine's own address are unreliable, so this is treated as a scanning artifact, not proof of a firewall.
- The first discovery scan (256 hosts up) was a false positive, caused by scanning a range the machine had no address on. Results should always be checked against the machine's own `ip addr` and `ip route`.
- The roles of `.1` and `.100` are guesses from MAC prefixes and usual addresses — not confirmed.
- Only ports 80, 443 and 8080 were scanned, so other services are not ruled out. `nmap -sV` can miss a service or label it wrongly.
- Version text comes from banners, which can be faked, hidden or out of date — it suggests exposure but does not confirm any vulnerability.
- All Nmap scans ran on Kali itself; the Windows host check used `Test-NetConnection` (TCP connect only), so it confirms open/closed ports from a separate machine but gives no Nmap service or version detection. All results are only valid for the times shown in the screenshots.

## 6. Defensive Recommendations

- Never expose an intentionally vulnerable application like DVWA outside an isolated host-only or lab network.
- Show less detail in the banner (e.g. `ServerTokens Prod` in Apache) and keep the web server patched — exact versions help an attacker find known problems.
- Open only the ports that are needed. Closed ports (443 and 8080 here) are the expected result for unused services.
- Check scan results against the machine's own network settings and a second method before reporting a finding.

## 7. Conclusion

The lab target (DVWA in Docker) was scanned only from my own lab machine. Discovery on the host-only range found three hosts. The service scan showed Apache 2.4.25 (Debian) open on port 80, with ports 443 and 8080 closed. The investigation also demonstrated five distinct active footprinting activities — host discovery, service/version scanning, scan-type comparison, HTTP banner grabbing, and cross-host verification — and showed how a wrong scan range and a SYN scan of the machine's own address can each give misleading results. This is why every finding needs a source, timestamp, interpretation and confidence statement.
