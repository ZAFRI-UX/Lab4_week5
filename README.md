# Lab 4: Active Footprinting

**Individual Lab Report | Chapter 3, Week 5: Reconnaissance & Footprinting**

| | |
|---|---|
| **Name** | Muhammad Imran Zafri bin Mohd Suhaini |
| **Class** | IKB21403 L01-B03 |
| **Target** | DVWA (intentionally vulnerable web application) running in Docker on my own lab VM. No public or real systems were scanned. |

## Active Footprinting Activities (Index)

This report demonstrates **five distinct active footprinting activities**, each with its own evidence and interpretation:

1. **Host discovery scanning** (`nmap -sn`) — §3.2–3.4
2. **Service/version detection scanning** (`nmap -sV`) — §4.1, §4.3
3. **Scan-type comparison** (`-sT` connect scan vs `-sS` SYN scan vs `-sV` version scan) — §4.2
4. **Banner grabbing via HTTP** (`curl -I`) — §4.1, §4.4
5. **Cross-host verification from a second machine** (ping, `Test-NetConnection`, `curl.exe` from a Windows host) — §4.4

## 1. Objective and Scope

This lab asks for one safe, intentionally vulnerable target and a report. The report covers the target setup, my attacker machine, and the findings with evidence and limitations. Following the Week 5 briefing, I only tested systems I own and only used safe discovery and service-detection scans. I did not exploit, brute-force, keep access to, or damage anything.

## 2. Part 1: Lab Setup

### 2.1 Attacker host

The attacker is a Kali Linux virtual machine (VM) in VirtualBox with two network adapters. Adapter 1 (`eth0`) is on the VirtualBox host-only network. Adapter 2 (`eth1`) is on a NAT network.

![Figure 2: Kali VM, Adapter 1, Host-only Adapter, cable connected](evidence/fig02-adapter1-hostonly-running.png)
*Figure 2: Kali VM, Adapter 1: Host-only Adapter, cable connected (VM running, so fields are greyed out)*

![Figure 3: Kali VM settings (powered off), Adapter 1 Host-only, MAC 080027BBAD00](evidence/fig03-adapter1-hostonly-poweredoff-mac.png)
*Figure 3: Kali VM settings (VM powered off), Network, Adapter 1: Host-only Adapter, Intel PRO/1000 MT Desktop, MAC 080027BBAD00*

The MAC address in Figure 3, `080027BBAD00`, is the same as the eth0 MAC (`08:00:27:bb:ad:00`) seen later in Figure 10.

![Figure 4: Adapter 2, NAT, MAC 08002746BDAD](evidence/fig04-adapter2-nat-mac.png)
*Figure 4: Kali VM, Network, Adapter 2: NAT, Intel PRO/1000 MT Desktop, MAC 08002746BDAD, cable connected*

This is the adapter that appears as `eth1` (`10.0.3.15/24`) and whose IPv6 link-local address (seen later in Figure 7) is derived from the same MAC.

### 2.2 Target setup (victim)

I did not have a separate target VM, so I ran DVWA in Docker on the same Kali VM. I installed Docker from the Kali repositories and started the service.

![Figure 5: Installing Docker and starting the service](evidence/fig05-installing-docker.png)
*Figure 5: Installing Docker (docker.io) and starting the service with systemctl*

Then I downloaded the DVWA image and started it with port 80 published, so it can be reached on that port.

![Figure 6: docker run dvwa and docker ps showing it Up](evidence/fig06-docker-run-dvwa-ps.png)
*Figure 6: `sudo docker run -d -p 80:80 --name dvwa vulnerables/web-dvwa`, then `docker ps`: container dvwa is Up with `0.0.0.0:80->80/tcp`*

> **Important:** the attacker and the target are the same machine. This limits how far the results apply to other setups. See Section 5 (Limitations).

## 3. Part 2: Own Host and Discovered Hosts

### 3.1 Own interface and route (initial state)

At the start, `eth1` had the address `10.0.3.15/24` and used the gateway `10.0.3.2` (a NAT network). `eth0` was UP (turned on) but had no IPv4 address.

![Figure 7: ip -br addr and ip route showing eth1=10.0.3.15/24, eth0 no IPv4](evidence/fig07-ip-br-addr-route-initial.png)
*Figure 7: `ip -br addr` and `ip route`: eth1 = 10.0.3.15/24, default via 10.0.3.2; eth0 has no IPv4 address*

### 3.2 Active Footprinting Activity 1a — Host discovery (false positive)

I first ran `nmap -sn` (a host discovery scan) on `192.168.56.0/24`, the example range from the slides. At that time Kali had no address on that range. Nmap reported **all 256 addresses as up**, including `.0` and `.255`, with odd response times from `0.0002s` to `0.77s`. A /24 range cannot have 256 real hosts — the probes most likely went out through the NAT gateway, and something along that path answered for every address.

![Figure 8: nmap -sn on the wrong range — every address reports Host is up](evidence/fig08-nmap-sn-wrong-range-all-up.png)
*Figure 8: `nmap -sn 192.168.56.0/24` from a host with no address on that subnet: every address reports "Host is up"*

![Figure 9: 256 hosts up in 43.62 seconds — implausible result](evidence/fig09-nmap-sn-256-hosts-43sec.png)
*Figure 9: End of the same scan: "256 IP addresses (256 hosts up) scanned in 43.62 seconds", an implausible result*

This is a **false positive**, so this result was not used as discovery evidence. It was kept because it shows why scan results should be checked against the machine's own address and range.

### 3.3 Bringing eth0 onto the host-only network

`dhclient` was not installed, and NetworkManager showed `eth0` as disconnected.

![Figure 10: dhclient command not found](evidence/fig10-dhclient-not-found.png)
*Figure 10: `ip a show eth0` and `sudo dhclient -v eth0`: "command not found"; eth0 still has no IPv4 address*

Activating `eth0` with `nmcli` gave it `192.168.56.104/24`, the VirtualBox host-only range.

![Figure 11: nmcli device connect eth0 gives 192.168.56.104/24](evidence/fig11-nmcli-connect-eth0-192-168-56-104.png)
*Figure 11: `nmcli device status` (eth0 disconnected), then `sudo nmcli device connect eth0`: eth0 is now 192.168.56.104/24*

A typing mistake is also worth recording here: running `nmap -sV <TARGET_IP>` with the placeholder typed literally caused zsh to read the angle brackets as a shell redirect, so the command failed. It was fixed by using the real address.

![Figure 12: zsh placeholder redirect error](evidence/fig12-nmap-sV-target-ip-placeholder-error.png)
*Figure 12: `nmap -sV <TARGET_IP>`: zsh error "no such file or directory: TARGET_IP" (placeholder used literally)*

### 3.4 Active Footprinting Activity 1b — Host discovery (correct range)

With `eth0` on the host-only network, `nmap -sn` found **3 of 256 addresses up** — a result that makes sense and confirms the earlier 256-host output was a false result.

![Figure 13: nmap -sn on the correct range finds 3 hosts up](evidence/fig13-nmap-sn-correct-range-3-hosts.png)
*Figure 13: `nmap -sn 192.168.56.0/24` from the host-only interface: 3 hosts up (.1, .100, .104)*

| Address | Likely role | Basis (inferred, not confirmed) |
|---|---|---|
| 192.168.56.1 | Host machine (VirtualBox host-only adapter) | First address of the host-only range; the MAC belongs to a virtual adapter |
| 192.168.56.100 | VirtualBox DHCP server | VirtualBox MAC prefix 08:00:27 (Oracle); the usual DHCP address in this range |
| 192.168.56.104 | My own Kali VM (and DVWA) | Matches `ip -br addr`; Nmap shows no MAC for the machine it runs on |

The roles above are guesses based on MAC prefixes and usual addresses — not confirmed. No separate target host appeared because DVWA runs on Kali itself.

### 3.5 Loss of the eth0 address and recovery

Later, Firefox could not open the DVWA page.

![Figure 14: Firefox Unable to connect](evidence/fig14-firefox-unable-to-connect.png)
*Figure 14: Firefox: "Unable to connect" to 192.168.56.104 while eth0 had no address*

Diagnostics showed the container was still running and `docker-proxy` was listening on port 80, and `curl` to `127.0.0.1` returned a 302 redirect to `login.php` from Apache/2.4.25 (Debian) — so DVWA itself was working. The real problem was that `eth0` had lost its IPv4 address.

![Figure 15: Diagnostics showing docker up, curl to IP fails, curl to loopback returns 302](evidence/fig15-diagnostics-docker-ps-curl-fail-302.png)
*Figure 15: Diagnostics: docker ps (Up), curl to 192.168.56.104 fails, ip -br addr shows eth0 without IPv4, ss shows docker-proxy on :80, curl -I 127.0.0.1 returns 302 and Server: Apache/2.4.25 (Debian)*

Reactivating `eth0` brought back `192.168.56.104/24`.

![Figure 16: nmcli reconnect restores the address](evidence/fig16-nmcli-connect-eth0-restored.png)
*Figure 16: sudo nmcli device connect eth0 restores 192.168.56.104/24; docker0 and the veth interface are still up*

With the address back, the DVWA login page opens.

![Figure 17: DVWA login page served](evidence/fig17-dvwa-login-page.png)
*Figure 17: DVWA login page served at http://192.168.56.104/login.php*

![Figure 18: Final routing table](evidence/fig18-ip-route-final-state.png)
*Figure 18: ip route in the final state: 192.168.56.0/24 via eth0 (src 192.168.56.104, metric 101) and 172.17.0.0/16 via docker0*

The routing table shows there is no default route in this state, so the NAT adapter (eth1) gives no internet access while eth0 is active — this does not matter for scanning a local target.

## 4. Part 3: Services and Interpretation

### 4.1 Active Footprinting Activity 2a — First service scans (conflicting results)

After restoring `eth0`, I ran `curl`, a discovery scan and several `-sV` scans together. The `curl` output returned `302 Found` to `login.php` with `Server: Apache/2.4.25 (Debian)` — direct **banner grabbing** evidence (Activity 4). In the same minute, the discovery scan again found 3 hosts. But the `-sV` scans of `192.168.56.104` reported ports 80, 443 and 8080 as **filtered** — a port that answers an HTTP request cannot be filtered, so these two results contradict each other.

![Figure 19: curl banner grab and conflicting first scans](evidence/fig19-curl-and-first-scans-conflict.png)
*Figure 19: curl -I http://192.168.56.104 (302 to login.php, Apache/2.4.25 Debian) and the first scans: discovery shows 3 hosts; -sV reports 80/tcp filtered*

![Figure 20: remaining first-run output — all filtered](evidence/fig20-first-run-all-filtered.png)
*Figure 20: Remaining first-run output: 80, 443 and 8080 all reported as filtered, contradicting the curl result*

I could not fully explain why these first runs behaved this way, so I did not use them as my main result and instead compared different scan types directly (below).

### 4.2 Active Footprinting Activity 3 — Comparing scan types

To settle the conflict, I ran a TCP connect scan (`-sT`), a SYN scan (`-sS`), and a version scan (`-sV`) on loopback (`127.0.0.1`), each with `--reason` and saved to separate files.

![Figure 21: -sT, -sS and -sV compared on loopback](evidence/fig21-sT-sS-sV-loopback-compare.png)
*Figure 21: nmap -sT, nmap -sS and nmap -sV on 127.0.0.1 with --reason, saved to separate files*

| Scan | Result | Interpretation |
|---|---|---|
| `-sT -Pn` on 192.168.56.104 | 80 open (syn-ack); 443 and 8080 closed (conn-refused) | **Trusted:** matches curl and shows real replies |
| `-sS -Pn` on 192.168.56.104 | 80, 443, 8080 all filtered (no-response) | **Not trusted:** raw probes to the machine's own IP get no visible reply — a scanning artifact, not a firewall |
| `-sV` on 127.0.0.1 | 80 open, Apache httpd 2.4.25 (Debian) | **Trusted for the version**; scanned on loopback, not on 192.168.56.104 |

### 4.3 Active Footprinting Activity 2b — Final service scan

The final scan combines a connect scan with version detection on the target address. It reports port 80 open with Apache httpd 2.4.25 (Debian) and ports 443 and 8080 closed, with the reason for each — saved as `services_final.txt`, timestamp `2026-11-18 16:22 -0500`.

```
nmap -sT -sV -Pn --reason -p 80,443,8080 192.168.56.104
```

![Figure 22: Final combined scan result](evidence/fig22-final-scan-80-open-443-8080-closed.png)
*Figure 22: nmap -sT -sV -Pn --reason -p 80,443,8080 192.168.56.104: 80 open (syn-ack, Apache httpd 2.4.25 Debian); 443 and 8080 closed (conn-refused)*

A repeat scan at 16:29 gave the same result for port 80.

![Figure 23: Repeat scan at 16:29 — same result](evidence/fig23-repeat-scan-1629-80-open.png)
*Figure 23: Repeat scan, 2026-11-18 16:29 -0500: nmap -sT -sV -Pn -p 80 192.168.56.104 reports 80/tcp open, Apache httpd 2.4.25 (Debian)*

At 16:31 I checked the container again with `sudo docker ps` — still Up after 15 minutes — and repeated the same scan with the same result. The result stayed consistent across three separate runs (16:22, 16:29 and 16:31).

![Figure 24: docker ps still up and third repeat scan at 16:31](evidence/fig24-docker-ps-repeat-scan-1631-80-open.png)
*Figure 24: sudo docker ps (dvwa Up 15 minutes, port 80 published) and nmap -sT -sV -Pn -p 80 192.168.56.104 at 16:31 -0500: 80/tcp open, Apache httpd 2.4.25 (Debian)*

### 4.4 Active Footprinting Activity 5 — Check from a separate machine (Windows host)

All Nmap scans above ran on Kali itself. To get an independent view from a different machine, I tested from the Windows host, `192.168.56.1` on the same host-only network. The first ping to `192.168.56.104` timed out on all four packets.

![Figure 25: Windows ping times out](evidence/fig25-windows-ping-timeout.png)
*Figure 25: Windows host: ping 192.168.56.104 times out (4 of 4 lost) while Kali's eth0 had no address*

On Kali, `ip -br addr` showed why: `eth0` had lost its IPv4 address again and `docker0` was DOWN — the **second** time this happened.

![Figure 26: eth0 lost its address a second time, docker0 down](evidence/fig26-kali-eth0-no-ipv4-docker0-down.png)
*Figure 26: Kali: ip -br addr shows eth0 UP with no IPv4 address and docker0 DOWN (second loss of the address)*

I reactivated `eth0` with `nmcli` and restarted the `dvwa` container, and set the `eth0` profile to connect automatically and the container to restart automatically.

![Figure 27: nmcli reconnect, docker start, autoconnect configured](evidence/fig27-nmcli-connect-docker-start-autoconnect.png)
*Figure 27: Kali: nmcli device connect eth0 restores 192.168.56.104/24; docker start dvwa brings the container up (docker0 and veth up); autoconnect and --restart unless-stopped applied*

After the fix, the ping from Windows got 3 of 4 replies with TTL=64.

![Figure 28: Windows ping after fix — 3/4 replies, TTL=64](evidence/fig28-windows-ping-after-fix-ttl64.png)
*Figure 28: Windows host: ping 192.168.56.104 after the fix, 3 of 4 replies, TTL=64, average 0 ms*

Nmap is not installed on the Windows host, so I used PowerShell `Test-NetConnection` instead — it connected to port 80 (`TcpTestSucceeded: True`), matching the Nmap result from Kali. Port 443 failed, which also matches.

![Figure 29: Test-NetConnection port 80 succeeds, 443 fails](evidence/fig29-windows-testnetconnection-port80-443.png)
*Figure 29: Windows PowerShell: Test-NetConnection 192.168.56.104 -Port 80 succeeds; -Port 443 fails (source 192.168.56.1)*

Port 8080 was tested the same way and also failed, matching the conn-refused (closed) result from Nmap.

![Figure 30: Test-NetConnection port 8080 fails](evidence/fig30-windows-testnetconnection-port8080-fail.png)
*Figure 30: Windows PowerShell: Test-NetConnection 192.168.56.104 -Port 8080 fails (source 192.168.56.1, ping succeeds)*

Finally, `curl.exe` from the Windows Command Prompt returned the same `302 Found` / Apache banner seen from Kali — a second, independent view of that banner from another machine (though not independent proof of the version, since it's reading the same banner).

![Figure 31: curl.exe from Windows returns the same banner](evidence/fig31-windows-curlexe-302-found.png)
*Figure 31: Windows Command Prompt: curl.exe -I http://192.168.56.104 returns 302 Found to login.php, Server: Apache/2.4.25 (Debian), Date 18 Nov 2026 21:41:01 GMT*

**Limits of this check:** `Test-NetConnection` only tests whether a TCP connection can be made — it does not identify the service or version, and a failed connection cannot distinguish a closed port from a filtered one.

### 4.5 Findings

| Port | State | Service / version | Evidence | Confidence |
|---|---|---|---|---|
| 80/tcp | open | http, Apache 2.4.25 (Debian) | Figures 22, 23, 24 (syn-ack); curl headers in Figures 19, 15; loopback scan in Figure 21; Windows checks in Figures 29, 31 | High that it is open; medium for the version (banner-based) |
| 443/tcp | closed | https | Figure 22 (conn-refused); Windows check in Figure 29 (connection failed) | High |
| 8080/tcp | closed | http-proxy | Figure 22 (conn-refused); Windows check in Figure 30 (connection failed) | High |

**Interpretation:** a web server is open on port 80 and redirects to a login page. Two other ports often used for web services (443 and 8080) are not listening. Apache 2.4.25 looks like an old version, so in a real environment it should be checked against the application inventory and patched. This version is only a hint from the banner and is not a confirmed vulnerability, so nothing is called "confirmed" without further checking.

### 4.6 Saved scan output files

The Nmap output was saved with `-oN` so each result can be checked against the raw file.

![Figure 32: ls of saved scan output files and cat of services_final.txt](evidence/fig32-ls-services-final-txt.png)
*Figure 32: ls -l *.txt in the Kali home folder (timestamps 18 Nov) and cat services_final.txt, which records the command and the 16:22:04 scan start*

Files provided: `discovery_final.txt` (16:20), `services_final.txt` (16:22), `services_connect.txt` and `services_loopback.txt` (16:21), `services_syn.txt` (16:21), and the first-run files `services_web.txt`, `services_webports.txt` and `services_http.txt` (16:20). `discovery.txt` (16:06) is the earlier correct 3-host scan; the wrong-network 256-host scan was overwritten when the name `discovery.txt` was reused, so it is shown only by the screenshots in Figures 8 and 9. `services_syn.txt` is owned by root because it was run with `sudo`.

All raw files are in [`evidence/scan-output/`](evidence/scan-output/).

## 5. Part 4: Limitations and Risks

- The attacker and the target are the same machine (DVWA in Docker on Kali), so there is no real network path between them. Firewall and filtering behaviour is not like a separate host. The TCP check from the Windows host (§4.4) helps a little, but it only tests connections to ports 80, 443 and 8080.
- The SYN scan reported every port as filtered, while the connect scan and curl showed port 80 open. Raw probes sent to the machine's own address are unreliable, so this is treated as a scanning artifact, not proof of a firewall.
- The first `-sV` runs also reported filtered and could not be fully explained. The connect scan was trusted because curl and the loopback scan support it.
- The first discovery scan (256 hosts up) was a false positive, caused by scanning a range the machine had no address on. Results should always be checked against the machine's own `ip addr` and `ip route`.
- The roles of `.1` and `.100` are guesses from MAC prefixes and usual addresses — not confirmed.
- Only ports 80, 443 and 8080 were scanned, so other services are not ruled out. `nmap -sV` can miss a service or label it wrongly.
- Version text comes from banners, which can be faked, hidden or out of date — it suggests exposure but does not confirm any vulnerability.
- The `eth0` address was lost **twice** during the session (§3.5 and §4.4). All Nmap scans ran on Kali itself; the Windows host check used `Test-NetConnection` (TCP connect only), so it confirms open/closed ports from a separate machine but gives no Nmap service or version detection. All results are only valid for the times shown in the screenshots.

## 6. Defensive Recommendations

- Never expose an intentionally vulnerable application like DVWA outside an isolated host-only or lab network.
- Show less detail in the banner (e.g. `ServerTokens Prod` in Apache) and keep the web server patched — exact versions help an attacker find known problems.
- Open only the ports that are needed. Closed ports (443 and 8080 here) are the expected result for unused services.
- Check scan results against the machine's own network settings and a second method before reporting a finding.

## 7. Conclusion

The lab target (DVWA in Docker) was scanned only from my own lab machine. Discovery on the host-only range found three hosts. The service scan showed Apache 2.4.25 (Debian) open on port 80, with ports 443 and 8080 closed. The investigation also demonstrated five distinct active footprinting activities — host discovery, service/version scanning, scan-type comparison, HTTP banner grabbing, and cross-host verification — and showed how a wrong scan range, a SYN scan of the machine's own address, and a lost interface address can each give misleading results. This is why every finding needs a source, timestamp, interpretation and confidence statement.
