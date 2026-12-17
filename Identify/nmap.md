# nmap

> Only scan hosts and networks you are authorized to scan. Get written approval and tell the network team first: scans trip IDS/firewall alerts and can knock over fragile devices (printers, PLCs, older medical/industrial gear).

## Host discovery

```bash
nmap -sn 10.0.0.0/24 -oA discovery_10.0.0.0-24          # ping sweep, no port scan
nmap -sn -PR 10.0.0.0/24                                # ARP discovery (same subnet, most reliable)
```

## Port and service scans

```bash
nmap -sV -oA scan_<target> <IP>                         # top 1000 TCP ports + service versions
nmap -p- -sV -T3 -oA fullscan_<target> <IP>             # all 65535 TCP ports
nmap -sU --top-ports 50 -oA udp_<target> <IP>           # common UDP ports (slow; needs root/admin)
nmap -Pn -p 22,80,443,445,3389,5985 <IP>                # skip ping when ICMP is blocked
nmap -sV -sC -p <ports> <IP>                            # default safe NSE scripts on open ports
```

## Output

`-oA <basename>` writes all three formats at once:

| Flag | File | Use |
|---|---|---|
| `-oN file.nmap` | Normal | Reading |
| `-oG file.gnmap` | Grepable | `grep open file.gnmap` |
| `-oX file.xml` | XML | Importing into other tools |

Each `-o` flag needs its own filename. `-oN scanresults.txt -oG` on its own fails.

```bash
# Open ports per host from grepable output
grep -E '/open/' scan_<target>.gnmap
```

## IR uses

- Confirm a suspected backdoor listener on a host: `nmap -p <port> -sV <IP>`
- Find other hosts exposing the same service as a compromised one: `nmap -p <port> --open 10.0.0.0/24`
- Check that a containment firewall rule actually blocks the port
