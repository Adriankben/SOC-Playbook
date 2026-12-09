# tcpdump

Capturing needs root (or `CAP_NET_RAW`). Reading a saved `.pcap` does not.

## 1. Interface and basic capture

```bash
tcpdump -D                  # List interfaces
tcpdump -i eth0             # Listen on a specific interface
tcpdump -i any              # Listen on all interfaces
tcpdump -nn                 # No DNS or port-name resolution (faster, and doesn't tip off the attacker's DNS)
tcpdump -e                  # Show MAC addresses
tcpdump -v / -vv / -vvv     # Verbosity levels
```

## 2. Capture control

```bash
tcpdump -c 100                              # Stop after 100 packets
tcpdump -s 0                                # Full packets (already the default on modern tcpdump: 262144 bytes)
tcpdump -w file.pcap                        # Save to file
tcpdump -r file.pcap                        # Read from file
tcpdump -C 100 -W 10 -w file.pcap           # Rotate: new file every 100 million bytes, keep 10 files
tcpdump -G 3600 -w 'file-%Y%m%d_%H%M%S.pcap'   # New file every hour
```

`-C` counts in millions of bytes (1,000,000), not MiB, unless you add a `k`, `m` or `g` suffix. Avoid `:` in filenames if the captures will be copied to Windows or an SMB share.

## 3. Host / port / protocol filters

```bash
tcpdump host 10.0.0.5
tcpdump src 10.0.0.5
tcpdump dst 10.0.0.5
tcpdump not host 10.0.0.5

tcpdump port 443
tcpdump src port 22
tcpdump dst port 3389

tcpdump tcp
tcpdump udp
tcpdump icmp

tcpdump 'tcp port 443 and host 10.0.0.5'
tcpdump 'src net 10.0.0.0/8 and dst port 443'
tcpdump 'host 10.0.0.5 or host 10.0.0.6'
tcpdump net 192.168.1.0/24
```

Quote any filter that contains spaces, brackets or `&` so the shell doesn't interpret it.

## 4. TCP flags

```bash
tcpdump 'tcp[tcpflags] == tcp-syn'                              # SYN only (connection attempts)
tcpdump 'tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)'  # SYN+ACK (port answered)
tcpdump 'tcp[tcpflags] & tcp-rst != 0'                          # RST (closed ports / refused)
tcpdump 'tcp[tcpflags] & tcp-fin != 0'                          # FIN
```

`tcp[tcpflags] & tcp-syn != 0` matches **any** packet with SYN set, including SYN-ACK replies. Use `== tcp-syn` when you only want the initial SYNs.

## 5. Payload and timestamps

```bash
tcpdump -A                 # Payload as ASCII
tcpdump -X                 # Hex + ASCII
tcpdump -XX                # Including link-layer header
tcpdump -tttt              # Date + time on every packet (best for timelines)
tcpdump -ttttt             # Time since the first packet
tcpdump --time-stamp-precision=nano -w file.pcap    # Nanosecond timestamps, if supported

# HTTP requests that carry a payload
tcpdump -i eth0 -A 'tcp port 80 and (((ip[2:2] - ((ip[0]&0xf)<<2)) - ((tcp[12]&0xf0)>>2)) != 0)'
```

## 6. Performance

```bash
tcpdump -B 4096                         # Capture buffer in KiB, reduces dropped packets
tcpdump -i eth0 -nn -w file.pcap        # Write raw to disk; analyze later in Wireshark
```

Check the "packets dropped by kernel" count when you stop the capture. If it isn't 0, the capture is incomplete.

## 7. IR use cases

```bash
# Port scan: many SYNs from one source
tcpdump -nn 'tcp[tcpflags] == tcp-syn' | awk '{print $3}' | cut -d. -f1-4 | sort | uniq -c | sort -rn | head

# SSH brute force
tcpdump -nn 'tcp dst port 22 and tcp[tcpflags] == tcp-syn'

# Traffic to a suspected C2
tcpdump -nn -w c2.pcap host <C2_IP>

# DNS queries (tunnelling shows as long or very frequent queries)
tcpdump -nn -l udp port 53

# Traffic leaving the local subnet
tcpdump -nn 'not dst net 192.168.1.0/24'
```

**Tip:** for IR captures always use `-nn`, write to a file with `-w`, and rotate with `-C`/`-G` on long captures so you don't fill the disk.
