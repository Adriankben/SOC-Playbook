# Log Analysis (Linux and Web Servers)

For Windows event logs see [Windows Investigation/Logs](../Windows%20Investigation/Logs.md).

## Know the format first

Field numbers depend on the log format, so look before you `awk`:

```bash
head -3 access.log
```

In the Apache/Nginx **combined** format, the fields split on spaces are:

| Field | Content | Example |
|---|---|---|
| `$1` | Client IP | `203.0.113.7` |
| `$4` | Timestamp | `[10/Oct/2025:13:55:36` |
| `$6` | Method | `"POST` |
| `$7` | URL | `/wp-login.php` |
| `$9` | Status | `200` |

The user agent contains spaces, so split on quotes for it: `awk -F'"' '{print $6}'`.

`awk '{print 5}'` prints a literal `5` on every line. Field references need a `$`: `awk '{print $5}'`.

## IP analysis

```bash
# Top talkers
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head -20

# Status code breakdown
awk '{print $9}' access.log | sort | uniq -c | sort -rn

# IPs generating errors (4xx/5xx)
awk '$9 ~ /^[45]/ {print $1}' access.log | sort | uniq -c | sort -rn | head
```

`uniq -c` only counts adjacent duplicates, so always `sort` before it.

## WordPress brute force

```bash
# Login attempts per IP
grep 'POST /wp-login.php' access.log | awk '{print $1}' | sort | uniq -c | sort -rn | head

# XML-RPC abuse (password brute force via system.multicall)
grep 'POST /xmlrpc.php' access.log | awk '{print $1}' | sort | uniq -c | sort -rn | head

# Successful login after many failures: a 302 redirect from wp-login.php
grep 'POST /wp-login.php' access.log | awk '$9 == 302 {print $1, $4}'
```

## Timing analysis

```bash
# Requests per minute (spikes = brute force or scanning)
awk '{print substr($4, 2, 17)}' access.log | sort | uniq -c

# Requests per minute from one IP
awk '$1 == "<IP>" {print substr($4, 2, 17)}' access.log | sort | uniq -c

# First and last time an IP was seen
grep '^<IP> ' access.log | sed -n '1p;$p'
```

Evenly spaced requests from one source (every 60 s, every 300 s) suggest automation or beaconing; humans are irregular.

## Suspicious requests

```bash
# Scanners and attack tools by user agent
awk -F'"' '{print $6}' access.log | sort | uniq -c | sort -rn | head -20
grep -iE 'sqlmap|nikto|nuclei|wpscan|masscan|zgrab|python-requests|curl/' access.log

# Path traversal, SQLi, command injection, web shells
grep -iE '\.\./|%2e%2e|union(\s|%20)+select|/etc/passwd|cmd=|exec=|\.php\?.*=(http|ftp)' access.log
```

## Linux authentication

```bash
# Failed SSH logins by source IP (Debian/Ubuntu: auth.log, RHEL: secure)
grep 'Failed password' /var/log/auth.log | grep -oE 'from [0-9.]+' | awk '{print $2}' | sort | uniq -c | sort -rn

# Successful logins
grep -E 'Accepted (password|publickey)' /var/log/auth.log

# systemd hosts
journalctl -u ssh -u sshd --since '24 hours ago' | grep -E 'Failed|Accepted'

# sudo use
grep 'sudo:' /var/log/auth.log | grep COMMAND
```

The IP's position in "Failed password" lines changes for `invalid user` entries, so matching `from <ip>` is more reliable than a fixed `awk` field.
