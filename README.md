# Tiny SSH Honeypot

I started with a TCP listener that sent an SSH banner and disconnected. I wanted to see what a server could learn if it kept the connection open and let someone explore a fake shell.

Paramiko handles the SSH connection. The shell is a Python command loop with its own directory tree and a handful of files in memory. There is no system login, and commands never run in Bash. A separate Streamlit dashboard reads the events the server writes to disk.

![Lab dashboard showing 17 connections, 15 successful logins, 7 failures and 1 alert](screenshots/dashboard.webp)

## What I observed

I connected from a Windows 10 VM to Kali over a VMware host-only network. The screenshot is from that lab, using one client IP. A single connection can carry multiple password attempts, so the login counts don't have to add up to the connection count.

- **Across sessions:** I entered three wrong passwords, reconnected, then entered two more. The fifth failure triggered one alert. The rule counts failures per IP in a rolling 60-second window. It doesn't block the client.
- **Inside the shell:** I changed to `/etc` in one session while another stayed in `/home/admin`. I could read the fake `/etc/passwd`, but not a marker file I had created in Kali's real `/tmp`.
- **On the wire:** Wireshark showed the SSH handshake. The server log showed the commands I typed after encryption started.

[Terminal session](screenshots/shell.png) · [Packet walkthrough and test notes](docs/lab-notes.md)

## Run locally

Use Python 3.12 and OpenSSH on Linux. Keep this on loopback or an isolated VM network. The demo login is deliberately public, and logs can contain sensitive command text. Don't use real credentials or expose this service to the internet.

From the repository directory, set up the environment and generate a **dedicated** host key once:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
ssh-keygen -t rsa -b 2048 -N '' -f honeypot_host_key
ssh-keygen -lf honeypot_host_key.pub
python honeypot.py
```

In another terminal, connect and compare the fingerprint with the one above before accepting the key. Use the demo password `lab123`.

```bash
ssh -p 2222 admin@127.0.0.1
```

Try `ls`, `cd Documents`, `cat notes.txt`, `pwd`, then `exit`. For a two-VM lab, start the server with `python honeypot.py --host <lab-ip>` and use that address instead of loopback.

To view the events, open a second terminal in the repository directory on the server:

```bash
source .venv/bin/activate
python -m streamlit run dashboard.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

Open [localhost:8501](http://127.0.0.1:8501). Filter by source IP, pick a session ID to see its timeline, or export the filtered rows as CSV. The dashboard refreshes every five seconds by default.

## Scope

The server appends UTC timestamps, source IPs, session IDs, event types and details to `honeypot_events.jsonl`. Authentication events include the username, not the submitted password. The log grows until you archive or remove it. The failure counters reset on restart.

The shell supports a small set of commands listed by `help`. There are no pipes, file writes or real process execution. The listener allows 20 concurrent clients by default, with a 120-second shell inactivity timeout and a five-minute session limit. This is a lab project, not a hardened service.

Run the offline checks with `python -m unittest discover -s tests -v`.

I used AI assistance for the Python implementation and documentation. I ran the VM experiments and inspected the traffic in Wireshark.
