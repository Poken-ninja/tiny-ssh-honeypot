# SSH lab notes

**Setup:** Windows 10 with OpenSSH as the client, Kali Linux with Paramiko 4.0.0 as the server. Both VMs were on a host-only network. The terminal says Ubuntu because that is the identity the simulated shell presents.

## Following a connection in Wireshark

I used the display filter `tcp.port == 2222`. These frame numbers refer to one capture, not a fixed sequence of packet numbers for every SSH connection.

| Frames | What I saw |
| --- | --- |
| 9–11 | TCP handshake |
| 12–13 | SSH version strings |
| 15–16 | The two sides offered their supported algorithms |
| 18 | Windows sent its ephemeral public value |
| 20 | Kali replied with its ephemeral public value, RSA public host key and signature |
| 21–22 | Both sides sent `NEWKEYS`. Frame 22 also contained encrypted traffic. |

Frame 20 helped me separate three things I had mixed up: key exchange, server identity and encryption. The negotiated exchange used `curve25519-sha256@libssh.org`. Each side derived the shared secret locally. Kali signed the exchange hash using its RSA host key with `rsa-sha2-512`. Windows could verify the signature and compare the host key against a trusted key.

The AES-128-CTR keys were derived on both ends, not sent inside an RSA-encrypted message. The honeypot could log commands because it was an endpoint of the SSH connection. My packet capture alone didn't reveal those commands.

## Checking the shell

| Test | Observation |
| --- | --- |
| Read `Documents/notes.txt` | The shell returned the simulated maintenance note. |
| Read a real Kali marker file using absolute, relative and parent-directory paths | The shell reported that the file didn't exist. |
| Try `touch` | The shell rejected the command. No file appeared on Kali. |
| Leave a session idle | The shell disconnected after about two minutes. |
| Keep a session active | The five-minute limit ended it even though I had entered a command about 28 seconds earlier. |
| Temporarily set the client limit to two | A third connection was rejected. After one client exited, a new connection succeeded. |

The two-client test checked slot release, not throughput. I also saw occasional dropped characters in the Windows terminal. The [shell screenshot](../screenshots/shell.png) shows one failed `cd /` followed by a successful retry.

## Working through the shared secret

I used this small-number Diffie–Hellman example to understand why both sides can arrive at the same value without sending it. This is a teaching illustration, not a screenshot of the negotiated Curve25519 values or the real session keys.

![Illustration with public values 9 and 12 and the same computed result of 2 on both sides](../screenshots/diffie-hellman.webp)
