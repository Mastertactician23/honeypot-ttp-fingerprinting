#!/usr/bin/env python3
"""
SSH Honeypot — Deception & TTP Capture
Author: Kofi Asibey-Kitiabi
Description: A low-interaction SSH honeypot built on Paramiko that captures
             every authentication attempt and, once "logged in," provides a
             faked interactive shell that responds to common reconnaissance,
             persistence, and exfiltration commands with realistic-looking
             output — while logging every keystroke for later TTP analysis.
GitHub: https://github.com/Mastertactician23/honeypot-ttp-fingerprinting
WARNING: For isolated lab use only. Never expose a honeypot to the public
         internet without a documented containment and legal review — even
         low-interaction honeypots can be a liability if misconfigured.
"""

import paramiko
import socket
import threading
import json
import os
import sys
import time
from datetime import datetime

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    COLOUR = True
except ImportError:
    COLOUR = False

def red(t):    return Fore.RED + t + Style.RESET_ALL if COLOUR else t
def green(t):  return Fore.GREEN + t + Style.RESET_ALL if COLOUR else t
def yellow(t): return Fore.YELLOW + t + Style.RESET_ALL if COLOUR else t
def cyan(t):   return Fore.CYAN + t + Style.RESET_ALL if COLOUR else t
def bold(t):   return Style.BRIGHT + t + Style.RESET_ALL if COLOUR else t


# ──────────────────────────────────────────────
# CONFIGURATION
# ──────────────────────────────────────────────

CONFIG = {
    "port": 2222,
    "host_key_path": "/opt/honeypot/ssh_host_key",
    "log_path": "/opt/honeypot/logs/ssh_sessions.json",
    "banner": "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7",
    "grant_access_after_attempts": 1,   # log then grant, to capture shell activity
}

# Fake filesystem responses — believable but harmless, no real system data
FAKE_RESPONSES = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "uname -a": "Linux prod-app-srv01 5.10.0-27-amd64 #1 SMP Debian "
                "5.10.205-2 x86_64 GNU/Linux",
    "hostname": "prod-app-srv01",
    "pwd": "/root",
    "ls": "app  backups  scripts",
    "ls -la": "total 32\ndrwx------  5 root root 4096 Jul 20 09:14 .\n"
              "drwxr-xr-x 22 root root 4096 Jun 02 11:08 ..\n"
              "-rw-------  1 root root 1240 Jul 19 22:03 .bash_history\n"
              "drwxr-xr-x  2 root root 4096 Jul 18 14:22 app\n"
              "drwxr-xr-x  2 root root 4096 Jun 30 08:11 backups\n"
              "drwxr-xr-x  2 root root 4096 Jul 15 16:45 scripts",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"
                       "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                       "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
                       "appuser:x:1001:1001::/home/appuser:/bin/bash",
    "ps aux": "USER  PID %CPU %MEM COMMAND\n"
              "root    1  0.0  0.1 /sbin/init\n"
              "root  842  0.1  0.4 /usr/sbin/sshd\n"
              "root 1203  0.0  1.2 python3 app.py\n"
              "mysql 1340  0.3  4.1 /usr/sbin/mysqld",
    "ifconfig": "eth0: flags=4163  mtu 1500\n"
               "        inet 10.20.4.117  netmask 255.255.255.0\n"
               "        ether 02:42:0a:14:04:75",
    "ip a": "2: eth0: mtu 1500\n"
           "    inet 10.20.4.117/24 brd 10.20.4.255 scope global eth0",
    "history": "1  apt update\n2  cd /var/www\n3  vim config.php",
    "cat /etc/shadow": "cat: /etc/shadow: Permission denied",
    "sudo -l": "Sorry, user appuser may not run sudo on prod-app-srv01.",
}


# ──────────────────────────────────────────────
# LOGGING
# ──────────────────────────────────────────────

def log_event(event: dict):
    os.makedirs(os.path.dirname(CONFIG["log_path"]), exist_ok=True)
    entries = []
    if os.path.exists(CONFIG["log_path"]):
        try:
            with open(CONFIG["log_path"]) as f:
                entries = json.load(f)
        except Exception:
            entries = []
    entries.append(event)
    with open(CONFIG["log_path"], "w") as f:
        json.dump(entries, f, indent=2)


def ensure_host_key():
    path = CONFIG["host_key_path"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(path)
        print(green(f"  [+] Generated new host key: {path}"))
    return paramiko.RSAKey(filename=path)


# ──────────────────────────────────────────────
# SSH SERVER INTERFACE
# ──────────────────────────────────────────────

class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, client_ip):
        self.client_ip = client_ip
        self.event = threading.Event()
        self.attempts = []

    def check_auth_password(self, username, password):
        attempt = {"username": username, "password": password,
                  "timestamp": datetime.now().isoformat()}
        self.attempts.append(attempt)
        print(yellow(f"  [AUTH] {self.client_ip} tried "
                     f"{username}:{password} "
                     f"(attempt {len(self.attempts)})"))

        if len(self.attempts) >= CONFIG["grant_access_after_attempts"]:
            log_event({
                "type": "auth_success", "source_ip": self.client_ip,
                "username": username, "password": password,
                "total_attempts": len(self.attempts),
                "all_attempts": self.attempts,
                "timestamp": datetime.now().isoformat()
            })
            print(green(f"  [+] Granting fake access to {self.client_ip} "
                        f"after {len(self.attempts)} attempt(s)"))
            return paramiko.AUTH_SUCCESSFUL

        log_event({
            "type": "auth_attempt", "source_ip": self.client_ip,
            "username": username, "password": password,
            "attempt_number": len(self.attempts),
            "timestamp": datetime.now().isoformat()
        })
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        log_event({
            "type": "auth_publickey_attempt", "source_ip": self.client_ip,
            "username": username,
            "key_fingerprint": key.get_fingerprint().hex(),
            "timestamp": datetime.now().isoformat()
        })
        print(yellow(f"  [AUTH] {self.client_ip} tried public key auth "
                     f"as '{username}'"))
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def get_allowed_auths(self, username):
        return "password,publickey"


def handle_shell(channel, client_ip):
    channel.send(b"Last login: Thu Jul 17 09:12:44 2026 from 10.20.4.9\r\n")
    channel.send(b"appuser@prod-app-srv01:~# ")
    buf = ""
    session_commands = []

    while True:
        try:
            data = channel.recv(1024)
            if not data:
                break
            text = data.decode("utf-8", errors="ignore")

            for ch in text:
                if ch in ("\r", "\n"):
                    channel.send(b"\r\n")
                    cmd = buf.strip()
                    buf = ""
                    if cmd:
                        print(cyan(f"  [CMD] {client_ip} → {cmd}"))
                        session_commands.append({
                            "command": cmd,
                            "timestamp": datetime.now().isoformat()
                        })
                        log_event({
                            "type": "command", "source_ip": client_ip,
                            "command": cmd,
                            "timestamp": datetime.now().isoformat()
                        })

                        if cmd in ("exit", "logout", "quit"):
                            channel.send(b"logout\r\n")
                            channel.close()
                            return

                        response = FAKE_RESPONSES.get(cmd)
                        if response is None:
                            # Generic responses for common patterns
                            if cmd.startswith(("wget ", "curl ")):
                                response = ("Connecting... "
                                           "Connection timed out.")
                            elif cmd.startswith("cd "):
                                response = ""
                            elif cmd.startswith("chmod "):
                                response = ""
                            elif cmd.startswith("rm "):
                                response = ""
                            elif cmd.startswith(("apt ", "apt-get ")):
                                response = ("Reading package lists... Done\n"
                                           "E: Unable to locate package")
                            else:
                                response = f"bash: {cmd.split()[0]}: " \
                                          f"command not found"

                        if response:
                            channel.send(response.encode() + b"\r\n")
                    channel.send(b"appuser@prod-app-srv01:~# ")
                elif ch == "\x7f":  # backspace
                    if buf:
                        buf = buf[:-1]
                        channel.send(b"\x08 \x08")
                else:
                    buf += ch
                    channel.send(ch.encode())
        except Exception:
            break

    log_event({
        "type": "session_end", "source_ip": client_ip,
        "total_commands": len(session_commands),
        "commands": session_commands,
        "timestamp": datetime.now().isoformat()
    })
    print(yellow(f"  [-] Session ended: {client_ip} "
                f"({len(session_commands)} commands captured)"))


def handle_connection(client_sock, client_addr, host_key):
    client_ip = client_addr[0]
    print(cyan(f"\n  [+] Connection from {client_ip}:{client_addr[1]}"))

    transport = paramiko.Transport(client_sock)
    transport.local_version = CONFIG["banner"]
    transport.add_server_key(host_key)
    server = HoneypotServer(client_ip)

    try:
        transport.start_server(server=server)
    except (paramiko.SSHException, EOFError):
        return

    channel = transport.accept(20)
    if channel is None:
        transport.close()
        return

    server.event.wait(10)
    if server.event.is_set():
        handle_shell(channel, client_ip)

    transport.close()


def main():
    print("")
    print(bold(cyan("  ╔══════════════════════════════════════════════╗")))
    print(bold(cyan("  ║   SSH HONEYPOT — TTP CAPTURE                ║")))
    print(bold(cyan("  ║   by Kofi Asibey-Kitiabi                    ║")))
    print(bold(cyan("  ╚══════════════════════════════════════════════╝")))
    print(f"  Listening : 0.0.0.0:{CONFIG['port']}")
    print(f"  Banner    : {CONFIG['banner']}")
    print(yellow(f"  Note      : Access granted after "
                 f"{CONFIG['grant_access_after_attempts']} attempt(s) "
                 f"to maximise command capture"))
    print("")

    host_key = ensure_host_key()

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_sock.bind(("0.0.0.0", CONFIG["port"]))
    server_sock.listen(20)
    print(green("  [*] SSH honeypot running. Waiting for connections...\n"))

    try:
        while True:
            client_sock, client_addr = server_sock.accept()
            threading.Thread(
                target=handle_connection,
                args=(client_sock, client_addr, host_key),
                daemon=True
            ).start()
    except KeyboardInterrupt:
        print(yellow("\n  [*] Shutting down SSH honeypot."))
        server_sock.close()


if __name__ == "__main__":
    main()
