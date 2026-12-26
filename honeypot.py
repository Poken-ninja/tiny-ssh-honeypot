"""A small SSH decoy for an isolated lab."""

import argparse
import json
import posixpath
import socket
import threading
import time
import uuid
from pathlib import Path
from datetime import datetime, timezone

import paramiko

HOST = "127.0.0.1"
PORT = 2222
PROJECT_DIR = Path(__file__).resolve().parent
LOG_FILE = PROJECT_DIR / "honeypot_events.jsonl"
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = 60
MAX_CONNECTIONS = 20
MAX_SESSION_DURATION = 300
failed_attempts = {}
log_lock = threading.Lock()
detection_lock = threading.Lock()
connection_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
virtual_directories = {
    "/": ["home", "etc", "tmp", "var"],
    "/home": ["admin"],
    "/home/admin": ["Documents", "backups", "config", "README.txt"],
    "/home/admin/Documents": ["notes.txt"],
    "/home/admin/backups": [],
    "/home/admin/config": ["server.conf"],
    "/etc": ["passwd", "hostname", "os-release"],
    "/tmp": [],
    "/var": ["log"],
    "/var/log": [],
}
virtual_files = {
    "/home/admin/README.txt": "Internal demonstration server.\n",
    "/home/admin/Documents/notes.txt": "Scheduled maintenance: Sunday.\n",
    "/home/admin/config/server.conf": "environment=development\nport=8080\n",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"
    "admin:x:1000:1000:Admin:/home/admin:/bin/bash\n",
    "/etc/hostname": "ubuntu-server\n",
    "/etc/os-release": 'NAME="Ubuntu"\nVERSION="24.04 LTS"\n',
}


def log_event(event_type, remote_ip, session_id, details):
    with log_lock:
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "remote_ip": remote_ip,
            "session_id": session_id,
            "details": details,
        }
        with LOG_FILE.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(event) + "\n")
        print(f"[{event_type}] {remote_ip} {details!r}")


def detect_brute_force(remote_ip, session_id):
    """Count failures across sessions, alerting only when the threshold is reached."""
    with detection_lock:
        current_time = time.monotonic()
        expired_addresses = []
        for address in failed_attempts:
            recent_attempts = []
            for attempt_time in failed_attempts[address]:
                if current_time - attempt_time <= BRUTE_FORCE_WINDOW:
                    recent_attempts.append(attempt_time)
            failed_attempts[address] = recent_attempts
            if len(recent_attempts) == 0:
                expired_addresses.append(address)
        for address in expired_addresses:
            del failed_attempts[address]
        if remote_ip not in failed_attempts:
            failed_attempts[remote_ip] = []
        failed_attempts[remote_ip].append(current_time)
        failure_count = len(failed_attempts[remote_ip])
        if failure_count == BRUTE_FORCE_THRESHOLD:
            log_event(
                "brute_force_alert",
                remote_ip,
                session_id,
                {"failed_attempts": failure_count, "window_seconds": BRUTE_FORCE_WINDOW},
            )


class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, remote_ip, session_id):
        super().__init__()
        self.remote_ip = remote_ip
        self.session_id = session_id
        self.shell_requested = threading.Event()
        self.session_channel_id = None

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        if username == "admin" and password == "lab123":
            log_event(
                "authentication_success", self.remote_ip, self.session_id, {"username": username}
            )
            return paramiko.AUTH_SUCCESSFUL
        log_event("authentication_failure", self.remote_ip, self.session_id, {"username": username})
        detect_brute_force(self.remote_ip, self.session_id)
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, channel_id):
        if kind == "session":
            if self.session_channel_id is None:
                self.session_channel_id = channel_id
                return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(
        self, channel, term, width, height, pixelwidth, pixelheight, modes
    ):
        return channel.get_id() == self.session_channel_id

    def check_channel_shell_request(self, channel):
        if channel.get_id() != self.session_channel_id:
            return False
        self.shell_requested.set()
        return True


def resolve_path(current_directory, requested_path):
    if requested_path == "~":
        return "/home/admin"
    if requested_path.startswith("~/"):
        requested_path = "/home/admin/" + requested_path[2:]
    if requested_path.startswith("/"):
        resolved_path = posixpath.normpath(requested_path)
    else:
        resolved_path = posixpath.normpath(current_directory + "/" + requested_path)
    return "/" + resolved_path.lstrip("/")


def send_prompt(ssh_channel, current_directory):
    displayed_path = current_directory
    if current_directory == "/home/admin":
        displayed_path = "~"
    elif current_directory.startswith("/home/admin/"):
        displayed_path = "~" + current_directory[len("/home/admin") :]
    prompt = f"admin@ubuntu-server:{displayed_path}$ "
    ssh_channel.sendall(prompt.encode("utf-8"))


def simulated_shell(ssh_channel, remote_ip, session_id):
    """Interpret commands against the in-memory files, never the host shell."""
    ssh_channel.settimeout(120)
    current_directory = "/home/admin"
    command_buffer = ""
    previous_character = ""
    ssh_channel.sendall(b"\r\nWelcome to Ubuntu 24.04 LTS\r\n")
    ssh_channel.sendall(b"Type help for available commands.\r\n\r\n")
    send_prompt(ssh_channel, current_directory)
    while not ssh_channel.closed:
        received_data = ssh_channel.recv(1)
        if not received_data:
            break
        character = received_data.decode("ascii", errors="ignore")
        if character == "\n" and previous_character == "\r":
            previous_character = character
            continue
        previous_character = character
        if character == "\r" or character == "\n":
            ssh_channel.sendall(b"\r\n")
            command = command_buffer.strip()
            command_buffer = ""
            command_parts = command.split(maxsplit=1)
            if len(command_parts) == 0:
                send_prompt(ssh_channel, current_directory)
                continue
            log_event(
                "command",
                remote_ip,
                session_id,
                {"command": command, "directory": current_directory},
            )
            command_name = command_parts[0]
            argument = ""
            if len(command_parts) > 1:
                argument = command_parts[1]
            response = ""
            if command_name == "whoami":
                response = "admin"
            elif command_name == "pwd":
                response = current_directory
            elif command_name == "hostname":
                response = "ubuntu-server"
            elif command_name == "ls":
                target_directory = current_directory
                if argument != "":
                    target_directory = resolve_path(current_directory, argument)
                if target_directory in virtual_directories:
                    response = "  ".join(virtual_directories[target_directory])
                elif target_directory in virtual_files:
                    response = posixpath.basename(target_directory)
                else:
                    response = "ls: No such file or directory"
            elif command_name == "cd":
                if argument == "":
                    argument = "/home/admin"
                target_directory = resolve_path(current_directory, argument)
                if target_directory in virtual_directories:
                    current_directory = target_directory
                elif target_directory in virtual_files:
                    response = "cd: Not a directory"
                else:
                    response = "cd: No such file or directory"
            elif command_name == "cat":
                target_file = resolve_path(current_directory, argument)
                if argument == "":
                    response = "Usage: cat <filename>"
                elif target_file in virtual_files:
                    response = virtual_files[target_file]
                elif target_file in virtual_directories:
                    response = "cat: Is a directory"
                else:
                    response = "cat: No such file or directory"
            elif command_name == "uname":
                response = "Linux"
            elif command_name == "help":
                response = "whoami pwd ls cd cat hostname " "uname help clear exit"
            elif command_name == "clear":
                response = "\033[2J\033[H"
            elif command_name == "exit":
                ssh_channel.sendall(b"logout\r\n")
                break
            else:
                response = f"{command_name}: command not found"
            if response != "":
                response = response.rstrip("\n")
                response = response.replace("\n", "\r\n")
                ssh_channel.sendall((response + "\r\n").encode("utf-8"))
            send_prompt(ssh_channel, current_directory)
        elif character == "\x7f" or character == "\x08":
            if len(command_buffer) > 0:
                command_buffer = command_buffer[:-1]
                ssh_channel.sendall(b"\b \b")
        elif character == "\x03":
            command_buffer = ""
            ssh_channel.sendall(b"^C\r\n")
            send_prompt(ssh_channel, current_directory)
        elif character.isprintable():
            if len(command_buffer) < 1024:
                command_buffer = command_buffer + character
                ssh_channel.sendall(character.encode("utf-8"))
    if not ssh_channel.closed:
        ssh_channel.send_exit_status(0)
        ssh_channel.close()


def handle_client(connected_socket, remote_address, ssh_host_key):
    remote_ip = remote_address[0]
    remote_port = remote_address[1]
    session_id = uuid.uuid4().hex
    ssh_transport = None
    session_expired = threading.Event()

    def expire_session():
        session_expired.set()
        try:
            connected_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    session_timer = threading.Timer(MAX_SESSION_DURATION, expire_session)
    session_timer.daemon = True
    try:
        session_timer.start()
        log_event("connection_opened", remote_ip, session_id, {"remote_port": remote_port})
        ssh_transport = paramiko.Transport(connected_socket)
        ssh_transport.add_server_key(ssh_host_key)
        honeypot_server = HoneypotServer(remote_ip, session_id)
        ssh_transport.start_server(server=honeypot_server, event=None)
        log_event("ssh_negotiation_success", remote_ip, session_id, {})
        ssh_channel = ssh_transport.accept(60)
        if ssh_channel is None:
            event_type = "channel_timeout"
            if not ssh_transport.is_active():
                event_type = "client_disconnected"
            log_event(event_type, remote_ip, session_id, {})
            return
        shell_ready = honeypot_server.shell_requested.wait(30)
        if shell_ready:
            log_event("shell_opened", remote_ip, session_id, {})
            simulated_shell(ssh_channel, remote_ip, session_id)
        else:
            log_event("shell_timeout", remote_ip, session_id, {})
    except socket.timeout:
        log_event("connection_timeout", remote_ip, session_id, {})
    except Exception as connection_error:
        log_event("connection_error", remote_ip, session_id, {"error": str(connection_error)})
    finally:
        session_timer.cancel()
        try:
            if ssh_transport is not None:
                ssh_transport.close()
        finally:
            try:
                connected_socket.close()
                if session_expired.is_set():
                    log_event(
                        "session_timeout",
                        remote_ip,
                        session_id,
                        {"max_session_seconds": MAX_SESSION_DURATION},
                    )
                log_event("connection_closed", remote_ip, session_id, {})
            finally:
                connection_slots.release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=HOST, help="Lab interface to bind (default: loopback)")
    args = parser.parse_args()
    key_path = PROJECT_DIR / "honeypot_host_key"
    if not key_path.is_file():
        parser.error(
            "Missing honeypot_host_key. Generate a dedicated lab key as shown in README.md."
        )
    ssh_host_key = paramiko.RSAKey.from_private_key_file(str(key_path))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listening_socket:
        listening_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listening_socket.bind((args.host, PORT))
        listening_socket.listen(10)
        print(f"Listening on {args.host}:{PORT} (limit: {MAX_CONNECTIONS} clients)")
        while True:
            result = listening_socket.accept()
            connected_socket = result[0]
            remote_address = result[1]
            if not connection_slots.acquire(blocking=False):
                connected_socket.close()
                log_event(
                    "connection_rejected",
                    remote_address[0],
                    uuid.uuid4().hex,
                    {"reason": "connection_limit_reached"},
                )
                continue
            try:
                client_thread = threading.Thread(
                    target=handle_client,
                    args=(connected_socket, remote_address, ssh_host_key),
                    daemon=True,
                )
                client_thread.start()
            except Exception:
                connected_socket.close()
                connection_slots.release()
                raise


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nHoneypot stopped.")
