#!/usr/bin/env python3
"""
chat_client.py

Command-line client for the relay_server (NO CRYPTO YET).

Usage example:
    python3 chat_client.py 203.0.113.42 5000

Once connected:
    REGISTER alice
    LIST
    MSG bob hello there
    QUIT
"""

import socket
import threading
import sys


def recv_loop(sock: socket.socket):
    """
    Receive messages from the server and print them.
    Runs in a background thread.
    """
    try:
        conn_file = sock.makefile("r", encoding="utf-8")
        for line in conn_file:
            line = line.rstrip("\n")
            print(f"\n{line}")
            print("> ", end="", flush=True)
    except Exception as e:
        print(f"\n[System] Receive error: {e}")
    finally:
        print("\n[System] Disconnected from server.")
        try:
            sock.close()
        except Exception:
            pass


def send_loop(sock: socket.socket):
    """
    Read user input and send it to the server.
    """
    try:
        while True:
            msg = input("> ")
            # Allow local shortcut /quit
            if msg.strip().lower() in {"/quit", "quit", "exit"}:
                sock.sendall(b"QUIT\n")
                break

            # Always send as a full line
            msg_line = msg.strip() + "\n"
            sock.sendall(msg_line.encode("utf-8"))
    except (EOFError, KeyboardInterrupt):
        print("\n[System] Exiting...")
        try:
            sock.sendall(b"QUIT\n")
        except Exception:
            pass
    finally:
        try:
            sock.close()
        except Exception:
            pass


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 chat_client.py <server_host> <server_port>")
        sys.exit(1)

    server_host = sys.argv[1]
    server_port = int(sys.argv[2])

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    print(f"[System] Connecting to {server_host}:{server_port} ...")
    sock.connect((server_host, server_port))
    print("[System] Connected.")

    # Start receiver thread
    t = threading.Thread(target=recv_loop, args=(sock,), daemon=True)
    t.start()

    # This will block until user quits
    send_loop(sock)


if __name__ == "__main__":
    main()

