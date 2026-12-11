import socket, sys, time
s = socket.create_connection(("127.0.0.1", 8767), timeout=90)
s.sendall(b"GET /api/events HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n")
end = time.time() + 80
while time.time() < end:
    try:
        data = s.recv(4096)
    except Exception:
        break
    if not data:
        break
    sys.stdout.write(data.decode("utf-8", "replace"))
    sys.stdout.flush()
