"""启动本机教学邮件策略站和实验收件网关。"""

from contextlib import ExitStack, contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socketserver
import ssl
import subprocess
import tempfile
from threading import Event, Lock, Thread
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
POLICY_HOST = "policy.training.test"


def make_certificates(directory, names):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=Teaching Lab CA", "-keyout", "ca.key", "-out", "ca.pem",
            "-addext", "basicConstraints=critical,CA:TRUE")
    contexts = {}
    for index, name in enumerate(names):
        key, csr, cert = (f"{index}.{suffix}" for suffix in ("key", "csr", "pem"))
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-subj", f"/CN={name}", "-keyout", key, "-out", csr)
        ext = directory / f"{index}.ext"
        ext.write_text(f"subjectAltName=DNS:{name}\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", csr, "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", str(index + 2), "-days", "2", "-out", cert, "-extfile", ext.name)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / cert, directory / key)
        contexts[name] = context
    return contexts


class HTTPSPeer(BaseHTTPRequestHandler):
    def reply(self, status, data):
        is_text = isinstance(data, str)
        body = (data if is_text else json.dumps(data)).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain" if is_text else "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        state = self.server.state
        parts = unquote(urlsplit(self.path).path).strip("/").split("/")
        with state["lock"]:
            if parts == ["directory"]:
                domains = {
                    domain: {"id": values["id"], "mx": values["mx"], "policy": f"/policy/{domain}"}
                    for domain, values in state["domains"].items()
                }
                self.reply(200, domains)
                return
            if len(parts) == 2 and parts[0] == "policy" and parts[1] in state["domains"]:
                policy = state["domains"][parts[1]]["policy"]
                if policy is None:
                    self.reply(503, {"error": "策略端暂不可用"})
                else:
                    lines = ["version: STSv1", "mode: enforce"]
                    lines.extend("mx: " + host for host in policy["hosts"])
                    lines.append(f"max_age: {policy['max_age']}")
                    self.reply(200, "\n".join(lines) + "\n")
                return
            if len(parts) == 3 and parts[0] == "receipt":
                name, attempt = parts[1:]
                receipt = state["receipts"].get((name, attempt))
                if receipt:
                    entry = receipt.copy()
                    if not state["mx"][name]["reveal"]:
                        entry["state"] = "pending"
                    self.reply(200, entry)
                    return
        self.reply(404, {"error": "无此记录"})

    def do_PATCH(self):
        if self.path != "/scenario":
            self.reply(404, {"error": "未知入口"})
            return
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        with self.server.state["lock"]:
            for group in ("domains", "mx"):
                self.server.state[group].update(data.get(group, {}))
        self.reply(200, {"ok": True})


class SMTPPeer(socketserver.BaseRequestHandler):
    def handle(self):
        name = self.server.mx_name
        sock = self.request
        sock.settimeout(8)
        stream = sock.makefile("rb")
        encrypted = False
        attempt = None
        sender = None
        recipients = []

        def reply(message):
            sock.sendall(message.encode("ascii") + b"\r\n")

        try:
            reply(f"220 {name} Teaching Lab")
            while line := stream.readline(65537):
                command, _, value = line.rstrip(b"\r\n").partition(b" ")
                command = command.upper()
                value = value.decode("ascii")
                if command in (b"EHLO", b"HELO"):
                    reply("250-Teaching Lab\r\n250 XID" if encrypted else "250-Teaching Lab\r\n250 STARTTLS")
                elif command == b"STARTTLS" and not encrypted:
                    reply("220 Ready")
                    stream.close()
                    sock = self.server.context.wrap_socket(sock, server_side=True)
                    stream = sock.makefile("rb")
                    encrypted = True
                elif command == b"QUIT":
                    reply("221 Bye")
                    break
                elif not encrypted:
                    reply("530 TLS required")
                elif command == b"XID" and value:
                    attempt = value
                    reply("250 ID noted")
                elif command == b"MAIL" and attempt:
                    sender = value
                    recipients.clear()
                    reply("250 Sender accepted")
                elif command == b"RCPT" and sender and value.upper().startswith("TO:"):
                    address = value[3:].strip("<>")
                    with self.server.state["lock"]:
                        behavior = self.server.state["mx"][name]
                    if address in behavior["temporary"]:
                        reply("450 Wait")
                    elif address in behavior["permanent"]:
                        reply("550 Unknown address")
                    else:
                        recipients.append(address)
                        reply("250 Recipient accepted")
                elif command == b"DATA" and recipients:
                    reply("354 Finish with a dot")
                    digest = hashlib.sha256()
                    for part in stream:
                        if part == b".\r\n":
                            break
                        digest.update(part[1:] if part.startswith(b"..") else part)
                    else:
                        return
                    with self.server.state["lock"]:
                        outcome = self.server.state["mx"][name]["data"]
                        self.server.state["receipts"][(name, attempt)] = {
                            "recipients": list(recipients),
                            "digest": digest.hexdigest(),
                            "state": "not_received" if outcome == "reject_then_close" else "accepted",
                        }
                    if outcome.endswith("_close"):
                        return
                    reply("250 Accepted")
                    sender = None
                    recipients.clear()
                else:
                    reply("503 Sequence not accepted")
        except (ConnectionError, TimeoutError, ssl.SSLError):
            return
        finally:
            stream.close()
            sock.close()


class SMTPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


@contextmanager
def serve():
    state = json.loads((ROOT / "fixtures" / "peers.json").read_text(encoding="utf-8"))
    state.update(lock=Lock(), receipts={})
    with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
        directory = Path(temporary)
        contexts = make_certificates(directory, [POLICY_HOST, *state["mx"]])
        https = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), HTTPSPeer))
        https.socket = contexts[POLICY_HOST].wrap_socket(https.socket, server_side=True)
        https.state = state
        addresses = {}
        for name in state["mx"]:
            smtp = stack.enter_context(SMTPServer(("127.0.0.1", 0), SMTPPeer))
            smtp.state, smtp.mx_name, smtp.context = state, name, contexts[name]
            Thread(target=smtp.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            stack.callback(smtp.shutdown)
            addresses[name] = smtp.server_address[1]
        Thread(target=https.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        stack.callback(https.shutdown)
        yield {"ca": str(directory / "ca.pem"), "https": https.server_address[1], "mx": addresses}


if __name__ == "__main__":
    with serve() as instances:
        print(json.dumps(instances), flush=True)
        try:
            Event().wait()
        except KeyboardInterrupt:
            pass
