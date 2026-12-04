"""Exercise the adapter over mTLS using a loopback KME fixture, not QKD hardware."""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading

KEY_ID = "550e8400-e29b-41d4-a716-446655440000"
# Ordinary deterministic software test bytes, never used in deployments.
TEST_KEY = bytes(range(32))


class KmeFixture(BaseHTTPRequestHandler):
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        enc = self.path == "/api/v1/keys/recipient%20SAE/enc_keys"
        dec = self.path == "/api/v1/keys/sender/dec_keys"
        expected = {"number": 1, "size": 256} if enc else {"key_IDs": [{"key_ID": KEY_ID}]}
        if (not self.connection.getpeercert() or not (enc or dec) or data != expected
                or (dec and self.server.consumed)):
            self.send_error(400)
            return
        if dec:
            self.server.consumed = True
        key = base64.b64encode(TEST_KEY).decode("ascii")
        out = json.dumps({"keys": [{"key_ID": KEY_ID, "key": key}]}).encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *_):
        pass


def main():
    qhc = str(Path(sys.argv[1]).resolve())
    app = str(Path("tools/etsi_qkd.py").resolve())
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        cert, tls_key = tmp / "cert.pem", tmp / "tls.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-noenc",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-days", "1", "-out", cert, "-keyout", tls_key],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, tls_key)
        ctx.load_verify_locations(cert)
        ctx.verify_mode = ssl.CERT_REQUIRED
        with ThreadingHTTPServer(("127.0.0.1", 0), KmeFixture) as server:
            server.consumed = False
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            task = threading.Thread(target=server.serve_forever)
            task.start()
            try:
                subprocess.run([qhc, "hybrid-keygen", "private.xsk", "public.xpk"], cwd=tmp, check=True)
                payload = b"ETSI fixture\x00\xfd\n"
                (tmp / "input").write_bytes(payload)
                command = [sys.executable, app, "--qhc", qhc,
                           "--kme", f"https://localhost:{server.server_port}",
                           "--ca", str(cert), "--cert", str(cert), "--tls-key", str(tls_key)]
                subprocess.run(command + ["seal", "recipient SAE", "public.xpk", "input", "envelope"],
                               cwd=tmp, check=True)
                subprocess.run(command + ["open", "sender", "private.xsk", "envelope", "output"],
                               cwd=tmp, check=True)
                assert (tmp / "output").read_bytes() == payload
                retry = subprocess.run(command + ["open", "sender", "private.xsk", "envelope", "retry"],
                                       cwd=tmp, capture_output=True)
                assert retry.returncode != 0 and not (tmp / "retry").exists()
            finally:
                server.shutdown()
                task.join()
    print("ETSI loopback mTLS: seal, open, identifier lookup and consumed-key rejection passed")


if __name__ == "__main__":
    main()
