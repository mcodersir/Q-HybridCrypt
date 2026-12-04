"""Deliver QHC suite 3 keys using ETSI GS QKD 014 over authenticated HTTPS."""
import argparse
import base64
import json
from pathlib import Path
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def canonical_uuid(value):
    parsed = str(uuid.UUID(value))
    if value.lower() != parsed:
        raise ValueError("Invalid KME key identifier")
    return parsed


def get_key(config, peer, key_id=None):
    if not peer or peer in (".", ".."):
        raise ValueError("Invalid SAE identifier")
    origin = urllib.parse.urlsplit(config.kme)
    if (origin.scheme != "https" or not origin.hostname or origin.username is not None
            or origin.password is not None or origin.query or origin.fragment
            or origin.path not in ("", "/")):
        raise ValueError("KME must be a plain HTTPS origin")
    endpoint = "enc_keys" if key_id is None else "dec_keys"
    payload = {"number": 1, "size": 256} if key_id is None else {"key_IDs": [{"key_ID": key_id}]}
    uri = f"{config.kme.rstrip('/')}/api/v1/keys/{urllib.parse.quote(peer, safe='')}/{endpoint}"
    ctx = ssl.create_default_context(cafile=config.ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(config.cert, config.tls_key)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=ctx)
    )
    req = urllib.request.Request(uri, json.dumps(payload).encode("ascii"),
                                 {"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with opener.open(req, timeout=15) as res:
            if res.status != 200:
                raise ValueError("KME did not return HTTP 200")
            body = res.read(65537)
    except urllib.error.HTTPError as error:
        raise ValueError(f"KME returned HTTP {error.code}") from None
    if len(body) > 65536:
        raise ValueError("KME response is too large")
    try:
        keys = json.loads(body)["keys"]
        if not isinstance(keys, list) or len(keys) != 1:
            raise ValueError()
        received = canonical_uuid(keys[0]["key_ID"])
        key = base64.b64decode(keys[0]["key"], validate=True)
        if len(key) != 32 or (key_id is not None and received != key_id):
            raise ValueError()
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("KME did not return the requested 256-bit key and UUID") from None
    return received, key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qhc", required=True, help="path to the qhc executable")
    parser.add_argument("--kme", required=True)
    parser.add_argument("--ca", required=True, help="CA certificate for the local KME")
    parser.add_argument("--cert", required=True, help="SAE client certificate")
    parser.add_argument("--tls-key", required=True, help="SAE TLS private key file")
    parser.add_argument("operation", choices=("seal", "open"))
    parser.add_argument("peer", help="remote recipient SAE for seal, remote sender SAE for open")
    parser.add_argument("recipient", help="recipient X-Wing public key for seal or private key for open")
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument("aad", nargs="?")
    config = parser.parse_args()
    try:
        if Path(config.output).exists() or Path(config.output).is_symlink():
            raise ValueError("Output already exists")
        executable = str(Path(config.qhc).resolve(strict=True))
        if config.operation == "open":
            raw_id = subprocess.check_output([executable, "qkd-keyid", config.input])
            key_id = canonical_uuid(raw_id.decode("ascii").strip())
        else:
            key_id = None
        received, key = get_key(config, config.peer, key_id)
        decrypt = config.operation == "open"
        command = [executable, "qkd-decrypt" if decrypt else "qkd-encrypt",
                   config.recipient, config.input, config.output, "-"]
        if not decrypt:
            command.append(received)
        if config.aad is not None:
            command.append(config.aad)
        return subprocess.run(command, input=key, check=False).returncode
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"QKD: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
