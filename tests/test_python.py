import sys
from pathlib import Path

from qhybridcrypt import HybridCrypt

root = Path(sys.argv[1])
qhc = HybridCrypt(sys.argv[2])
aad = (root / "aad").read_bytes()
msg = (root / "msg").read_bytes()
assert qhc.open((root / "cli.xsk").read_bytes(), (root / "cli.box").read_bytes(), aad) == msg
private, public = qhc.keygen()
envelope = qhc.seal(public, msg, aad)
assert qhc.open(private, envelope, aad) == msg
try:
    qhc.open(private, envelope, b"wrong")
except ValueError:
    pass
else:
    raise AssertionError("incorrect AAD accepted")
(root / "python.xsk").write_bytes(private)
(root / "python.box").write_bytes(envelope)
