"""Offline verification of the existing synthetic Gateway signature vector."""
import base64
import json
from pathlib import Path
import subprocess
import tempfile

repo = Path(__file__).resolve().parents[3]
fixture = json.loads((repo / 'rust-backend/tests/fixtures/worker-connect.json').read_text())
message = '\n'.join((fixture['id'], str(fixture['timestamp']), fixture['nonce'], '/worker/v1/connect')).encode()
signature = base64.b64decode(fixture['signature'], validate=True)
assert len(signature) == 64
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / 'public.pem').write_text(fixture['public_key'])
    (root / 'signature.bin').write_bytes(signature)
    for label, payload, expected in [('original', message, 0), ('trailing newline', message + b'\n', 1), ('changed nonce', message.replace(fixture['nonce'].encode(), b'changed-nonce'), 1)]:
        (root / 'message.bin').write_bytes(payload)
        result = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(root / 'public.pem'), '-rawin', '-in', str(root / 'message.bin'), '-sigfile', str(root / 'signature.bin')], capture_output=True)
        print(f'{label}: exit {result.returncode}')
        assert result.returncode == expected, result.stderr.decode()
