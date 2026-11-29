#!/usr/bin/env bash
# Reproducible native (liboqs) Python environment in WSL, then a hard
# verification that the native provider actually works. User-local, no sudo.
#
#   wsl -d Ubuntu-26.04 -- bash scripts/setup_native_wsl.sh
#
# Depends on scripts/build_liboqs_wsl.sh having installed liboqs to
# $HOME/liboqs-install. Pins dependency versions to match the Windows env so the
# wire format is identical; liboqs-python is pinned to the built liboqs version.
set -euo pipefail

LIBO="${LIBOQS_PREFIX:-$HOME/liboqs-install}"
VENV="${PQ_WSL_VENV:-$HOME/pqvenv}"
export LD_LIBRARY_PATH="$LIBO/lib:${LD_LIBRARY_PATH:-}"
# Some liboqs-python versions look here for a user-local build; make sure it is
# found rather than triggering an uncontrolled auto-build.
mkdir -p "$HOME/_oqs/lib"
for f in "$LIBO"/lib/liboqs.so*; do ln -sf "$f" "$HOME/_oqs/lib/$(basename "$f")"; done

if [ ! -x "$VENV/bin/python" ]; then
  python3 -m venv "$VENV"
fi
"$VENV/bin/pip" -q install --upgrade pip >/dev/null
"$VENV/bin/pip" -q install \
  "liboqs-python==0.16.0" "cryptography==50.0.0" "kyber-py==1.2.0" \
  "dilithium-py==1.4.0" "fastapi==0.141.1" "httpx==0.28.1" "uvicorn" "psutil" 2>&1 | tail -3

echo "=== native verification ==="
LD_LIBRARY_PATH="$LIBO/lib" "$VENV/bin/python" - <<'PY'
import oqs
print("loaded liboqs:", oqs.oqs_version(), "| wrapper:", oqs.oqs_python_version())
kems = set(oqs.get_enabled_kem_mechanisms()); sigs = set(oqs.get_enabled_sig_mechanisms())
for a in ("ML-KEM-768", "ML-KEM-1024"):
    assert a in kems, f"{a} not enabled"
for a in ("ML-DSA-65", "ML-DSA-87"):
    assert a in sigs, f"{a} not enabled"
print("algorithms enabled: ML-KEM-768/1024, ML-DSA-65/87  OK")

for alg in ("ML-KEM-768", "ML-KEM-1024"):
    with oqs.KeyEncapsulation(alg) as kem:
        pk = kem.generate_keypair()
        ct, ss_enc = kem.encap_secret(pk)
        ss_dec = kem.decap_secret(ct)
    assert ss_enc == ss_dec, f"{alg} shared secret mismatch"
    print(f"{alg} key establishment OK (ss match, ct={len(ct)}B)")

for alg in ("ML-DSA-65", "ML-DSA-87"):
    with oqs.Signature(alg) as signer:
        pk = signer.generate_keypair()
        sig = signer.sign(b"transfer|txn-1|alice|bob|50000")
    with oqs.Signature(alg) as verifier:
        assert verifier.verify(b"transfer|txn-1|alice|bob|50000", sig, pk) is True
        assert verifier.verify(b"transfer|txn-1|alice|EVE|50000", sig, pk) is False  # reject tamper
        bad = bytearray(sig); bad[0] ^= 1
        assert verifier.verify(b"transfer|txn-1|alice|bob|50000", bytes(bad), pk) is False  # reject bad sig
    print(f"{alg} sign/verify OK + rejects tamper & bad signature (sig={len(sig)}B)")

print("NATIVE_OK")
PY
echo "venv=$VENV  liboqs=$LIBO/lib"
