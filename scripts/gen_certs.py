"""Generate a demo CA and per-site TLS certificates (development only!).

Output layout (under the directory given as argv[1], default ./certs)::

    ca/ca.crt, ca/ca.key
    asset/server.crt, asset/server.key
    inspect/server.crt, inspect/server.key

The leaf certificates carry both the CN and a subjectAltName so TLS clients
that verify the chain (httpx/OpenSSL in particular) accept them.
"""

from __future__ import annotations

import datetime
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

SITES = {
    "asset": "asset.example.com",
    "inspect": "inspect.example.com",
}
DAYS = 3650


def _key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _write_key(path: str, key: rsa.RSAPrivateKey) -> None:
    with open(path, "wb") as fh:
        fh.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    os.chmod(path, 0o600)


def _write_cert(path: str, cert: x509.Certificate) -> None:
    with open(path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))


def build_ca(out_dir: str) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    ca_dir = os.path.join(out_dir, "ca")
    os.makedirs(ca_dir, exist_ok=True)
    ca_key = _key()
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SNI Router Demo CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "sni-router-demo-ca"),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=DAYS))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    _write_key(os.path.join(ca_dir, "ca.key"), ca_key)
    _write_cert(os.path.join(ca_dir, "ca.crt"), ca_cert)
    return ca_cert, ca_key


def build_leaf(
    out_dir: str,
    name: str,
    domain: str,
    ca_cert: x509.Certificate,
    ca_key: rsa.RSAPrivateKey,
) -> None:
    site_dir = os.path.join(out_dir, name)
    os.makedirs(site_dir, exist_ok=True)
    key = _key()
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, f"{name} backend"),
            x509.NameAttribute(NameOID.COMMON_NAME, domain),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=DAYS))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .sign(ca_key, hashes.SHA256())
    )
    _write_key(os.path.join(site_dir, "server.key"), key)
    _write_cert(os.path.join(site_dir, "server.crt"), cert)


def main() -> None:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "certs"
    os.makedirs(out_dir, exist_ok=True)
    ca_cert, ca_key = build_ca(out_dir)
    for name, domain in SITES.items():
        build_leaf(out_dir, name, domain, ca_cert, ca_key)
    print(f"CA and {len(SITES)} leaf certificates written under {out_dir}")
    for name, domain in SITES.items():
        print(f"  {name}: {domain} -> {out_dir}/{name}/server.crt")


if __name__ == "__main__":
    main()
