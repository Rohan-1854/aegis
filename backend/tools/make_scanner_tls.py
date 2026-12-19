"""Generate the internal TLS material for scanner and notifier channels.

    python -m tools.make_scanner_tls ../infra/secrets

Writes scanner-ca.pem (mount into API and worker), plus separate scanner and notifier certificate
keys (each server key is mounted only into its own service). The CA's private key is never
written: it signs both server certificates and is discarded. To rotate, run again and restart the
services. Refuses to overwrite existing files. Not shipped in the image.
"""
import datetime
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VALID_DAYS = 365


def _make_ca(days: int):
    now = datetime.datetime.now(datetime.timezone.utc)
    # P-256 = 128-bit security (NIST SP 800-57 Pt 1, Table 2); TLS 1.3 and RFC 8446 support it.
    ca_key = ec.generate_private_key(ec.SECP256R1())  # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Aegis internal scanner CA")])
    ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(days=days))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                                       key_cert_sign=True, crl_sign=True, encipher_only=False,
                                       decipher_only=False), critical=True)
          .add_extension(ca_ski, critical=False)
          .sign(ca_key, hashes.SHA256()))
    return ca_key, ca.public_bytes(serialization.Encoding.PEM), ca_name, ca_ski


def _make_leaf(ca_key, ca_name, ca_ski, dns_names: list[str], days: int):
    now = datetime.datetime.now(datetime.timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())  # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False, key_agreement=False,
                                         key_cert_sign=False, crl_sign=False, encipher_only=False,
                                         decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    return (key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            cert.public_bytes(pem))


def make(dns_names: list[str], days: int = VALID_DAYS) -> tuple[bytes, bytes, bytes]:
    """Return (ca_cert_pem, server_key_pem, server_cert_pem) for the existing scanner tests."""
    ca_key, ca_pem, ca_name, ca_ski = _make_ca(days)
    key, cert = _make_leaf(ca_key, ca_name, ca_ski, dns_names, days)
    return ca_pem, key, cert


def main(directory: str) -> None:
    out = Path(directory)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    ca_key, ca, ca_name, ca_ski = _make_ca(VALID_DAYS)
    scanner_key, scanner_cert = _make_leaf(ca_key, ca_name, ca_ski, ["scanner"], VALID_DAYS)
    notifier_key, notifier_cert = _make_leaf(ca_key, ca_name, ca_ski, ["notifier"], VALID_DAYS)
    files = (("scanner-ca.pem", ca), ("scanner.crt", scanner_cert), ("scanner.key", scanner_key),
             ("notifier.crt", notifier_cert), ("notifier.key", notifier_key))
    for name, data in files:
        path = out / name
        with path.open("xb") as f:  # never overwrite
            f.write(data)
        # Bind mounts keep host permissions and the containers run as uid 10001, so each file
        # must be readable; the directory itself stays private to the operator (0700).
        if os.name == "posix":
            path.chmod(0o444)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "../infra/secrets")
