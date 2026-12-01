"""Create short-lived, private test identities inside the caller's temporary directory."""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def identities(directory):
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PeerLink demonstration CA")])

    def certificate(name, key):
        return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(hours=1)))

    def save(label, cert, key=None):
        (directory / (label + ".crt")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        if key is not None:
            path = directory / (label + ".key")
            path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
            path.chmod(0o600)

    ca = certificate(issuer, ca_key).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    save("ca", ca.sign(ca_key, hashes.SHA256()))
    for label in ("server", "worker", "unregistered"):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
        builder = certificate(name, key).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        purpose = ExtendedKeyUsageOID.SERVER_AUTH if label == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
        builder = builder.add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
        if label == "server":
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        cert = builder.sign(ca_key, hashes.SHA256())
        save(label, cert, key)
        if label == "worker":
            enrollment = (cert.fingerprint(hashes.SHA256()).hex(), cert.not_valid_after_utc.timestamp())
    return enrollment
