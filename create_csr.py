#!/usr/bin/env python3
"""
create_csr.py

Generate a private key and a CSR (PEM). Supports RSA and ECDSA, optional password encryption,
and Subject Alternative Names (DNS/IP/URI/email).

Usage examples:
  # RSA 2048, no password, example SANs
  python create_csr.py --common-name example.com \
      --country US --state California --locality "San Francisco" \
      --organization "Example Inc" --organizational-unit "IT" \
      --san DNS:example.com --san DNS:www.example.com --san IP:127.0.0.1 \
      --out-key example.key --out-csr example.csr

  # ECDSA with password-protected key
  python create_csr.py --key-type ec --ec-curve secp384r1 --common-name myhost \
      --password "s3cr3t" --out-key mykey.pem --out-csr mycsr.pem
"""

import argparse
import ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.backends import default_backend


def build_subject(args):
    name_attributes = []
    if args.country:
        name_attributes.append(x509.NameAttribute(NameOID.COUNTRY_NAME, args.country))
    if args.state:
        name_attributes.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, args.state))
    if args.locality:
        name_attributes.append(x509.NameAttribute(NameOID.LOCALITY_NAME, args.locality))
    if args.organization:
        name_attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, args.organization))
    if args.organizational_unit:
        name_attributes.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, args.organizational_unit))
    if args.common_name:
        name_attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, args.common_name))
    return x509.Name(name_attributes)


def parse_san_entries(san_list):
    """
    Accepts list like ["DNS:example.com", "IP:1.2.3.4", "email:foo@bar", "URI:https://..."]
    Returns a list of x509.GeneralName instances.
    """
    gen_names = []
    if not san_list:
        return gen_names
    for entry in san_list:
        if ":" not in entry:
            raise ValueError(f"SAN entry must be in TYPE:value format: {entry}")
        typ, val = entry.split(":", 1)
        typ = typ.strip().upper()
        val = val.strip()
        if typ == "DNS":
            gen_names.append(x509.DNSName(val))
        elif typ == "IP":
            # validate IP
            try:
                ip = ipaddress.ip_address(val)
            except ValueError as e:
                raise ValueError(f"Invalid IP address in SAN: {val}") from e
            gen_names.append(x509.IPAddress(ip))
        elif typ == "EMAIL":
            gen_names.append(x509.RFC822Name(val))
        elif typ == "URI":
            gen_names.append(x509.UniformResourceIdentifier(val))
        else:
            raise ValueError(f"Unsupported SAN type: {typ}. Supported types: DNS, IP, EMAIL, URI")
    return gen_names


def generate_private_key(args):
    if args.key_type == "rsa":
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=args.rsa_bits,
            backend=default_backend()
        )
    elif args.key_type == "ec":
        curve = {"secp256r1": ec.SECP256R1(),
                 "secp384r1": ec.SECP384R1(),
                 "secp521r1": ec.SECP521R1()}.get(args.ec_curve)
        if curve is None:
            raise ValueError(f"Unsupported EC curve: {args.ec_curve}")
        key = ec.generate_private_key(curve, backend=default_backend())
    else:
        raise ValueError("Unsupported key type")
    return key


def save_private_key(key, filename, password=None):
    if password:
        enc = serialization.BestAvailableEncryption(password.encode())
    else:
        enc = serialization.NoEncryption()

    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc
    )
    with open(filename, "wb") as f:
        f.write(pem)


def create_csr(key, subject, san_names, filename, signature_hash=hashes.SHA256()):
    csr_builder = x509.CertificateSigningRequestBuilder()
    csr_builder = csr_builder.subject_name(subject)
    if san_names:
        csr_builder = csr_builder.add_extension(
            x509.SubjectAlternativeName(san_names),
            critical=False
        )
    csr = csr_builder.sign(key, signature_hash, default_backend())
    with open(filename, "wb") as f:
        f.write(csr.public_bytes(serialization.Encoding.PEM))
    return csr


def parse_args():
    p = argparse.ArgumentParser(description="Create a private key and CSR (PEM).")
    p.add_argument("--key-type", choices=("rsa", "ec"), default="rsa", help="Key type")
    p.add_argument("--rsa-bits", type=int, default=2048, help="RSA key size in bits (if rsa)")
    p.add_argument("--ec-curve", default="secp384r1",
                   choices=("secp256r1", "secp384r1", "secp521r1"),
                   help="EC curve to use (if ec)")
    p.add_argument("--common-name", required=True, help="Common Name (CN)")
    p.add_argument("--country", help="Country (2-letter code)")
    p.add_argument("--state", help="State or Province")
    p.add_argument("--locality", help="Locality / City")
    p.add_argument("--organization", help="Organization (O)")
    p.add_argument("--organizational-unit", help="Organizational Unit (OU)")
    p.add_argument("--san", dest="sans", action="append",
                   help="Subject Alternative Name in TYPE:value form (repeatable). Types: DNS, IP, EMAIL, URI. Example: --san DNS:example.com --san IP:127.0.0.1")
    p.add_argument("--out-key", default="private_key.pem", help="Output private key filename")
    p.add_argument("--out-csr", default="request.csr", help="Output CSR filename")
    p.add_argument("--password", help="Password to encrypt the private key (optional)")
    p.add_argument("--hash", choices=("sha256", "sha384", "sha512"), default="sha256", help="Signature hash for CSR")
    return p.parse_args()


def main():
    args = parse_args()
    subject = build_subject(args)
    try:
        san_names = parse_san_entries(args.sans)
    except ValueError as e:
        print("Error parsing SANs:", e)
        return

    key = generate_private_key(args)
    try:
        save_private_key(key, args.out_key, password=args.password)
    except Exception as e:
        print("Failed to write private key:", e)
        return

    hash_map = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}
    sig_hash = hash_map[args.hash]

    try:
        csr = create_csr(key, subject, san_names, args.out_csr, signature_hash=sig_hash)
    except Exception as e:
        print("Failed to create CSR:", e)
        return

    print(f"Private key written to: {args.out_key}")
    print(f"CSR written to: {args.out_csr}")
    print("CSR Subject:")
    for rdn in csr.subject:
        print("  ", rdn.oid._name, "=", rdn.value)
    if san_names:
        ext = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        print("SANs:")
        for name in ext.value:
            print("  ", name)


if __name__ == "__main__":
    main()
