"""SSL/TLS configuration assessment: protocol support, certificate validity, trust, key strength."""
from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from app.core.engine import AssessmentContext, AssessmentModule, gather_limited
from app.core.models import Finding

PROTOCOLS = [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
             ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]


def _connect(host: str, port: int, sni: str, timeout: float, ctx: ssl.SSLContext):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni or None) as tls:
            return tls.version(), tls.cipher(), tls.getpeercert(binary_form=True)


def _permissive(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")   # allow legacy suites so we can *detect* them
    except ssl.SSLError:
        pass
    if version:
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
        except (ValueError, ssl.SSLError):
            return None
    return ctx


def hostname_matches(hostname: str, names: list[str]) -> bool:
    hostname = hostname.lower()
    for n in names:
        n = n.lower()
        if n == hostname:
            return True
        if n.startswith("*.") and hostname.count(".") == n.count(".") and hostname.endswith(n[1:]):
            return True
    return False


def inspect_certificate(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    def cn(name):
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else name.rfc4514_string()
    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_info, key_bits, key_type = f"RSA {key.key_size}", key.key_size, "RSA"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_info, key_bits, key_type = f"EC {key.curve.name}", key.key_size, "EC"
    elif isinstance(key, dsa.DSAPublicKey):
        key_info, key_bits, key_type = f"DSA {key.key_size}", key.key_size, "DSA"
    else:
        key_info, key_bits, key_type = type(key).__name__, 0, "other"
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=timezone.utc)
    not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=timezone.utc)
    sig = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
    return {"subject": cn(cert.subject), "issuer": cn(cert.issuer), "self_signed": cert.subject == cert.issuer,
            "not_after": not_after.isoformat(), "not_before": not_before.isoformat(),
            "days_left": (not_after - datetime.now(timezone.utc)).days, "sans": sans,
            "key_info": key_info, "key_bits": key_bits, "key_type": key_type, "signature": sig,
            "serial": format(cert.serial_number, "x")}


def assess_tls(host: str, port: int, sni: str, timeout: float) -> dict:
    result = {"host": sni or host, "port": port, "protocols": [], "cipher": "", "cert": None, "trusted": None,
              "trust_error": "", "error": ""}
    for label, version in PROTOCOLS:
        ctx = _permissive(version)
        if ctx is None:
            continue
        try:
            _, cipher, der = _connect(host, port, sni, timeout, ctx)
            result["protocols"].append(label)
            if der and result["cert"] is None:
                result["cert"] = inspect_certificate(der)
            if cipher:
                result["cipher"] = f"{cipher[0]} ({cipher[1]}, {cipher[2]} bits)"
        except (OSError, ssl.SSLError, ValueError):
            continue
    if not result["protocols"]:
        result["error"] = "TLS handshake failed for every protocol version"
        return result
    try:
        verify = ssl.create_default_context()
        _connect(host, port, sni, timeout, verify)
        result["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        result["trusted"] = False
        result["trust_error"] = e.verify_message or str(e)
    except (OSError, ssl.SSLError) as e:
        result["trust_error"] = str(e)
    return result


def grade(res: dict) -> str:
    cert = res.get("cert") or {}
    if not res["protocols"]:
        return "?"
    if res.get("trusted") is False or cert.get("days_left", 1) < 0:
        return "F"
    if "TLSv1.0" in res["protocols"] or "TLSv1.1" in res["protocols"] or cert.get("key_bits", 2048) < 2048 and cert.get("key_type") == "RSA":
        return "B"
    if "TLSv1.3" not in res["protocols"]:
        return "A-"
    return "A"


class TLSAnalysisModule(AssessmentModule):
    name = "active.tls"
    title = "SSL/TLS Assessment"
    phase = "active"
    description = "Protocol versions, cipher, certificate expiry / trust / hostname / key strength, TLS grade."

    def endpoints(self, ctx) -> list[tuple[str, int, str]]:
        eps = set()
        for w in ctx.kb.web:
            u = urlparse(w["url"])
            if u.scheme == "https":
                eps.add((u.hostname, u.port or 443))
        for s in ctx.kb.services:
            if s.get("tunnel") == "ssl" or "https" in (s.get("service") or "") or s["port"] in (443, 8443, 993, 995, 465):
                eps.add((s["ip"], s["port"]))
        # prefer hostnames (SNI) over bare IPs for the same ip:port
        named_ports = {(ip, p) for h, p in eps for ip in ctx.kb.host_ips.get(h, ())}
        return sorted((h, p, h) for h, p in eps if (h, p) not in named_ports and ctx.scope.host_in_scope(h))

    async def run(self, ctx: AssessmentContext) -> int:
        eps = self.endpoints(ctx)
        ctx.log(f"TLS assessment of {len(eps)} endpoint(s)", module=self.name)
        results = await gather_limited(8, [asyncio.to_thread(assess_tls, h, p, sni if not _is_ip(sni) else "", ctx.timeout)
                                           for h, p, sni in eps])
        count = 0
        for (host, port, _), res in zip(eps, results):
            if isinstance(res, Exception) or res.get("error"):
                continue
            count += 1
            cert = res["cert"] or {}
            g = grade(res)
            ctx.db.upsert_tls(ctx.assessment_id, host, port, protocols=",".join(res["protocols"]), cipher=res["cipher"],
                              subject=cert.get("subject", ""), issuer=cert.get("issuer", ""),
                              not_after=cert.get("not_after", ""), days_left=cert.get("days_left"),
                              sans=",".join(cert.get("sans", [])[:50]), key_info=cert.get("key_info", ""), grade=g)
            ctx.asset("tls", f"{host}:{port}", f"grade {g} — {', '.join(res['protocols'])}")
            self._findings(ctx, host, port, res, cert)
        return count

    def _findings(self, ctx, host, port, res, cert) -> None:
        asset = f"{host}:{port}"
        ev = [("tls", f"protocols={res['protocols']} cipher={res['cipher']}"),
              ("certificate", f"subject={cert.get('subject')} issuer={cert.get('issuer')} "
                              f"not_after={cert.get('not_after')} sans={cert.get('sans', [])[:10]}")]
        def add(title, sev, desc, fix, cwe="CWE-326", conf=0.95):
            ctx.report(Finding(title=title, severity=sev, asset=asset, source=self.name, cwe=cwe, confidence=conf,
                               category="A02 Cryptographic Failures", description=desc, remediation=fix, evidence=ev))
        legacy = [p for p in res["protocols"] if p in ("TLSv1.0", "TLSv1.1")]
        if legacy:
            add(f"Deprecated TLS protocol enabled ({', '.join(legacy)})", "medium",
                "TLS 1.0/1.1 are deprecated (RFC 8996) and vulnerable to downgrade and BEAST-class attacks.",
                "Disable TLS 1.0 and 1.1; allow only TLS 1.2 and 1.3.")
        if "TLSv1.3" not in res["protocols"]:
            add("TLS 1.3 not supported", "info", "Server does not negotiate TLS 1.3.", "Enable TLS 1.3.", conf=0.8)
        if any(w in res["cipher"].upper() for w in ("RC4", "DES", "NULL", "EXPORT", "MD5")):
            add("Weak cipher suite negotiated", "high", f"Negotiated {res['cipher']}.", "Restrict to AEAD suites (AES-GCM, ChaCha20).")
        days = cert.get("days_left")
        if days is not None and days < 0:
            add("TLS certificate expired", "high", f"Certificate expired {-days} day(s) ago ({cert['not_after']}).",
                "Renew the certificate and automate renewal (ACME).", cwe="CWE-298")
        elif days is not None and days < 21:
            add("TLS certificate expires soon", "medium" if days < 7 else "low", f"{days} day(s) left.",
                "Renew the certificate and automate renewal (ACME).", cwe="CWE-298")
        if cert.get("self_signed"):
            add("Self-signed TLS certificate", "medium", "Clients cannot authenticate the server.",
                "Use a certificate from a trusted CA.", cwe="CWE-295")
        elif res.get("trusted") is False:
            add("Untrusted TLS certificate chain", "medium", f"Verification failed: {res['trust_error']}",
                "Serve the full intermediate chain from a trusted CA.", cwe="CWE-295")
        if not _is_ip(host) and cert.get("sans") and not hostname_matches(host, cert["sans"]):
            add("TLS certificate hostname mismatch", "medium", f"{host} not in SANs {cert['sans'][:10]}",
                "Issue a certificate covering this hostname.", cwe="CWE-297")
        if cert.get("key_type") == "RSA" and cert.get("key_bits", 2048) < 2048:
            add("Weak RSA key", "high", f"{cert['key_info']} bits.", "Use RSA >= 2048 or ECDSA P-256.")
        if cert.get("signature") in ("sha1", "md5"):
            add("Weak certificate signature algorithm", "medium", f"Signed with {cert['signature']}.", "Reissue with SHA-256.")


def _is_ip(h: str) -> bool:
    return bool(h) and (h.replace(".", "").isdigit() or ":" in h)
