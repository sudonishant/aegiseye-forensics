import ssl
import socket
import datetime
import subprocess
import re

class NetworkAuditor:
    _HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")

    def __init__(self, domain):
        if not isinstance(domain, str) or any(ch in domain for ch in ("\r", "\n", "\x00")):
            raise ValueError("Invalid domain: control characters are not allowed.")
        clean_domain = domain.strip()
        clean_domain = re.sub(r"^https?://", "", clean_domain, flags=re.IGNORECASE)
        clean_domain = clean_domain.split("/")[0].split("?")[0].split("#")[0]
        clean_domain = clean_domain.split(":")[0].strip().rstrip(".").lower()
        if not self._validate_hostname(clean_domain):
            raise ValueError(f"Invalid domain name: {domain!r}")
        self.domain = clean_domain

    @classmethod
    def _validate_hostname(cls, host):
        return bool(host and cls._HOSTNAME_RE.match(host))

    @staticmethod
    def _whois_query(server, query):
        with socket.create_connection((server, 43), timeout=5) as sock:
            sock.sendall((query + "\r\n").encode("ascii"))
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="ignore")

    def get_whois(self):
        """Perform raw WHOIS lookup using direct socket connection on port 43 (no third-party library needed)."""
        try:
            # Query IANA first to find the regional register server
            response_text = self._whois_query("whois.iana.org", self.domain)
            
            # Find the referral server (e.g. "refer: whois.verisign-grs.com")
            referral = re.search(r"refer:\s+([^\r\n]+)", response_text, re.IGNORECASE)
            if not referral:
                # If no referral, return IANA response
                return response_text[:1000]

            referral_server = referral.group(1).strip().lower()
            if not self._validate_hostname(referral_server):
                return response_text[:1000]
            
            # Query referral registrar server
            return self._whois_query(referral_server, self.domain)

        except Exception as e:
            return f"WHOIS Query Failed: {str(e)}"

    def get_dns_records(self):
        """Query standard DNS records (A, MX, TXT, NS) using Kali's host tool."""
        records = {}
        types = ["A", "MX", "TXT", "NS"]
        
        for t in types:
            try:
                result = subprocess.run(
                    ["host", "-t", t, self.domain],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                output = result.stdout.strip()
                if "has no" not in output and "not found" not in output and output:
                    records[t] = output.splitlines()
                else:
                    records[t] = []
            except Exception:
                records[t] = []
                
        return records

    def audit_ssl(self):
        """Fetch and audit SSL/TLS certificate of the domain."""
        context = ssl.create_default_context()
        try:
            with socket.create_connection((self.domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.domain) as ssock:
                    cert = ssock.getpeercert()
            
            # Parse Dates
            not_before = datetime.datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc)
            not_after = datetime.datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=datetime.timezone.utc)
            remaining = not_after - datetime.datetime.now(datetime.timezone.utc)

            # Issuer details
            issuer = ", ".join([item[0][1] for item in cert['issuer']])
            subject = ", ".join([item[0][1] for item in cert['subject']])

            status = "Valid"
            severity = "Low"
            if remaining.days < 0:
                status = "Expired"
                severity = "Critical"
            elif remaining.days < 30:
                status = f"Expiring Soon ({remaining.days} days left)"
                severity = "High"

            return {
                "success": True,
                "status": status,
                "severity": severity,
                "subject": subject,
                "issuer": issuer,
                "expires_on": cert['notAfter'],
                "days_remaining": remaining.days
            }

        except Exception as e:
            return {
                "success": False,
                "error": f"SSL Handshake/Connection failed: {str(e)}",
                "severity": "Medium"
            }
