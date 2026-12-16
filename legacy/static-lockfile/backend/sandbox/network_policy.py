import re
import ipaddress
from urllib.parse import urlsplit


def normalize_domain(domain):
    if not isinstance(domain, str):
        raise ValueError("Invalid domain")

    domain = domain.lower().rstrip(".")

    if len(domain) > 253 or "." not in domain:
        raise ValueError("Invalid domain")

    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses prohibited")

    for label in domain.split("."):
        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label
        ):
            raise ValueError("Invalid domain")

    if domain.endswith((".local", ".localhost", ".internal")):
        raise ValueError("Internal domain prohibited")

    if domain.split(".")[-1].isdigit():
        raise ValueError("Numeric host prohibited")

    return domain


def check_network_permission(url, allowed_domains):

    def result(allowed, reason):
        return {
            "allowed": allowed,
            "reason": reason,
            "network_enabled": False
        }

    try:
        if not isinstance(allowed_domains, list):
            return result(False, "Invalid allowlist")

        if not isinstance(url, str) or len(url) > 4096:
            return result(False, "Invalid URL")

        if any(ord(c) <= 32 or ord(c) == 127 for c in url):
            return result(False, "Invalid URL")

        if "\\" in url:
            return result(False, "Invalid URL")

        parsed = urlsplit(url)

        if parsed.scheme != "https":
            return result(False, "HTTPS required")

        if parsed.username is not None or parsed.password is not None:
            return result(False, "URL credentials prohibited")

        if parsed.port not in (None, 443):
            return result(False, "Port prohibited")

        domain = normalize_domain(parsed.hostname)
        allowed = {normalize_domain(d) for d in allowed_domains}

        if domain not in allowed:
            return result(False, "Domain denied")

        return result(True, "Domain allowlist matched")

    except (ValueError, TypeError):
        return result(False, "Invalid network request")
