"""
Data normalization for threat intelligence indicators.

Implements safe normalization for IP addresses, domains, URLs, hashes,
and email addresses. No external network access, DNS resolution, or
URL visits are performed.
"""

import re
import urllib.parse
from ipaddress import IPv4Address, AddressValueError
from typing import Optional


class NormalizationError(Exception):
    """Raised when normalization fails."""
    pass


class Normalizer:
    """Normalizes threat intelligence indicator data."""

    @staticmethod
    def normalize_ipv4(ip_str: str) -> str:
        """
        Normalize and validate IPv4 address.

        Parses textual IPv4 and returns normalized form.
        No DNS resolution is performed.

        Args:
            ip_str: IPv4 address string

        Returns:
            Normalized IPv4 address string

        Raises:
            NormalizationError: If not a valid IPv4 address
        """
        ip_str = ip_str.strip()

        try:
            # Parse and validate using standard library
            addr = IPv4Address(ip_str)
            return str(addr)
        except AddressValueError as e:
            raise NormalizationError(f"Invalid IPv4 address: {ip_str} ({e})")

    @staticmethod
    def normalize_domain(domain: str) -> str:
        """
        Normalize domain name.

        Trims whitespace, converts to lowercase, handles trailing dot.
        No DNS lookups are performed.

        Args:
            domain: Domain name string

        Returns:
            Normalized domain string

        Raises:
            NormalizationError: If domain format is invalid
        """
        # Trim whitespace
        domain = domain.strip()

        # Remove trailing dot if present (FQDN format)
        if domain.endswith("."):
            domain = domain[:-1]

        # Lowercase
        domain = domain.lower()

        # Validate syntax using regex
        if not re.match(r'^([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$', domain):
            raise NormalizationError(f"Invalid domain format: {domain}")

        return domain

    @staticmethod
    def normalize_url(url: str) -> str:
        """
        Normalize URL.

        Parses URL using urllib.parse and normalizes components.
        Never visits, requests, or resolves URLs.
        Preserves meaningful URL components including query parameters.

        Args:
            url: URL string

        Returns:
            Normalized URL string

        Raises:
            NormalizationError: If URL is invalid
        """
        url = url.strip()

        try:
            parsed = urllib.parse.urlparse(url)
        except Exception as e:
            raise NormalizationError(f"Invalid URL: {url} ({e})")

        # Validate required components
        if not parsed.scheme:
            raise NormalizationError(f"URL missing scheme: {url}")

        if parsed.scheme not in ("http", "https"):
            raise NormalizationError(f"Unsupported URL scheme: {parsed.scheme}")

        if not parsed.netloc:
            raise NormalizationError(f"URL missing netloc (domain): {url}")

        # Reconstruct with normalized components
        # Lowercase scheme and netloc
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()

        # Preserve path, params, query, fragment
        normalized = urllib.parse.urlunparse((
            scheme,
            netloc,
            parsed.path,
            parsed.params,
            parsed.query,
            parsed.fragment,
        ))

        return normalized

    @staticmethod
    def normalize_hash(hash_str: str) -> str:
        """
        Normalize hash.

        Converts to lowercase. Validates supported lengths (MD5, SHA1, SHA256).
        Does not read or execute files.

        Args:
            hash_str: Hash string (hex format)

        Returns:
            Normalized hash string

        Raises:
            NormalizationError: If hash format is invalid
        """
        hash_str = hash_str.strip().lower()

        # Validate hex format
        if not re.match(r'^[a-f0-9]+$', hash_str):
            raise NormalizationError(f"Hash contains non-hex characters: {hash_str}")

        # Validate supported lengths
        hash_len = len(hash_str)
        if hash_len not in (32, 40, 64):  # MD5, SHA1, SHA256
            raise NormalizationError(
                f"Hash length {hash_len} not supported (expected 32, 40, or 64): {hash_str}"
            )

        return hash_str

    @staticmethod
    def normalize_email(email: str) -> str:
        """
        Normalize email address.

        Trims whitespace, normalizes domain casing, preserves local-part.
        Performs syntax validation only. Never sends email.

        Args:
            email: Email address string

        Returns:
            Normalized email string

        Raises:
            NormalizationError: If email format is invalid
        """
        email = email.strip()

        # Validate basic structure
        if "@" not in email:
            raise NormalizationError(f"Email missing @ symbol: {email}")

        parts = email.split("@")
        if len(parts) != 2:
            raise NormalizationError(f"Email has multiple @ symbols: {email}")

        local_part, domain_part = parts

        if not local_part:
            raise NormalizationError(f"Email local part is empty: {email}")

        if not domain_part:
            raise NormalizationError(f"Email domain is empty: {email}")

        # Validate local part (allow common characters)
        if not re.match(r'^[a-zA-Z0-9._%+-]+$', local_part):
            raise NormalizationError(f"Invalid characters in email local part: {local_part}")

        # Validate domain part
        if not re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', domain_part):
            raise NormalizationError(f"Invalid domain in email: {domain_part}")

        # Normalize: preserve local part case, normalize domain to lowercase
        normalized = f"{local_part}@{domain_part.lower()}"

        return normalized
