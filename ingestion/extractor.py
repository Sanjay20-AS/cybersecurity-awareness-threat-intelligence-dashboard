"""
IOC extraction from text fields.

Extracts candidate indicators (IPv4, domains, URLs, hashes, emails) from
text using regular expressions and validation. No external network access
or scanning is performed.
"""

import re
from typing import List, Set, Tuple, Optional
from urllib.parse import urlparse


class ExtractionError(Exception):
    """Raised when extraction encounters an error."""
    pass


class IOCExtractor:
    """Extracts indicators of compromise from text."""

    # Regular expressions for candidate extraction
    IPV4_PATTERN = re.compile(
        r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
        r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    )

    # Domain pattern (simple but effective for synthetic data)
    DOMAIN_PATTERN = re.compile(
        r'\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b',
        re.IGNORECASE
    )

    # URL pattern
    URL_PATTERN = re.compile(
        r'\b(?:https?://)?(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}'
        r'(?:/[^\s]*)?',
        re.IGNORECASE
    )

    # Hash patterns
    MD5_PATTERN = re.compile(r'\b[a-f0-9]{32}\b', re.IGNORECASE)
    SHA1_PATTERN = re.compile(r'\b[a-f0-9]{40}\b', re.IGNORECASE)
    SHA256_PATTERN = re.compile(r'\b[a-f0-9]{64}\b', re.IGNORECASE)

    # Email pattern
    EMAIL_PATTERN = re.compile(
        r'\b[a-zA-Z0-9._%+-]+@(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
    )

    @staticmethod
    def extract_ipv4_addresses(text: str) -> Set[str]:
        """
        Extract IPv4 address candidates from text.

        Args:
            text: Text to search for IPv4 addresses

        Returns:
            Set of extracted IPv4 addresses (deduplicated)
        """
        candidates = IOCExtractor.IPV4_PATTERN.findall(text)
        # Remove duplicates by using set
        return set(candidates)

    @staticmethod
    def extract_domains(text: str, exclude_known_tlds: bool = True) -> Set[str]:
        """
        Extract domain candidates from text.

        Excludes common false positives from code and documentation.

        Args:
            text: Text to search for domains
            exclude_known_tlds: Whether to filter out very common patterns

        Returns:
            Set of extracted domains (deduplicated, lowercase)
        """
        candidates = IOCExtractor.DOMAIN_PATTERN.findall(text)

        # Common false positives to exclude
        exclude_patterns = {
            'www.example.com',
            'example.com',
            'localhost',
            'test.com',
            'invalid',  # Keep invalid TLD for synthetic testing
        }

        # Filter and normalize
        result = set()
        for domain in candidates:
            normalized = domain.lower()
            # Skip if explicitly in exclude list (but allow .invalid for testing)
            if normalized not in exclude_patterns or normalized.endswith('.invalid'):
                result.add(normalized)

        return result

    @staticmethod
    def extract_urls(text: str) -> Set[str]:
        """
        Extract URL candidates from text.

        Only returns candidates with http/https schemes.

        Args:
            text: Text to search for URLs

        Returns:
            Set of extracted URLs (deduplicated)
        """
        candidates = IOCExtractor.URL_PATTERN.findall(text)
        result = set()

        for url_candidate in candidates:
            # Ensure it has a scheme
            if not url_candidate.startswith(('http://', 'https://')):
                # Try to add https:// for validation
                url_with_scheme = f"https://{url_candidate}"
            else:
                url_with_scheme = url_candidate

            try:
                parsed = urlparse(url_with_scheme)
                if parsed.scheme in ('http', 'https') and parsed.netloc:
                    # Return in normalized form with scheme
                    result.add(url_with_scheme.lower())
            except Exception:
                # Skip invalid URLs
                pass

        return result

    @staticmethod
    def extract_hashes(text: str) -> Set[str]:
        """
        Extract file hash candidates (MD5, SHA1, SHA256) from text.

        Returns hashes grouped by type or combined.

        Args:
            text: Text to search for hashes

        Returns:
            Set of extracted hashes (deduplicated, lowercase)
        """
        result = set()

        # Extract all hash candidates
        md5_candidates = IOCExtractor.MD5_PATTERN.findall(text)
        sha1_candidates = IOCExtractor.SHA1_PATTERN.findall(text)
        sha256_candidates = IOCExtractor.SHA256_PATTERN.findall(text)

        # Normalize and deduplicate
        for hash_val in md5_candidates + sha1_candidates + sha256_candidates:
            result.add(hash_val.lower())

        return result

    @staticmethod
    def extract_emails(text: str) -> Set[str]:
        """
        Extract email address candidates from text.

        Args:
            text: Text to search for email addresses

        Returns:
            Set of extracted email addresses (deduplicated, lowercase)
        """
        candidates = IOCExtractor.EMAIL_PATTERN.findall(text)

        # Normalize (lowercase) and deduplicate
        result = set()
        for email in candidates:
            # Normalize: preserve local part, lowercase domain
            parts = email.split('@')
            if len(parts) == 2:
                local, domain = parts
                normalized = f"{local}@{domain.lower()}"
                result.add(normalized)

        return result

    def extract_all_iocs(self, text: str) -> dict:
        """
        Extract all supported IOC types from text.

        Args:
            text: Text to search

        Returns:
            Dictionary with keys: ipv4_addresses, domains, urls, hashes, emails
        """
        return {
            'ipv4_addresses': self.extract_ipv4_addresses(text),
            'domains': self.extract_domains(text),
            'urls': self.extract_urls(text),
            'hashes': self.extract_hashes(text),
            'emails': self.extract_emails(text),
        }
