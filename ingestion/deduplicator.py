"""
Duplicate detection for indicators and records.

Identifies duplicate indicators within a batch by comparing normalized values
and types. Preserves duplicate provenance information.
"""

from typing import List, Dict, Set, Tuple, Any
from dataclasses import dataclass


@dataclass
class DuplicateInfo:
    """Information about duplicate records."""
    original_id: str
    duplicate_ids: List[str]
    value: str
    indicator_type: str
    count: int


class Deduplicator:
    """Detects and reports duplicate indicators."""

    @staticmethod
    def find_duplicate_indicators(
        indicators: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[DuplicateInfo]]:
        """
        Find duplicate indicators in a batch.

        Treats equivalent normalized values of the same type as duplicates.
        Preserves information about original and duplicate records.

        Args:
            indicators: List of indicator records (dicts with 'value' and 'indicator_type')

        Returns:
            Tuple of (deduplicated_records, duplicate_info_list)
            - deduplicated_records: First occurrence of each unique value+type
            - duplicate_info_list: Information about duplicates found
        """
        # Map (normalized_value, type) -> (record, indices)
        seen = {}
        duplicate_info = []
        deduplicated = []

        for idx, indicator in enumerate(indicators):
            if not isinstance(indicator, dict):
                continue

            value = indicator.get('value', '')
            ind_type = indicator.get('indicator_type', '')

            # Normalize value for comparison
            normalized_value = Deduplicator._normalize_for_comparison(value, ind_type)

            # Create comparison key
            key = (normalized_value, ind_type)

            if key not in seen:
                # First occurrence
                seen[key] = {
                    'record': indicator,
                    'original_idx': idx,
                    'duplicate_indices': []
                }
                deduplicated.append(indicator)
            else:
                # Duplicate found
                seen[key]['duplicate_indices'].append(idx)

        # Build duplicate info
        for key, info in seen.items():
            if info['duplicate_indices']:
                normalized_value, ind_type = key
                original_id = info['record'].get('id', f"index-{info['original_idx']}")
                duplicate_ids = [
                    indicators[idx].get('id', f"index-{idx}")
                    for idx in info['duplicate_indices']
                ]

                dup_info = DuplicateInfo(
                    original_id=original_id,
                    duplicate_ids=duplicate_ids,
                    value=normalized_value,
                    indicator_type=ind_type,
                    count=len(duplicate_ids) + 1  # original + duplicates
                )
                duplicate_info.append(dup_info)

        return deduplicated, duplicate_info

    @staticmethod
    def _normalize_for_comparison(value: str, indicator_type: str) -> str:
        """
        Normalize indicator value for duplicate comparison.

        Uses type-specific normalization rules.

        Args:
            value: Indicator value
            indicator_type: Type of indicator

        Returns:
            Normalized value for comparison
        """
        if not value:
            return ""

        value = value.strip()

        # Lowercase for domains, URLs, emails
        if indicator_type in ('DOMAIN', 'URL', 'EMAIL', 'SENDER_DOMAIN'):
            value = value.lower()

        # Remove trailing dot from domains
        if indicator_type in ('DOMAIN', 'SENDER_DOMAIN') and value.endswith('.'):
            value = value[:-1]

        # Lowercase hex hashes
        if indicator_type == 'FILE_HASH':
            value = value.lower()

        return value

    @staticmethod
    def find_duplicate_ids(records: List[Dict[str, Any]]) -> List[Tuple[str, List[str]]]:
        """
        Find records with duplicate IDs.

        Args:
            records: List of records with 'id' field

        Returns:
            List of (id, duplicate_indices) tuples where duplicates exist
        """
        seen_ids = {}
        duplicates = []

        for idx, record in enumerate(records):
            if not isinstance(record, dict):
                continue

            record_id = record.get('id')
            if not record_id:
                continue

            if record_id not in seen_ids:
                seen_ids[record_id] = []

            seen_ids[record_id].append(idx)

        # Report duplicates
        for record_id, indices in seen_ids.items():
            if len(indices) > 1:
                duplicates.append((record_id, indices))

        return duplicates
