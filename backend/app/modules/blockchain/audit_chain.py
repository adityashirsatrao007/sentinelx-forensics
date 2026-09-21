"""Local blockchain for immutable audit trail of email analyses.

Every analysis is recorded as a block.  Chain integrity can be verified
at any time.  No external blockchain network required — the chain is
stored locally (PostgreSQL in production).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class AuditBlock:
    """A single block in the audit chain."""

    index: int
    timestamp: float
    data: Dict[str, Any]
    previous_hash: str
    hash: str
    nonce: int


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def compute_hash(block_data: str) -> str:
    """Compute SHA-256 hash of arbitrary block data.

    Args:
        block_data: String representation of block contents.

    Returns:
        Hex-encoded SHA-256 hash.
    """
    return hashlib.sha256(block_data.encode("utf-8")).hexdigest()


def _block_to_hash_string(block: AuditBlock) -> str:
    """Serialize a block's content fields into a deterministic string."""
    return json.dumps({
        "index": block.index,
        "timestamp": block.timestamp,
        "data": block.data,
        "previous_hash": block.previous_hash,
        "nonce": block.nonce,
    }, sort_keys=True, default=str)


# ---------------------------------------------------------------------------
# Proof-of-work (simple, local)
# ---------------------------------------------------------------------------

DIFFICULTY = 2  # Number of leading zeros required


def _proof_of_work(block: AuditBlock) -> AuditBlock:
    """Mine a valid hash by incrementing the nonce until difficulty is met.

    This is a simplified local PoW — no network consensus needed.
    """
    target = "0" * DIFFICULTY
    while True:
        hash_string = _block_to_hash_string(block)
        block.hash = compute_hash(hash_string)
        if block.hash.startswith(target):
            return block
        block.nonce += 1


# ---------------------------------------------------------------------------
# Audit chain
# ---------------------------------------------------------------------------

class AuditChain:
    """Immutable, append-only audit trail built as a local blockchain."""

    def __init__(self) -> None:
        """Initialize the chain with a genesis block."""
        self.chain: List[AuditBlock] = []
        self._create_genesis_block()

    def _create_genesis_block(self) -> None:
        """Create and append the genesis (first) block."""
        genesis = AuditBlock(
            index=0,
            timestamp=time.time(),
            data={
                "action": "GENESIS",
                "message": "SentinelX Forensics Audit Chain initialized",
                "version": "1.0.0",
            },
            previous_hash="0" * 64,
            hash="",
            nonce=0,
        )
        genesis = _proof_of_work(genesis)
        self.chain.append(genesis)

    def add_block(self, analysis_data: Dict[str, Any]) -> AuditBlock:
        """Add a new audit block recording an email analysis.

        Args:
            analysis_data: Summary of the analysis to record.  Should
                include at minimum ``analysis_id``, ``email_from``,
                ``email_to``, ``risk_score``, ``verdict``, and ``timestamp``.

        Returns:
            The newly created and mined ``AuditBlock``.
        """
        previous_block = self.chain[-1]

        # Build a concise summary to store in the block
        block_data = {
            "action": "EMAIL_ANALYSIS",
            "analysis_id": str(analysis_data.get("analysis_id", "")),
            "email_from": analysis_data.get("email_from", ""),
            "email_to": analysis_data.get("email_to", ""),
            "subject": analysis_data.get("subject", ""),
            "risk_score": analysis_data.get("risk_score", 0),
            "verdict": analysis_data.get("verdict", "UNKNOWN"),
            "threat_level": analysis_data.get("threat_level", "UNKNOWN"),
            "nlp_classification": analysis_data.get("nlp_classification", ""),
            "email_hash": analysis_data.get("email_hash", ""),
            "report_hash": analysis_data.get("report_hash", ""),
            "analyst": analysis_data.get("analyst", "sentinelx-automated"),
        }

        new_block = AuditBlock(
            index=previous_block.index + 1,
            timestamp=time.time(),
            data=block_data,
            previous_hash=previous_block.hash,
            hash="",
            nonce=0,
        )

        new_block = _proof_of_work(new_block)
        self.chain.append(new_block)
        return new_block

    def get_block(self, index: int) -> Optional[AuditBlock]:
        """Retrieve a specific audit block by index.

        Args:
            index: Block index (0 = genesis block).

        Returns:
            The ``AuditBlock`` at the given index, or ``None`` if out of range.
        """
        if 0 <= index < len(self.chain):
            return self.chain[index]
        return None

    def validate_chain(self) -> bool:
        """Validate the entire chain's integrity.

        Checks:
            1. Genesis block is intact.
            2. Each block's ``previous_hash`` matches the prior block's hash.
            3. Each block's hash is valid (meets difficulty target).

        Returns:
            ``True`` if the chain is valid, ``False`` otherwise.
        """
        if not self.chain:
            return False

        # Validate genesis
        genesis = self.chain[0]
        if genesis.data.get("action") != "GENESIS":
            return False

        target = "0" * DIFFICULTY
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            # Check previous_hash linkage
            if current.previous_hash != previous.hash:
                return False

            # Recompute hash and verify
            hash_string = _block_to_hash_string(current)
            computed_hash = compute_hash(hash_string)
            if computed_hash != current.hash:
                return False

            # Check difficulty
            if not current.hash.startswith(target):
                return False

        return True

    def search_by_analysis_id(self, analysis_id: str) -> Optional[AuditBlock]:
        """Search for a specific analysis in the chain.

        Args:
            analysis_id: The analysis ID to search for.

        Returns:
            The first ``AuditBlock`` containing this analysis ID, or ``None``.
        """
        for block in self.chain:
            if block.data.get("analysis_id") == str(analysis_id):
                return block
        return None

    def get_chain_length(self) -> int:
        """Return the number of blocks in the chain (including genesis)."""
        return len(self.chain)

    def get_latest_block(self) -> AuditBlock:
        """Return the most recent block in the chain."""
        return self.chain[-1]

    def get_all_blocks(self) -> List[AuditBlock]:
        """Return the full chain as a list of blocks."""
        return list(self.chain)
