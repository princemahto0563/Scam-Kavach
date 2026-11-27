from app.core.security import is_valid_public_domain_for_passive_lookup
from app.schemas.scan import ReputationStatus


def check_passive_reputation(domain: str) -> ReputationStatus:
    """
    Modular placeholder for optional future passive reputation lookup (e.g., cached OpenPhish).
    Phase 3.2 does NOT make live RDAP or Google Safe Browsing network requests,
    and NEVER returns 'clean' / 'SAFE' when reputation intelligence is unavailable.
    """
    if not is_valid_public_domain_for_passive_lookup(domain):
        return "unavailable"
    return "unavailable"
