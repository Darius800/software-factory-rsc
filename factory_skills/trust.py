"""Trust anchor of the Core skills catalog.

Approval of a skill comes from here, not from the client: the Core catalog is
accepted only when the canonical digest of catalog/registry.json equals
APPROVED_REGISTRY_DIGEST. The registry pins the sha256 of every skill file, so
this one value covers the whole catalog. A human maintainer sets it after
explicit approval. Never update it automatically.

APPROVED_REGISTRY_DIGEST is set only by a human maintainer after explicit
approval; when it is None, load_trusted_registry() refuses. CANDIDATE_REGISTRY_DIGEST
is the digest submitted for human review (equal to the approved one when no
change is pending). It is used only through
load_offline_candidate_registry(), for offline tests and review, and every
selection made with it is labelled registry_trust "offline-candidate".
"""

from pathlib import Path

from factory_skills import SkillsError
from factory_skills.registry import Registry, load_registry

CATALOG_ROOT = Path(__file__).resolve().parent / "catalog"
# Pending: the Apache-2.0 relicensing of the internal skills changed the
# catalog. The maintainer must approve CANDIDATE_REGISTRY_DIGEST before
# production use; until then load_trusted_registry() refuses (fail closed).
APPROVED_REGISTRY_DIGEST: str | None = None
CANDIDATE_REGISTRY_DIGEST = "sha256:24ed7b1757a4f3c331511070290d1bcc11b6f670f5bb3cdd39d3a04bd83aebc2"


def load_trusted_registry() -> Registry:
    if APPROVED_REGISTRY_DIGEST is None:
        raise SkillsError("no human-approved skills catalog digest; the candidate is for offline review only")
    return load_registry(CATALOG_ROOT, APPROVED_REGISTRY_DIGEST, trust="approved")


def load_offline_candidate_registry() -> Registry:
    """Candidate catalog for offline tests and review. Not a production approval."""
    return load_registry(CATALOG_ROOT, CANDIDATE_REGISTRY_DIGEST, trust="offline-candidate")
