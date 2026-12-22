"""Application wiring for the SQLite project repository and inventory matching."""

from .dt_cache import ProjectRepository
from .feed_comparison import comparison_enabled_from_env
from .feed_findings import FeedFindings
from .managed_feed_findings import enabled
from .matcher.mirror import MirrorStore
from .matching_service import MatchingService
from .version import VERSION

advisory_index = MirrorStore()
# Change the scheduler hint on upgrade even for installations on the same release.
matching = MatchingService(advisory_index, f"{VERSION}/sqlite-2", store=lambda: repository.store)
feed_findings = FeedFindings(
    matching, enabled, current_bom=lambda project: repository.stored_bom(project),
    compare=comparison_enabled_from_env,
)
repository = ProjectRepository(
    finding_origins=feed_findings.origins,
    finding_origins_revision=feed_findings.revision_marker,
    feed_findings_on=enabled,
)
