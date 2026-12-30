"""Timing constants shared by scenario generation and execution."""

CANONICAL_WINDOW_SECONDS = 60.0

# Batch 04 showed a request beginning 5.3 ms before a boundary but being
# persisted 40.5 ms later. Keep planned starts away from the end of every
# canonical window so normal scheduler and HTTP dispatch jitter cannot move
# them into the following half-open window.
WINDOW_BOUNDARY_MARGIN_SECONDS = 1.0

# The Java exporter finalizes a behavior window ten seconds after its end.
WINDOW_FINALIZATION_GRACE_SECONDS = 10.0
