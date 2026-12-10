"""Compatibility module name for :mod:`mcap.rolling`.

The primary implementation and documentation live in :mod:`mcap.rolling`.
"""

from .rolling import *  # noqa: F401,F403
from .rolling import (  # noqa: F401
    Batch,
    BatchNotFoundError,
    BatchReceipt,
    BatchConflictError,
    BatchRejectedError,
    ChannelDefinition,
    ChannelSpec,
    ClaimError,
    ClaimedClip,
    ClipConflictError,
    ClipInfo,
    ClipNotFoundError,
    ClipNotReadyError,
    ClipRangeError,
    ClipReleasedError,
    DefinitionError,
    MaintenanceReport,
    RetentionError,
    RollingMcapError,
    RollingMcapRecorder,
    RollingMCAPRecorder,
    RollingRecorder,
    RollingRecording,
    SchemaDefinition,
    SchemaSpec,
    WatermarkRegressionError,
    open_recording,
    start_recording,
)
