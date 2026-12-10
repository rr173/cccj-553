__version__ = "1.7.0"

# The rolling recorder is an optional, self-contained subsystem.  Import it lazily
# so ordinary ``import mcap`` / ``from mcap.writer import Writer`` usage keeps
# its previous import cost and dependency behavior.
_ROLLING_EXPORTS = {
    "Batch",
    "BatchReceipt",
    "ChannelSpec",
    "ClaimedClip",
    "ClipInfo",
    "MaintenanceReport",
    "RollingMcapError",
    "RollingMcapRecorder",
    "RollingMCAPRecorder",
    "RollingRecorder",
    "RollingRecording",
    "SchemaSpec",
    "open_recording",
    "start_recording",
}


def __getattr__(name: str):
    if name in _ROLLING_EXPORTS:
        from . import rolling

        return getattr(rolling, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
