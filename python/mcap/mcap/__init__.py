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


_SEAL_EXPORTS = {
    "ArchiveSeal",
    "Credential",
    "IntegrityError",
    "RemoteVerifiedReader",
    "Seal",
    "SealCredential",
    "IntegrityVerificationError",
    "SealIntegrityError",
    "SealVerificationError",
    "SealError",
    "SealedArchive",
    "SealedReader",
    "SealManifest",
    "SealTicket",
    "VerificationError",
    "VerifiedReader",
    "VerifyingReader",
    "build_seal",
    "create_seal",
    "load_credential",
    "loads_credential",
    "make_remote_reader",
    "make_seal",
    "make_sealed_reader",
    "make_verified_reader",
    "make_verifying_reader",
    "open_remote",
    "open_seal",
    "open_sealed",
    "open_verified",
    "parse_credential",
    "query_messages",
    "seal",
    "seal_archive",
    "seal_file",
    "seal_mcap",
    "verified_reader",
    "verify_query",
}


def __getattr__(name: str):
    if name in _ROLLING_EXPORTS:
        import importlib

        return getattr(importlib.import_module("mcap.rolling"), name)
    if name in _SEAL_EXPORTS:
        import importlib

        return getattr(importlib.import_module("mcap.seal"), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
