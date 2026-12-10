# MCAP Python Library

The `mcap` library provides classes for reading and writing the MCAP file format.

## Sealed archives and verified remote queries

`mcap.seal` adds a compact *seal credential* for an existing MCAP file and a reader
that uses it to query an untrusted remote copy. Sealing happens once on a trusted
machine; it never modifies the original and works with recordings that have no indexes,
no chunking, or compressed chunks.

```python
from mcap.seal import seal_mcap, make_verified_reader

# Trusted archivist: build the credential that travels with the work order.
credential = seal_mcap("recording.mcap")
assert len(credential) <= 64 * 1024
credential.save("recording.seal")  # or to_bytes() / to_json()

# Reviewer: only the credential, a topic and [start, end), plus remote byte access.
with open("remote-recording.mcap", "rb") as remote:
    reader = make_verified_reader(credential, remote)
    for schema, channel, message in reader.iter_messages(
        topics="/camera/front", starting_at=1_000_000_000, ending_before=4_000_000_000
    ):
        ...
```

The credential carries the whole-file SHA-256, the header/channel/schema definitions,
and a sparse table of byte segments with their log-time bounds, topic membership, and
SHA-256 digests. A query downloads only the segments that can contain a match and
authenticates each one before parsing it. If any needed segment is truncated, corrupted,
or belongs to a different archive, the whole query raises
`mcap.exceptions.IntegrityError`; no partial result is returned. An empty result is
returned only when the authenticated index (or a fully verified segment scan) proves
that the original has no matching message. A failed query leaves the reader usable for
other, intact intervals.

The credential is authenticated by the channel that delivers the work order; the remote
bytes are not trusted. `make_reader(stream, seal=credential)` is a shorthand for
`make_verified_reader(credential, stream)`.

## Semantic Versioning Notes

Each python package in this repository contains a `__version__` string attribute in the root module:

```python
from mcap import __version__
print(__version__)
```

Modules, variables, classes, attributes etc. with names preceded by a single `_` underscore are not considered part of the public API and may change between minor or patch releases.
