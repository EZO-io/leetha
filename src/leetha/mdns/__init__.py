"""mDNS record attribution.

An mDNS packet carries records about many devices; only some of them describe
the sender. This package splits a packet into per-record claims
(:mod:`.message`, :mod:`.analysis`), resolves each claim to the device that
owns it (:mod:`.attributor`), and turns owned records into evidence
(:mod:`.evidence`).
"""
