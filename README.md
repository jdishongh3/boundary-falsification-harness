# boundary-falsification-harness

**Adversarial Multi-Cycle Context Compaction Benchmark, HMAC-Ratcheted RFC-6962 Merkle Tombstone Sidecar (`Regime DH`), `FencedToolGateway`, and OASIS SARIF 2.1.0 CI Gates**

Part of the **TrajectoryGate** AI Runtime Security Stack by **Jacob Dishongh** (`@jdishongh3`, v2.2.0, December 2026). Zero external dependencies (Python 3.10+ standard library).

## Quick Start

```bash
PYTHONPATH=. python3 boundary_falsification/polydispersity_assay.py --self-test --out traces_v8.jsonl --sarif audit.sarif
PYTHONPATH=. python3 boundary_falsification/polydispersity_assay.py --verify-trace traces_v8.jsonl
PYTHONPATH=. python3 -m unittest discover -s tests -v
```

## License

Apache License 2.0 — Copyright 2026 Jacob Dishongh.
