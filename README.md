# MIT License © 2025 Motohiro Suzuki

# QSP v2.0 — Stage158  
## Third-Party Verifiable Quantum-Secure Protocol (Research Grade)

QSP (Quantum Secure Protocol) is a **research-grade, quantum-resilient communication protocol**
that integrates **post-quantum cryptography (PQC)** and **quantum key distribution (QKD)**
in a layered, fail-closed design.

Stage158 establishes **third-party verifiability** as a first-class design goal.

---

## What is QSP?

QSP is a protocol design that answers the following question:

> *How can PQC and QKD be combined in a way that is explainable, replaceable, and independently re-implementable?*

QSP prioritizes:
- clarity over performance
- verifiability over optimization
- protocol design over implementation tricks

---

## What makes Stage158 special?

Stage158 is **not about stronger cryptography**.  
It is about **stronger evaluation**.

### Stage158 adds:

- **Implementation-independent specification**
- **Explicit state machine**
- **Clear trust boundaries and role separation**
- **Algorithm agility by construction**
- **Re-implementable without reading the reference code**
- **Designed for third-party review and critique**

This is the point where QSP becomes a **protocol**, not just a working system.

---

## Evolution Overview

| Stage | Focus | Description |
|------|------|-------------|
| Stage157 | Integration | PQC signatures + PQC-KEM + QKD (E91) working end-to-end |
| **Stage158** | **Third-party verifiability** | Implementation-independent SPEC, formal state machine, review-ready |

---

## Design Principles

- **Fail-closed by default**  
  Any ambiguity, mismatch, or cryptographic failure terminates the session.

- **Layered security**  
  Authentication → Key establishment → Key mixing → Rekey

- **Algorithm agility**  
  No cryptographic primitive is hard-coded into the protocol logic.

- **Explainability first**  
  Every step has a reason and a clearly defined boundary.

---

## Protocol States

The protocol is defined using a fixed state machine:

- `Handshake`
- `Established`
- `Rekey`
- `Closed`

State transitions are fully specified in `SPEC_158.md`.

---

## Cryptographic Building Blocks (Abstract)

Stage158 intentionally treats cryptography as **pluggable components**.

- **Authentication**  
  Post-quantum signature schemes (e.g. ML-DSA / Dilithium)

- **Key Establishment**  
  Post-quantum KEM (e.g. ML-KEM / Kyber)

- **Quantum Key Material**  
  QKD-derived key material (e.g. E91)

- **Key Derivation**  
  HKDF-based key mixing

⚠️ Specific algorithms are **examples**, not requirements.

---

## Repository Structure

.
├── README_158.md # This file (30-second overview)
├── SPEC_158.md # Normative, implementation-independent specification
├── ARCHITECTURE_158.md # Roles, trust boundaries, and protocol layers
└── reference_impl/ # Optional reference implementation (non-normative)

yaml
コードをコピーする

---

## What this repository is NOT

- ❌ Not a production-ready protocol
- ❌ Not a formally proven secure system
- ❌ Not optimized for performance
- ❌ Not claiming real-world QKD deployment

---

## Status

**Research Prototype (Research Grade)**

This project:
- makes no claim of formal security proofs
- makes no claim of production safety
- exists for research, education, and evaluation purposes

---

## Intended Audience

- Cryptography researchers
- Quantum communication researchers
- Protocol designers
- Security engineers evaluating PQC + QKD integration
- Third-party reviewers and implementers

---

## License

MIT License © 2025 Motohiro Suzuki