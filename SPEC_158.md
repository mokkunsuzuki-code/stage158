# MIT License © 2025 Motohiro Suzuki

# QSP Stage158 Specification
## (Research Grade / Implementation-Independent)

## 1. Scope

This specification defines the **implementation-independent protocol design**
of QSP v2.0, focusing on third-party verifiability, re-implementation, and review.

This document intentionally avoids:
- Programming language references
- Library-specific behavior
- Performance optimizations

---

## 2. Terminology (Normative)

- **Client / Server**  
  Logical protocol peers.

- **Handshake**  
  Initial protocol phase establishing authentication and shared key material.

- **Epoch**  
  Monotonically increasing key-generation version.

- **IKM (Input Key Material)**  
  Concatenation of independent key sources (e.g., PQC-KEM, QKD).

- **Fail-Closed**  
  Any verification or decryption failure MUST terminate the session.

---

## 3. Design Principles

- Algorithm Agility (cryptographic primitives are replaceable)
- Layered Security (AUTH → KEM → QKD)
- Explicit State Machine
- Fail-Closed by default
- Research-grade clarity over optimization

---

## 4. Protocol States

The protocol MUST implement the following states:

- INIT
- HANDSHAKE
- ESTABLISHED
- REKEY
- CLOSED

State transitions are strictly controlled (see Section 5).

---

## 5. State Machine (Normative)

INIT  
→ HANDSHAKE  
→ ESTABLISHED  
→ REKEY  
→ ESTABLISHED  
→ CLOSED  

Rules:
- Any unexpected message MUST transition to CLOSED
- Epoch mismatch MUST transition to CLOSED
- Rekey failure MUST transition to CLOSED

---

## 6. Handshake Phases

The HANDSHAKE state consists of **three ordered phases**:

### 6.1 Authentication (MUST)

- Peers authenticate using post-quantum secure digital signatures
- Authentication MUST complete before any key establishment
- Failure MUST close the session

### 6.2 Key Encapsulation (MUST)

- A post-quantum KEM establishes shared secret material
- Both peers MUST derive identical KEM secret

### 6.3 Quantum Key Distribution (MAY)

- QKD MAY provide additional entropy
- Absence of QKD MUST NOT break protocol correctness
- QKD failure MAY be handled according to policy

---

## 7. Key Derivation

Session keys are derived as:

IKM = concat( KEM_secret , QKD_secret )
SessionKey = HKDF(IKM)

yaml
コードをコピーする

- Mixing MUST treat inputs as independent
- Compromise of one source MUST NOT invalidate the other

---

## 8. Rekey

- Rekey MUST increment epoch
- Rekey MAY be initiated by either peer
- Rekey MUST preserve continuity (old + new keys overlap)
- Rekey failure MUST close the session

---

## 9. Security Properties

- Post-quantum authentication
- Post-quantum key establishment
- Quantum-enhanced secrecy (when QKD present)
- Explicit replay and downgrade resistance

---

## 10. Non-Goals

- Formal cryptographic proof
- Production deployment guarantees
- Side-channel resistance

---

## 11. Status

- Research-grade protocol specification
- Designed for third-party evaluation and re-implementation
🔁 状態遷移図（State Machine）
text
コードをコピーする
+-------+
| INIT  |
+-------+
    |
    v
+-----------+
| HANDSHAKE |
+-----------+
    |
    v
+-------------+
| ESTABLISHED |
+-------------+
    |
    | (rekey trigger)
    v
+-------+
| REKEY |
+-------+
    |
    v
+-------------+
| ESTABLISHED |
+-------------+
    |
    v
+--------+
| CLOSED |
+--------+
Fail-Closed規則

想定外メッセージ

Epoch不整合

復号失敗
→ 即 CLOSED（MUST）

🔄 メッセージフロー図（抽象）
text
コードをコピーする
Client                         Server
  | -------- HELLO ----------> |
  | <------- HELLO ----------- |
  | -------- AUTH -----------> |
  | <------- AUTH ------------ |
  | -------- KEM ------------> |
  | <------- KEM ------------- |
  | -------- QKD ------------> |
  | <------- QKD ------------- |
  | ==== SECURE CHANNEL ====   |
※ フローは意味的定義であり、実装順序の拘束のみを示す