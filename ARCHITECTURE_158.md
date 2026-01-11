# MIT License © 2025 Motohiro Suzuki
# ARCHITECTURE_158.md
# QSP v2.0 Design Baseline (Stage158)

本ドキュメントは **QSP v2.0 の設計基盤**を示す。
**実装の詳細ではなく、第三者が再実装・レビュー可能な「境界」と「役割分離」**を固定する。

> 研究グレード（Research Grade）注意:
> 本成果物は研究用プロトタイプであり、実運用での安全性の証明や暗号強度の保証を主張しない。

---

## 1. ゴール（Stage158の目的）
Stage158 は「第三者性の獲得」を目的とする。

- **SPEC だけで再実装できる**（言語・ライブラリ依存を排除）
- **図だけで流れが分かる**（状態遷移・メッセージフローが一致）
- **差し替え可能性が検証可能**（署名/KEM/QKD/AEADの境界が固定）

---

## 2. レイヤ構成（役割分離）

### 2.1 レイヤ図（責務）
```text
+------------------------------+
|          Applications        |
| (run_client / run_server)    |
+--------------+---------------+
               |
               v
+------------------------------+
|        Protocol Core         |
|   - State machine            |
|   - Handshake orchestration  |
|   - Rekey orchestration      |
|   - Close handling           |
+--------------+---------------+
               |
     +---------+----------+
     |                    |
     v                    v
+------------+      +------------+
|   Crypto   |      | KeySource  |
| - SIG      |      | - QKD      |
| - KEM      |      | - KEM      |
| - KDF      |      | - Hybrid   |
| - AEAD     |      +------------+
+------------+
               |
               v
+------------------------------+
|          Transport           |
| - MessageFrame (binary)      |
| - AsyncFrameIO (TCP)         |
+------------------------------+
2.2 境界（差し替え点）
QSP の「設計価値」は、以下の差し替え点を 同じ境界で取り扱えること。

SIG（認証）: Stub → PQC署名（ML-DSA/Dilithium 等）

KEM（鍵供給）: toy_kem → ML-KEM（Kyber）

QKD（鍵供給）: dev QKD → E91（Qiskit等実装）

AEAD（通信暗号）: AES-GCM（nonce=epoch||seq）

KDF（鍵導出）: HKDF-SHA256（IKM規格化）

MUST: 境界（関数I/F、入力、出力、失敗時の振る舞い）は変えない
SHOULD: 実装言語が変わっても仕様が読めるようにバイト列の定義を固定する
MAY: 具体的アルゴリズム実装（ライブラリ選択）は差し替えてよい

3. 状態遷移（Stage158 基準）
3.1 状態一覧
S0: Start

S1: Handshake

S2: Established

S3: Rekeying

S4: Closed

3.2 状態遷移図（Mermaid）
mermaid
コードをコピーする
stateDiagram-v2
  [*] --> Handshake: connect
  Handshake --> Established: handshake_ok
  Handshake --> Closed: handshake_fail (fail-closed)

  Established --> Rekeying: rekey_init_sent/received
  Rekeying --> Established: rekey_commit_ok
  Rekeying --> Closed: rekey_fail OR epoch_mismatch (fail-closed)

  Established --> Closed: close_sent/received
  Closed --> [*]
MUST: 失敗は 必ず Closed に落ちる（fail-closed）
MUST: epoch 不整合は EPOCH_MISMATCH として Close を返す
SHOULD: Rekey は「old/new 2 epoch を保持」して連続性を保つ

4. メッセージの構造（Transport境界）
4.1 MessageFrame（固定）
type: u8

flags: u8

session_id: u64

epoch: u32

seq: u32

payload_len: u32

payload: bytes

Frame types:

FT_HANDSHAKE = 1

FT_APP_DATA = 2

FT_REKEY = 3（AEAD保護）

FT_CLOSE = 4（AEAD保護）

MUST: epoch と seq は nonce生成に直結するため、改変してはならない
MUST: FT_REKEY/FT_CLOSE は AEAD保護された制御フレームである

5. 暗号境界（Crypto）
5.1 Nonce規約
nonce は 12 bytes

形式: epoch(u32 big-endian) || seq(u64 big-endian)

MUST: nonce は一意であること（同じ epoch で同じ seq を再利用しない）
MUST: payload に nonce prefix を含める場合、frameの(epoch,seq)と一致しないと失敗（fail-closed）

5.2 IKM 規格（KDF入力）
IKM は QKD と KEM の境界を保持するため、下記の順序で正規化する。

IKM = len(QKD)||QKD || len(KEM)||KEM

MUST: QKD/KEM を混ぜて単一バイト列にする前に 長さ境界を含める

6. Rekey の原則（Stage158の設計条件）
Rekey は epoch を +1 する

Rekey 中は old/new の 2 epoch の鍵を保持して連続性を維持する

失敗は Close（fail-closed）

MUST: Rekey の確定（commit）は ACK の確認に成功した場合のみ
MUST: Rekey frame は AEAD + AAD で保護する（AADは "rekey-init" / "rekey-ack"）

7. 実装ファイル配置（推奨）
（この構成で出せば第三者が迷わない）

SPEC_158.md

ARCHITECTURE_158.md

README_158.md

docs/consistency_matrix_158.md （整合チェック表）

protocol/（handshake, session, rekey）

crypto/（sig, kem, hkdf, aead）

keysources/（qkd_e91, pqc_kem, hybrid）

transport/（message_frame, io_async）

api/ or run_*.py（runner群）

MUST: README/ARCHITECTURE/SPEC で *状態名/用語/FT_ が一致**すること

yaml
コードをコピーする

---

# 2) `README_158.md`

```md
# MIT License © 2025 Motohiro Suzuki
# README_158.md
# QSP v2.0 (Stage158) — Third-Party Verifiable Design Baseline

QSP は **PQC + QKD + AES-GCM** を「役割分離」と「差し替え境界」で統合した研究用プロトコルです。  
Stage158 は、**第三者がレビュー/再実装できる設計基盤**（SPEC + 図 + 用語一致）を整えます。

> 研究グレード（Research Grade）注意:
> 本成果物は研究用プロトタイプであり、実運用での安全性の証明や暗号強度の保証を主張しない。

---

## 30秒で分かるQSP（Stage158）
1. **Handshake** で相互認証（SIG）＋鍵供給（KEM/QKD）を行う  
2. **IKM を規格化**して HKDF で `epoch=1` のセッション鍵を導出  
3. `epoch||seq` の **厳密 nonce** で AES-GCM 通信（FT_APP_DATA）  
4. **Rekey** は epoch を進めて鍵を更新（FT_REKEY、AEAD保護）  
5. 失敗は **fail-closed**（FT_CLOSE、AEAD保護）

---

## 何が v2.0 の「評価ジャンプ点」か
Stage158 は “実装の強さ” ではなく、**設計の第三者性**を上げる。

- SPEC だけで再実装できる（実装依存が混ざっていない）
- 状態遷移図とメッセージフロー図がある
- 用語定義が RFC 風で一貫している
- README/ARCHITECTURE/SPEC の表記ズレがない

---

## 実装者向け：最小実行（例）
（あなたの repo の実ファイル名に合わせて調整してください）

### 1) サーバ起動
```bash
python3 run_server_157c.py
2) クライアント起動
bash
コードをコピーする
python3 run_client_157c.py
期待される挙動：

handshake complete

secure echo（FT_APP_DATA）

server-led rekey が動作（一定メッセージごと）

epoch mismatch / rekey failure は FT_CLOSE で終了（fail-closed）

用語（最小）
epoch: セッション鍵の世代番号（1から開始）

seq: 送信ごとの単調増加カウンタ（nonceの一部）

nonce: epoch(u32)||seq(u64) の12バイト

IKM: len(QKD)||QKD || len(KEM)||KEM

FT_REKEY / FT_CLOSE: AEAD保護された制御フレーム

MUST / SHOULD / MAY（実装ルール）
MUST: nonce は epoch||seq を使う（12 bytes）

MUST: FT_REKEY と FT_CLOSE は AEAD + AAD で保護する

MUST: epoch mismatch は CloseReason=EPOCH_MISMATCH で fail-closed

SHOULD: old/new 2 epoch の鍵を保持して連続性を保つ

MAY: SIG/KEM/QKD の具体アルゴリズムは差し替え可能（境界は固定）

ドキュメント
SPEC_158.md：実装非依存仕様（第三者再実装可能）

ARCHITECTURE_158.md：図＋役割分離＋境界

docs/consistency_matrix_158.md：整合チェック表（ズレ潰し）

yaml
コードをコピーする

---

# 3) `docs/consistency_matrix_158.md`（整合チェック表）

```md
# MIT License © 2025 Motohiro Suzuki
# docs/consistency_matrix_158.md
# Stage158 Consistency Matrix (SPEC ↔ README ↔ ARCHITECTURE)

目的：第三者レビューで最も落ちる「表記ズレ」を潰すためのチェック表。  
**この表の行が全部一致していない限り、公開しない**（推奨）。

---

## A. 統一注意書き（Research Grade）
| 項目 | SPEC_158 | README_158 | ARCHITECTURE_158 | 一致要件 |
|---|---|---|---|---|
| 研究グレード注意書き | 「本成果物は研究用プロトタイプであり、実運用での安全性の証明や暗号強度の保証を主張しない。」 | 同左 | 同左 | 文言を完全一致（句読点含む） |

---

## B. 状態名（State Machine）
| 項目 | SPEC_158 | README_158 | ARCHITECTURE_158 | 一致要件 |
|---|---|---|---|---|
| Start | S0: Start | Start | S0: Start | 表記揺れ禁止 |
| Handshake | S1: Handshake | Handshake | Handshake | 同名 |
| Established | S2: Established | Established | Established | 同名 |
| Rekeying | S3: Rekeying | Rekeying | Rekeying | 同名 |
| Closed | S4: Closed | Closed | Closed | 同名 |

---

## C. フレーム種別（FT_*）
| 項目 | SPEC_158 | README_158 | ARCHITECTURE_158 | 一致要件 |
|---|---|---|---|---|
| FT_HANDSHAKE | 1 | 1 | 1 | 数値も一致 |
| FT_APP_DATA | 2 | 2 | 2 | 数値も一致 |
| FT_REKEY | 3 | 3 | 3 | 「AEAD保護」明記 |
| FT_CLOSE | 4 | 4 | 4 | 「AEAD保護」明記 |

---

## D. Nonce規約（最重要）
| 項目 | SPEC_158 | README_158 | ARCHITECTURE_158 | 一致要件 |
|---|---|---|---|---|
| nonce長 | 12 bytes | 12 bytes | 12 bytes | 変更不可 |
| 形式 | epoch(u32)||seq(u64) | epoch(u32)||seq(u64) | epoch(u32)||seq(u64) | 表記一致 |
| endian | big-endian | big-endian | big-endian | 明記一致 |
| 再利用禁止 | MUST: 同一epochで同一seq再利用禁止 | MUST | MUST | MUSTで統一 |

---

## E. IKM規格（QKDとKEMの境界）
| 項目 | SPEC_158 | README_158 | ARCHITECTURE_158 | 一致要件 |
|---|---|---|---|---|
| IKM | len(QKD)||QKD || len(KEM)||KEM | 同左 | 同左 | 並び順固定 |
| QKD無 | policyでFAIL_CLOSED/DEGRADE | 記載 | 記載 | 用語/選択肢一致 |

---

## F. Rekey の確定条件
| 項目 | SPEC_158 | README_158 | ARCHITECTURE_158 | 一致要件 |
|---|---|---|---|---|
| new_epoch | current+1 | current+1 | current+1 | 一致 |
| commit条件 | ACK検証成功のみ | 同趣旨 | 同趣旨 | fail-closed |
| control保護 | AEAD + AAD("rekey-init"/"rekey-ack") | 同趣旨 | 同趣旨 | AAD名一致 |

---

## G. CloseReason（最小セット）
| 項目 | SPEC_158 | README_158 | ARCHITECTURE_158 | 一致要件 |
|---|---|---|---|---|
| NORMAL | 0 | 0 | 0 | 数値一致 |
| PROTOCOL_ERROR | 10 | 10 | 10 | 数値一致 |
| AEAD_DECRYPT_FAILED | 20 | 20 | 20 | 数値一致 |
| EPOCH_MISMATCH | 30 | 30 | 30 | 数値一致 |
| REKEY_FAILED | 40 | 40 | 40 | 数値一致 |
| HANDSHAKE_FAILED | 50 | 50 | 50 | 数値一致 |
| INTERNAL_ERROR | 90 | 90 | 90 | 数値一致 |

---

## H. MUST/SHOULD/MAY（粒度を揃える）
| 項目 | MUST | SHOULD | MAY |
|---|---|---|---|
| 仕様の固定 | nonce/IKM/FT_*/状態機械/失敗動作 | 2 epoch保持/ログ整備 | アルゴリズム実装差し替え/言語変更 |
| 禁止事項 | 仕様の言い換え | 重要用語の別名 | 例示の追加 |

---

## 運用ルール（推奨）
- README/ARCHITECTURE/SPEC の更新時は、この表を先に更新してから本文を直す
- 「一致要件」が満たせない場合は、仕様変更として扱い、Stage番号を上げる
追加：repo の「ファイル名と配置」固定版（推奨）
このまま固定すると、第三者が迷いません。

bash
コードをコピーする
/ (repo root)
  README_158.md
  ARCHITECTURE_158.md
  SPEC_158.md
  /docs
    consistency_matrix_158.md
  /protocol
    handshake.py
    session.py
    rekey.py
    errors.py
  /crypto
    sig_backends.py
    kem.py
    hkdf.py
    aead.py
    algorithms.py
  /keysources
    base.py
    qkd_e91.py
    pqc_kem.py
    hybrid.py
  /transport
    message_frame.py
    io_async.py
  run_server_157c.py
  run_client_157c.py