# 耐量子の多様化への移行ガイド

> 本書は [PQ 多様化設計](../design/PQ_DIVERSITY_DESIGN.md) Phase 1 の手順 7 の成果物である。
> 旧来の **ML-DSA-65 だけの ID** と **ML-KEM-768 の鍵**から、**3 鍵の複合 ID**（Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-128s）と
> **ML-KEM-1024** へ移る手順を、機能ごとにまとめる。各コマンドの詳細は [USAGE.md](../../USAGE.md) の該当節を参照。

---

## 0. 何が変わったか

| 項目 | 旧 | 新 | 旧版のピアとの関係 |
|---|---|---|---|
| ID（署名） | ML-DSA-65 だけ | 3 鍵の複合 ID。用途によって 2 つ（Ed25519 ‖ ML-DSA-87）か 3 つすべての署名を必須にする | 旧い ID も使い続けられる。移行声明でピンを付け替える |
| 新しい暗号化鍵 | ML-KEM-768 | **ML-KEM-1024**（`--kem-algo` を省いたとき） | 旧い 768 の鍵もそのまま使える |
| KeyBundle | v1（ML-DSA-65） | v2（複合 ID、3 つの署名） | 旧版は v2 を読めない。ピンの値も変わる |
| ファイル署名 | NKCS v2（ML-DSA） | NKCS v3（3 つの署名） | 旧版は v3 を検証できない。v1/v2 の作成・検証は残る |
| P2P の鍵交換 | v3: P-256 + ML-KEM-768 | **v4: P-384 + ML-KEM-1024**（RFC 10024 の `SecP384r1MLKEM1024` と同じ構成） | 自動で選ぶ。相手が旧版なら v3 |
| P2P の認証 | ML-DSA-65 | `--tri-id` で複合 ID（Ed25519 ‖ ML-DSA-87） | 複合 ID は v4 でだけ運べる |
| P2P の ticket | version 1 | 複合 ID を持つサーバは version 2 | 旧版は v2 の ticket で止まる（ピンなしでは接続しない） |
| ペアリング | ML-DSA-65 / KeyBundle v1 | `--tri-id` で複合 ID / KeyBundle v2 | 複合 ID でのペアリングは v4 が必要 |
| PQFS（受信箱経由の一回送信） | 受信者の束 v1（ML-DSA-65）、X-Wing（ML-KEM-768）の鍵 | 束 v2（複合 ID、3 つの署名）、prekey は 2 つの署名。複合 ID で新しく作る保存場所は **X25519 + ML-KEM-1024** の鍵（束 v2 の suite `0x02`、封筒 NKO1 version 2） | 旧版は v2 の束を読めない。ML-KEM-1024 の束は、この変更より前の v2 対応版でも読めない。受信箱サーバの更新は不要 |
| MLS グループチャット | suite `0xF101`: X25519 + ML-KEM-768、AES-128-GCM、Ed25519 ‖ ML-DSA-65 | **suite `0xF103`**: X25519 + ML-KEM-1024、AES-256-GCM、Ed25519 ‖ ML-DSA-87（新しく作る保存場所） | スイートの違う保存場所同士は同じグループに入れない。既存の保存場所は `0xF101` のまま |
| MLS などの保存場所の at-rest 鍵 | X25519 + ML-KEM-768（`at-rest.key` v1） | **X25519 + ML-KEM-1024**（v2）。DB を開いたときに自動で移る | 移った後の鍵ファイルは旧版で読めない |
| `--mode ecc` | 警告だけ | 暗号化・署名は**既定で拒否**（`--allow-classical-only` で許可） | 既存の ECC ファイルの復号・検証は従来どおり |

**旧い形式は読み取り専用で残る**: NKKB v1、NKCS v1/v2、P2P の v3 ALPN、NKB v1 は、これまでどおり読み・検証できる。
新しく作る側だけを新しい形式に移す。

---

## 1. 進め方（推奨の順序）

1. **全員のバイナリを更新する**（このリリース以降）。新旧が混ざっている間も、P2P は自動で v3 に戻るので止まらない。
2. **鍵交換を先に固める**（記録された暗号文が後で解かれる攻撃 = HNDL は、今の暗号文に効くため）。
   - 新しい暗号化鍵を ML-KEM-1024 で作り、KeyBundle を出し直す（§3）。
   - P2P は、双方が更新されれば自動で v4（ML-KEM-1024）になる（§6）。
3. **複合 ID を作り、相手のピンを付け替える**（§2・§4）。
4. **各機能で複合 ID を使い始める**: ファイル署名（§5）、P2P の認証（§6）、ペアリング（§7）、PQFS（§8）。
5. **全員が移ったら旧い経路を閉じる**: P2P は両側で `--no-legacy-handshake`（§6）。

---

## 2. 複合 ID を作る

```bash
nkct --keyring-cmd gen-my-key --key-algo tri-id --keybundle-handle alice
nkct --keyring-cmd list-my-keys        # "composite identity alice: <指紋>" を確認
```

- 3 つの秘密鍵は keyring（`<key-dir>/keyring.db`）の中にだけあり、鍵ファイルは書き出さない。
- この指紋が、以後 KeyBundle v2・NKCS v3・P2P（ticket v2）・PQFS（束 v2）でピンされる値になる。
- 旧い ML-DSA-65 の ID は同じ handle に残してよい（移行声明の署名と、旧い相手との P2P に使う）。

## 3. 暗号化鍵を ML-KEM-1024 にする

```bash
nkct --keyring-cmd gen-my-key --key-algo ML-KEM-1024 --keybundle-handle alice   # keyring に作る場合
nkct --mode pqc --gen-enc-key --key-dir keys                                    # 鍵ファイルで作る場合（既定が 1024）
```

- KeyBundle を作ると、keyring の中で**最も強い ML-KEM 鍵**が束に入る（`--kem-algo` で明示もできる）。
- 送信者は束の鍵の長さから方式を決めるので、送信側の設定変更は要らない。
- 旧い鍵で暗号化された既存のファイルは、旧い鍵でそのまま復号できる。長期保管のファイルを新しい鍵へ移すなら、
  [KEY_ROTATION_GUIDE.md](./KEY_ROTATION_GUIDE.md) の手順で暗号化し直す。

## 4. KeyBundle v2 を配り、ピンを付け替えてもらう

```bash
# 自分: v2 の束と、旧い ID から新しい ID への移行声明を作る
nkct --mode pqc --gen-keybundle --keybundle-version 2 --keybundle-handle alice --keybundle-output alice-v2.nkkb
nkct --keyring-cmd migrate-id --keybundle-handle alice --migration-statement alice.nkmi

# 相手（すでに alice の v1 の指紋をピンしている）: 声明と v2 の束で付け替える
nkct --keyring-cmd accept-migration --keybundle-handle alice \
    --migration-statement alice.nkmi --recipient-keybundle alice-v2.nkkb
```

- 移行声明は、相手の keyring に**今ピンされている旧い指紋**に対して検証される。指紋を電話で照合し直さなくてよい。
- まだピンしていない相手には、v2 の束と新しい指紋を out-of-band で渡す（`--keyring-cmd add`）。
- 付け替えは一度だけ通る（同じ声明を流し直しても拒否される）。

## 5. ファイル署名を NKCS v3 にする

```bash
nkct --sign --sig-version 3 --keybundle-handle alice --signature doc.sig doc.txt
nkct --verify --signature doc.sig --signer-fingerprint <alice の複合指紋> doc.txt
nkct --verify --signature doc.sig --signer alice doc.txt            # keyring の連絡先で
```

- 3 つの署名すべてが通らないと検証は成功しない。署名ファイルは約 15 KB。
- 検証では信頼する署名者の指定が必須（署名ファイルに入っている鍵と一致するだけでは何も証明しない）。
- v1 の指紋で登録した連絡先を `--signer` に指定すると、付け替え（§4）を案内して止まる。

## 6. P2P（chat・ファイル転送・shell・forward・scp）

### 鍵交換（自動）
双方が更新されていれば、何もしなくても v4（P-384 + ML-KEM-1024）でつながる。
接続時に `[nkct] handshake v4 (…)` と表示される。旧版の相手とは `v3 (legacy peer)` になる。

### 認証を複合 ID にする（`--tri-id`）
```bash
# サーバ: 相手の複合 ID の指紋に権限を与えて、複合 ID で待ち受ける
nkct --keyring-cmd authorize --recipient-fingerprint <相手の複合指紋> --pairing-grant shell
nkct --mode pqc --serve-shell --tri-id        # → version 2 の ticket を表示

# クライアント
nkct --mode pqc --connect <ticket> --tri-id
```

- v2 の束で登録した相手（§4 で付け替えた相手を含む）は、`--keybundle-handle` で `authorize` / `revoke` できる。
  同じ相手が旧い ML-DSA の ID でも接続するなら、その指紋への権限は別に管理する。
- ML-DSA の ID と複合 ID の両方を持つサーバは、相手がピンした方で応答する。配布済みの v1 の ticket もそのまま使える。
- v2 の ticket を持つクライアントは、サーバが v3 しか話さないとき、または ML-DSA の ID を出してきたときに接続を拒否する。

### 旧い経路を閉じる
全員が更新したら、両側で `--no-legacy-handshake` を付ける。サーバは v3 の相手を拒否し、クライアントは v3 を提示しない。
v4 か v3 かは iroh の TLS（Ed25519 のノード鍵で認証）の中で選ばれるので、能動的な攻撃者が v3 に戻させる余地を
これで塞げる（v3 も ML-KEM-768 と ML-DSA で守られているので、戻されても致命的ではない）。

## 7. ペアリング

```bash
nkct --serve-pairing --mode pqc --tri-id --pairing-grant all --key-dir server
printf '%s' "$OTP" | nkct --copy-bundle --mode pqc --connect <ticket> --token - \
    --tri-id --keybundle-handle bob --key-dir client
```

- 双方が複合 ID で認証し（v4、`nkct/pairing/2`）、クライアントは複合 ID の v2 の束を送る。サーバは、接続時に認証した
  ID と束の持ち主が一致することを確かめて、複合 ID の指紋で登録する。
- クライアント側は、複合 ID と暗号化鍵が同じ `--keybundle-handle` に入っている必要がある。
- サーバが旧版なら `--tri-id` を付けずに、旧い ML-DSA の ID でペアリングする。

## 8. PQFS（受信箱経由の一回送信）

```bash
# 新しい保存場所で始める（受信箱のアドレス = 保存場所の隣の node.key も新しくなる）
nkct --prekey-cmd init-identity --tri-id --keybundle-handle alice \
    --prekey-storage <新しい保存場所>/prekeys.db --inbox-url <受信箱の ticket> --prekey-output alice-recipient.nkb
```

- 受信者の束は version 2（3 つの署名）。表示される指紋（複合指紋）を送信者に渡し、送信者は `seal` でそれをピンする。
- 複合 ID で作った新しい保存場所は、固定鍵も prekey も **X25519 + ML-KEM-1024** になる（束 v2 の suite `0x02`。
  封筒は NKO1 version 2）。ML-DSA の ID の保存場所と、この変更より前に作った保存場所は X-Wing（ML-KEM-768）のまま。
  保存場所の鍵の強さは作ったときに決まり、途中では変えられない（固定鍵を替えると、配った束と届いている封筒が開けなくなる）。
  上げるには、新しい保存場所で作り直して束を配り直す（指紋は ID のものなので変わらない）。
- prekey は 1 つずつ Ed25519 ‖ ML-DSA-87 で署名される（ML-KEM-1024 で約 6.3 KB。受信箱サーバの更新は不要）。
- **既存の ML-DSA の保存場所は切り替えられない**。受信箱は prekey を先入れ先出しで渡すので、旧い署名の prekey が
  残っていると v2 の束を持つ送信者が拒否してしまう。保存場所は ID の種類を記録しており、混ぜると拒否する。
- `publish` / `maintain` にも同じ `--tri-id` と `--prekey-storage` を付ける（省略すると既定の保存場所
  `~/.local/share/nkct/prekeys.db` が使われる）。

## 8.5 MLS グループチャット

新しく作る MLS の保存場所（`--mls-storage`、既定 `~/.local/share/nkct/groups.db`）は suite `0xF103` を使う
（X25519 + ML-KEM-1024、HKDF-SHA256 + AES-256-GCM、Ed25519 ‖ ML-DSA-87）。保存場所は作ったときのスイートを記録し、
**それより前からある保存場所は `0xF101` のまま**動き続ける。既存のグループも、これまでどおり使える。

- MLS はグループのスイートを途中で変えられない。1 つの保存場所は 1 つのスイートしか持たない。
- **スイートの違う保存場所同士は、同じグループに入れない**。KeyPackage や Welcome のスイートが違うと、
  `KeyPackage is for MLS cipher suite 0xf101, this storage uses 0xf103` のように理由を示して拒否する。
- `0xF103` へ移るには、メンバー全員が新しい保存場所を作り（`--mls-storage` に新しいパスを渡す）、グループを作り直す。
  旧い保存場所は、旧いグループの履歴を読むために残しておける。
- KDF を SHA-256 のままにしているのは、グループ ID（32 バイト）の長さを変えないため。鍵の材料は 256 ビットあり、
  AEAD の鍵を AES-256 に広げたのがこのスイートでの変更点。

**メンバーの P2P の ID を複合 ID にする**（`--mls-cmd ... --tri-id --keybundle-handle <handle>`）:

- MLS の各メンバーは、自分の MLS の鍵と P2P の ID が同じ持ち主だと示す署名（binding）を credential に持つ。
  `--tri-id` を付けると、P2P の ID が ML-DSA-65 の鍵ではなく keyring の複合 ID になる（credential `NKC2`、
  署名は Ed25519 ‖ ML-DSA-87）。`--signing-privkey` は読まない。
- `project-policy` が出す指紋は複合 ID の指紋になる。これは `--tri-id` で接続してくる相手が v4 ハンドシェイクで示す指紋と
  同じなので、MLS のメンバー一覧をそのままシェル・転送の許可に使える。格子だけが破れた場合も、グループへの追加・
  binding・接続時の認証のすべてが Ed25519 で守られる。
- credential はグループに入ったときのものが使われ続ける。**既存のグループで切り替えるには、そのメンバーを一度外して
  `--tri-id` で入れ直す**（KeyPackage を `--tri-id` で作り直す）。
- `NKC2` のメンバーがいるグループには、この変更より前の nkct は参加できない（binding を読めずに拒否する）。
  `NKCB`（ML-DSA-65）のメンバーとは同じグループに混在できる。
- binding に SLH-DSA は入れない。接続時の認証（v4 ハンドシェイク）にも入れていないので、binding だけ固めても
  格子と楕円曲線の両方が破れた場合に守れる範囲が増えないため（[設計メモ](../design/PQ_DIVERSITY_DESIGN.md) §8-4）。

## 8.6 保存場所の at-rest 鍵（自動）

MLS の保存場所・受信箱サーバの DB・prekey の保存場所は、DB の鍵（DEK）を `at-rest.key` の鍵で包んで守っている。
この包みを ML-KEM-768 から **ML-KEM-1024** に上げた。**操作は要らない**: DB を開いたときに

1. `at-rest.key` を v2 にする（新しい ML-KEM-1024 の鍵を作り、旧い 768 の鍵も同じファイルに残す）。
2. その DB の `.kek` を、同じ DEK のまま 1024 で包み直す。DB 本体は再暗号化しない。

`at-rest.key` を複数の DB で共有している場合（既定の配置）、まだ開いていない DB は旧い 768 の鍵で開き、開いたときに移る。

- **移った後の `at-rest.key` は、この変更より前の nkct では読めない**（`unsupported version 0x2`）。古いバイナリに戻す
  予定があるなら、移行前に `at-rest.key` と `.kek` をバックアップしておく。
- バックアップの単位はこれまでどおり（`at-rest.key` + `<db>.kek` + DB 本体 + パスフレーズ）。

## 9. `--mode ecc` を使っていた場合

`--mode ecc` での暗号化と署名は既定で拒否される（P-256 だけで、耐量子の層がないため）。
`--mode hybrid`（P-256 + ML-KEM）または `--mode pqc` に移る。既存の ECC ファイルの復号・検証はそのまま。
どうしても ECC だけの出力が必要な相手がいる場合に限り `--allow-classical-only` を付ける。

## 10. 実験: HQC（`--mode multi`）

`--features experimental-hqc` でビルドしたバイナリでは、P-256 + ML-KEM + HQC-192 でファイルを暗号化できる
（どれか 1 つが破られずに残れば中身は守られる）。FIPS 207 の確定時に形式が変わるので、長期保管のファイルは
hybrid でも暗号化しておくこと。手順は [USAGE.md §1.2](../../USAGE.md)。

---

## 付録: 署名の組み合わせと、守れる範囲

| 用途 | 署名 | 楕円曲線が破られた | 格子が破られた | 楕円曲線と格子の両方 |
|---|---|---|---|---|
| KeyBundle v2・NKCS v3・PQFS の束 v2 | Ed25519 ‖ ML-DSA-87 ‖ SLH-DSA | 守れる | 守れる | 守れる（SLH-DSA が残る） |
| P2P の認証・PQFS の prekey | Ed25519 ‖ ML-DSA-87 | 守れる | 守れる | 守れない（ハンドシェイクの外の配布物から信頼をやり直す） |
| 鍵交換（P2P v4・hybrid ファイル） | P-384 / P-256 + ML-KEM-1024 | 守れる | 守れる | 守れない（`--mode multi` の HQC はここも守る） |

理由と脅威の場合分けは [設計メモ](../design/PQ_DIVERSITY_DESIGN.md) の §0.2・§4.2 を参照。
