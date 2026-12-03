# USAGE — ユースケース別クックブック

やりたいこと別に「こう打てばできる」をまとめた実用ガイド。設計背景は各 DESIGN ドキュメント（[docs/design/](./docs/design/)）、
機能一覧・性能・アーキテクチャは [README](./README.md) を参照。ここはコマンドだけ。

- コマンドは `nkct`（ビルド後は `target/release/nkct`）。
- `--mode` は `pqc`（ML-KEM/ML-DSA、既定推奨）/ `ecc`（P-256）/ `hybrid`（暗号化は PQC＋古典の二重、署名は ML-DSA のみ）。
  - **`ecc` は楕円曲線だけで守る唯一のモード**で、新しく暗号化・署名・鍵生成・KeyBundle 発行をすると
    警告が出る。楕円曲線が破られると（量子計算機でも古典的なアルゴリズムでも）、今記録された暗号文は
    後から読め、署名は偽造できる。新規の出力には `hybrid`（暗号化）か `pqc` / `hybrid`（署名）を使う。
    `ecc` での新規出力は将来の非推奨化を予定している。既存の ECC ファイルの復号・検証は今後も警告なしで使える。
- 秘密鍵のパスフレーズは既定で対話入力。自動化は `NK_PASSPHRASE` 環境変数（警告が出る）。
- `--key-dir <dir>` は鍵を**規約ファイル名**（`private_sign_pqc.key` / `public_enc_pqc.key` 等）で
  自動的に探す。`/` や `./` を含む明示パスを渡した場合はそのまま使う。
- ここでの例は `--mode pqc` を基準にする。ecc / hybrid はファイル名とフラグが少し変わる（各節で明記）。

> **指紋（64-hex）は 1 個だけ。** この後ずっと出てくる 64 桁の 16 進は、すべて同じ値
> **`SHA3-256(あなたの ML-DSA-65 署名公開鍵)`** です。`--fingerprint` が表示する値、
> `--gen-keybundle` が印字する値、`--recipient-fingerprint` で pin する値、P2P で相手を pin
> する値 ── **全部同一**。これが identity そのもの。電話で 1 回照合すれば、以降はその値を
> 使い回します（別々の値を管理する必要はありません）。
> 例外は §1.1 の KeyBundle v2 で、こちらは 3 鍵の複合 ID の指紋（別の値）を pin する。

---

## 0. 下準備 — 鍵ペアの生成

すべてのユースケースの前提。1 回だけ。

```bash
# 署名鍵ペア（ML-DSA-65）— 署名 / P2P 認証 / KeyBundle の identity に使う
nkct --mode pqc --gen-sign-key --key-dir keys
#   → keys/private_sign_pqc.key , keys/public_sign_pqc.key

# 暗号化鍵ペア（既定 ML-KEM-1024）— 暗号化の受信者鍵に使う
nkct --mode pqc --gen-enc-key --key-dir keys
#   → keys/private_enc_pqc.key , keys/public_enc_pqc.key
```

- ecc: `--mode ecc`（`*_sign_ecc.key` / `*_enc_ecc.key`）。**暗号化と署名は既定で拒否する**（P-256 だけで、
  耐量子の層がない）。復号と検証はそのまま。ECC だけの出力がどうしても必要なら `--allow-classical-only` を付ける。
- hybrid: `--mode hybrid --gen-enc-key` で ML-KEM と P-256 の 2 対（`public_enc_hybrid_mlkem.key`
  / `public_enc_hybrid_ecdh.key` と各 private）。署名 identity は常に ML-DSA-65。
- TPM 封印: どの生成にも `--use-tpm` を足す。

### 0.1 鍵ファイルを一切作らない（GPG 風・keyring 直生成）

鍵リング運用（§2.1/§3.1）にするなら、最初から `gen-my-key` で **keyring.db の中に**生成できる
（秘密鍵は暗号化 PKCS#8 のまま DB に入り、ファイルとしては一度もディスクに書かれない）:

```bash
nkct --keyring-cmd gen-my-key --key-algo ML-DSA-65 --key-dir keys   # 署名 identity
nkct --keyring-cmd gen-my-key --key-algo ML-KEM-1024 --key-dir keys  # 暗号化鍵
# hybrid にするなら P-256 も（enc/sign 両用のため役割を指定）
nkct --keyring-cmd gen-my-key --key-algo P-256 --key-role enc --key-dir keys
```

- パスフレーズは必須（keyring は暗号化秘密鍵しか持たない）。取り込み(import-my-key)と
  同一の検証（OID 分類・公開鍵再導出束縛・ML-KEM 自己テスト）を通ってから格納される。
- 既に鍵を持つスロットへの再生成は拒否（`remove-my-key` してから）。
- 公開鍵の配布は §1 の `--gen-keybundle`（keyring 直読）で。以後 encrypt / decrypt /
  sign / KeyBundle 生成まで鍵ファイル不要。TPM 封印鍵は対象外（ファイル運用のみ）。

**指紋の確認**（相手を pin するとき out-of-band で照合する 64 hex）:
```bash
nkct --mode pqc --fingerprint --signing-pubkey keys/public_sign_pqc.key
#   → Fingerprint: <64-hex>
```

---

## 1. 暗号化 — ファイルを相手に送る

受信者の**署名付き KeyBundle** に暗号化する（生の公開鍵の直接指定は廃止）。

### 受信者側（1 回だけ、鍵を配る）
```bash
nkct --mode pqc --gen-keybundle --key-dir keys \
    --signing-privkey keys/private_sign_pqc.key \
    --keybundle-handle alice \
    --keybundle-output alice.nkkb
#   → "…fingerprint: <64-hex>" を表示
```
これは新しい鍵を作らない。**§0 で作った暗号化公開鍵**（`public_enc_pqc.key`）を `--key-dir` から
規約名で拾い、あなたの ML-DSA identity（`--signing-privkey`）で**署名して束ねる**だけ（だから
gen-keybundle に暗号鍵を明示的に渡さなくてよい）。出力 `alice.nkkb` と、表示された**指紋を
out-of-band（電話等）で送信者へ**渡す。指紋は §0 の `--fingerprint` と同じ値。

- **hybrid の場合**: `--mode hybrid` で発行すると、束に **ML-KEM と P-256 の両方**が入る
  （送信者側の「hybrid→両方」と対応）。identity は常に ML-DSA-65。
- `--keybundle-expiry-secs <N>` で有効期限（現在から N 秒）を付与できる。
- **鍵リング直読（GPG 風）**: 鍵を §2.1/§3.1 の手順で keyring に取り込み済みなら、
  `--signing-privkey` を省略できる — identity も暗号化公開鍵も `keyring.db` の
  my-identities から解決される（identity スロットは `--keybundle-handle` が自分の鍵を
  持てばそれ、なければ取り込み既定の `me`）。束ねる**全スロットを 1 つのパスフレーズで
  unlock して秘密鍵との束縛を検証してから**署名するため、DB 内のレコードを差し替えても
  偽の公開鍵は束に入らない（鍵ファイル方式にはこの検証はない）。`--copy-bundle`
  （§7 ペアリング）も同様に省略可。

### 1.1 KeyBundle v2（3 鍵の複合 ID）と、v1 からの移行

v2 の束は ML-DSA-65 ではなく、keyring の **3 鍵の複合 ID**（Ed25519 + ML-DSA-87 +
SLH-DSA-SHA2-128s）が持ち主になる。署名は 3 つすべてが通らないと受け付けない。
複合 ID は keyring の中にしかないので、`--signing-privkey` は使えない。

```bash
# 持ち主側: 複合 ID を作り（1 回だけ）、v2 の束を出す
nkct --keyring-cmd gen-my-key --key-algo tri-id --keybundle-handle alice
nkct --mode pqc --gen-keybundle --keybundle-version 2 \
    --keybundle-handle alice --keybundle-output alice-v2.nkkb
#   → 複合 ID の指紋（v1 とは別の 64-hex）を表示
```

受け取る側は v1 と同じ手順（`--keyring-cmd add` / `--recipient-keybundle` +
`--recipient-fingerprint`）で使える。どちらの版かは pin で決まり、v1 の指紋で v2 の束を
通す（またはその逆）ことはできない。

**すでに v1 の指紋を pin している相手には、移行声明で pin を付け替えてもらう**。指紋を
電話で照合し直さなくてよい。旧い ML-DSA-65 の鍵が新しい複合 ID を保証し、複合 ID も
連署する。

```bash
# 持ち主側: 同じ handle に旧 ML-DSA-65 と複合 ID の両方が要る（パスフレーズは共通）
nkct --keyring-cmd migrate-id --keybundle-handle alice --migration-statement alice.nkmi
#   → alice.nkmi と alice-v2.nkkb を相手に送る

# 相手側: keyring に pin 済みの alice を、声明と v2 の束で付け替える
nkct --keyring-cmd accept-migration --keybundle-handle alice \
    --migration-statement alice.nkmi --recipient-keybundle alice-v2.nkkb
```

- 声明は keyring に**今** pin されている指紋に対して検証する。声明と束は改ざんされて
  いない限り、どの経路で届いてもよい。
- 付け替えは一度だけ通る。同じ声明をもう一度流しても、pin がもう旧い指紋ではないので拒否される。
- `authorize` で与えた権限は旧い指紋に付いたままで、付け替えでは動かない。付け替えた相手に
  `--keybundle-handle` で `authorize` / `revoke` すると、複合 ID の指紋が対象になる（相手が `--tri-id` で
  v4 接続するとき用。§5.0）。旧い ML-DSA の指紋への権限は別なので、要らなければ
  `--recipient-fingerprint` で `revoke` する。

### 送信者側（暗号化）
```bash
nkct --mode pqc --encrypt \
    --recipient-keybundle alice.nkkb \
    --recipient-fingerprint <64-hex> \
    --output-file secret.enc \
    plain.txt
#   <64-hex> は受信者から out-of-band（電話等）で受け取った指紋（= 受信者 identity）
```
- 指紋 pin（`--recipient-fingerprint`）は**必須**。bundle 検証（指紋一致→self_sig→keybind）に
  通ってから暗号化する＝経路での鍵すり替え（MITM）を防ぐ。
- keyring に貯めた相手なら `--recipient <handle>`（例 `--recipient alice`）で、束・指紋を
  keyring から引ける（§7 参照）。`--recipient-keybundle`/`--recipient-fingerprint` は不要。
- `--mode` が束から使う鍵を選ぶ: pqc→ML-KEM / ecc→P-256 / hybrid→両方。
- ML-KEM のパラメータセット（512 / 768 / 1024）は束の鍵から決まる。`--kem-algo` は指定不要で、指定しても束の鍵が優先される。
- 期限切れの鍵は暗号化入口で拒否される。
- AEAD 切替: `--aead-algo AES-256-GCM`（既定）/ `ChaCha20-Poly1305`。

### 1.2 実験: `--mode multi`（P-256 + ML-KEM + HQC-192）

格子暗号（ML-KEM）が将来破られても、ファイルの中身が守られるようにするモード。
P-256・ML-KEM・HQC-192（符号ベース）の 3 つで鍵を共有し、**どれか 1 つでも破られずに
残れば**復号できない（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) §3.3）。

> **実験機能。互換性は約束しない。** HQC の標準（FIPS 207）はまだ確定していない。
> 確定したら、鍵ファイルもこのモードの暗号文も作り直しになる。長期保管するファイルは、
> 今までどおり hybrid でも暗号化しておくこと。

`--features experimental-hqc` を付けてビルドしたバイナリでだけ使える。

```bash
# 受信者側: 3 種類の暗号化鍵を作り（multi 専用のファイル名なので hybrid の鍵とは別）、
# 3 つを束ねた KeyBundle を出す
nkct --mode multi --gen-enc-key --key-dir keys
#   → keys/{public,private}_enc_multi_{ecdh,mlkem,hqc}.key
nkct --mode multi --gen-keybundle --key-dir keys \
    --signing-privkey keys/private_sign_pqc.key \
    --keybundle-handle alice --keybundle-output alice.nkkb

# 送信者側
nkct --mode multi --encrypt --recipient-keybundle alice.nkkb \
    --recipient-fingerprint <64-hex> --output-file secret.enc plain.txt

# 受信者側（鍵は --key-dir の multi 鍵が既定）
nkct --mode multi --decrypt --key-dir keys --output-file plain.txt secret.enc
```

- HQC の鍵はまだ keyring に入らない。束は `--signing-privkey` を付けて鍵ファイルから作る。
  ペアリング（`--copy-bundle`）も multi の束はまだ運ばない。
- multi の束は hybrid の送信者にもそのまま使える（ML-KEM と P-256 の鍵を使い、HQC の鍵は
  読み飛ばす）。これは以前のリリースの nkct でも同じ。
- 鍵ファイルの OID は `hqc-kem` crate の仮の値（`2.16.840.1.101.3.4.4.5`）で、正式な OID ではない。
- **P2P でも HQC を使う**: このビルド同士の P2P 接続は、鍵交換に HQC-192 を加えた v4+HQC（P-384 + ML-KEM-1024 +
  HQC-192、ALPN `nkct/shell/3+hqc1` など）で自動的につながる。接続時に `handshake v4+HQC (experimental)` と表示される。
  相手がこの機能なしのビルドなら v4 に戻る。HQC の形式が変わったら ALPN の `+hqc1` を上げるので、形式の違うビルド
  同士が誤ってつながることはない。1 接続あたり往復で約 13.5 KB 増える。

---

## 2. 復号 — 受け取ったファイルを開く

自分の**秘密鍵**で開く（KeyBundle は不要。使った AEAD はヘッダから自動認識）。

```bash
# pqc / ecc
nkct --mode pqc --decrypt \
    --user-privkey keys/private_enc_pqc.key \
    --output-file plain.out \
    secret.enc
```
hybrid は 2 つの秘密鍵を渡す:
```bash
nkct --mode hybrid --decrypt \
    --user-mlkem-privkey keys/private_enc_hybrid_mlkem.key \
    --user-ecdh-privkey  keys/private_enc_hybrid_ecdh.key \
    --output-file plain.out \
    secret.enc
```

### 2.1 鍵リングで鍵ファイル指定を省略する（GPG 風）

秘密鍵を一度 `keyring.db` に取り込めば（暗号化 PKCS#8 のまま格納・平文は書かれない）、
以後の復号は鍵ファイル指定なしで動く。暗号文ヘッダからアルゴリズムを読み、
鍵リングの該当スロットを自動で使う:

```bash
# 一度だけ: 取り込み（パスフレーズで検証してから格納。役割/アルゴは自動判定）
nkct --keyring-cmd import-my-key --user-privkey keys/private_enc_pqc.key
# 取り込み後に元ファイルを消すなら --shred-original を付ける

# 以後: 鍵指定なしで復号（hybrid も同様 — 2 スロットとも取り込んでおけば自動で両方使う）
nkct --mode pqc --decrypt --output-file plain.out secret.enc

# 一覧・削除
nkct --keyring-cmd list-my-keys
nkct --keyring-cmd remove-my-key --key-role enc --key-algo ML-KEM-768
```

- P-256 鍵は enc/sign 両用のため取り込み時に `--key-role enc|sign` が必要。
- 使うたびに秘密鍵から公開鍵を導出し直して DB のレコードと照合する
  （レコードが差し替えられていれば復号前に失敗する）。
- 平文（パスフレーズなし）の秘密鍵は取り込み拒否。

---

## 3. 署名 — ファイルの作成者を証明する

自分の**署名秘密鍵**で切り離し署名（detached）を作る。

```bash
nkct --mode pqc --sign \
    --signing-privkey keys/private_sign_pqc.key \
    --signature doc.sig \
    doc.txt
#   → doc.sig（署名ファイル）
```
- ダイジェストは `--digest-algo`（既定 `SHA3-512`）で変更可。検証側は指定不要（署名から自動認識）。
- **`--mode hybrid` の署名は ML-DSA だけ**で、`--mode pqc` と同じ署名になる（P-256 ECDSA との二重署名ではない）。
  `hybrid` が二重になるのは暗号化（P-256 ECDH ＋ ML-KEM）の側だけ。`--mode ecc` の署名は P-256 ECDSA だけで、`--allow-classical-only` を付けないと拒否される。

### 3.1 鍵リングで鍵ファイル指定を省略する（GPG 風）

§2.1 と同じ仕組みが署名にも効く。署名鍵を一度取り込めば、以後は
`--signing-privkey` なしで署名できる（スロットはモードから決まる:
pqc/hybrid → `--dsa-algo` の ML-DSA 鍵、ecc → P-256 鍵）:

```bash
# 一度だけ: 取り込み（ML-DSA は役割自動判定。P-256 は --key-role sign が必要）
nkct --keyring-cmd import-my-key --user-privkey keys/private_sign_pqc.key

# 以後: 鍵指定なしで署名
nkct --mode pqc --sign --signature doc.sig doc.txt
```

### 3.2 3 鍵の複合 ID で署名する（NKCS v3）

`--sig-version 3` を付けると、keyring の複合 ID（§1.1 の `gen-my-key --key-algo tri-id`）で署名する。
Ed25519・ML-DSA-87・SLH-DSA の 3 つで署名し、検証では **3 つすべてが通らないと受け付けない**。
どれか 1 つの方式が破られても、署名は偽造できない。`--mode` は要らない。

```bash
nkct --sign --sig-version 3 --keybundle-handle alice --signature doc.sig doc.txt
#   → 署名者の複合 ID の指紋を表示（v2 の束を出したときと同じ値）
```

- 署名ファイルは約 15 KB（v2 は約 3.3 KB）。ほとんどが SLH-DSA の署名である。
- ファイルは一度だけ読んで SHA3-512 を取る（v2 はファイル全体をメモリに載せていた）。
- 署名ファイルには署名者の公開鍵が入っているので、検証側は鍵ファイルを持たなくてよい。
  その代わり、検証では**信頼する署名者を必ず指定する**（§4）。

---

## 4. 検証 — 署名が本物か確かめる

署名者の**公開鍵**で検証する。

```bash
# (推奨) まず署名者公開鍵の指紋を out-of-band 値と照合しておく
nkct --mode pqc --fingerprint --signing-pubkey signer_pub.key

nkct --mode pqc --verify \
    --signing-pubkey signer_pub.key \
    --signature doc.sig \
    doc.txt
#   → 成功時に verified、失敗時は非ゼロ終了
```
- 検証は raw `--signing-pubkey` を直接受け取る（署名鍵は自己認証的なので KeyBundle 化しない）。
  その鍵が本物かは**指紋の out-of-band 確認**で担保する。

**v3 の署名（§3.2）** は、署名ファイルから自動で判別する。信頼する署名者を、複合 ID の指紋か
keyring の連絡先で指定する。どちらもなければ検証しない（署名ファイルに入っている鍵と
一致するだけでは、誰の署名かを何も証明しないため）。

```bash
nkct --verify --signature doc.sig --signer-fingerprint <64-hex> doc.txt
nkct --verify --signature doc.sig --signer alice doc.txt     # keyring の連絡先
```

- `--signer` に使えるのは、v2 の束で登録したか、移行声明（§1.1）で付け替えた連絡先だけ。
  v1（ML-DSA）の指紋で登録した連絡先を指定すると、そう案内して止まる。

---

## 5. P2P ssh（踏み台レス PQC シェル）

ポート開放なしで、相互 ML-DSA 認証の上に PTY シェルを張る（iroh トランスポート）。
サーバ・クライアント双方が相手を pin する default-deny。

> **ハンドシェイク v4（P-384 + ML-KEM-1024）**: chat・ファイル転送・shell・forward・scp・ペアリングの P2P 接続は、
> 双方がこのリリース以降なら、鍵交換に P-384 と ML-KEM-1024（CNSA 1.0 / 2.0 の水準）を使う v4 ハンドシェイクで
> つながる（ALPN `nkct/shell/3` など）。相手が古いときは自動で v3（ML-KEM-768、または `--kem-algo`）に戻る。
> 接続時に `[nkct] handshake v4 (…)` / `v3 (legacy peer)` と表示される。
> 古い相手を受け付けない・古い相手に戻らないようにするには、両側で `--no-legacy-handshake` を付ける。
> v4 では、サーバが `--user-privkey` で渡す静的な ML-KEM 鍵はどの強度でもよい（鍵の OID から読む）。
> v4 と v3 のどちらを使うかは iroh の TLS（Ed25519 のノード鍵で認証）の ALPN 選択で決まる。256 ビット楕円曲線が
> 弱まったとする見方（2026-12）を踏まえると、能動的な攻撃者が v3 へ戻させる余地は残る（v3 も ML-KEM-768 と
> ML-DSA で守られる）。両側を更新したら `--no-legacy-handshake` を付けることを勧める。

### 5.0 3 鍵の複合 ID で接続を認証する（`--tri-id`）

`--tri-id` を付けると、P2P の認証に keyring の複合 ID（§1.1 の `gen-my-key --key-algo tri-id`）を使う。
署名は Ed25519 と ML-DSA-87 の 2 つで、**両方が通らないと受け付けない**（SLH-DSA は接続ごとには重いので使わない）。
複合 ID を運べるのは v4 ハンドシェイクだけ。

```bash
# サーバ: 複合 ID で認証し、接続を許す相手は複合 ID の指紋で登録する
nkct --keyring-cmd authorize --recipient-fingerprint <相手の複合 ID の指紋> --pairing-grant all
nkct --mode pqc --serve-shell --tri-id
#   → 表示される ticket は version 2（複合 ID の指紋を pin する）

# クライアント
nkct --mode pqc --connect <ticket> --tri-id
#   → "[nkct] handshake v4" / "authenticated successfully (auth: composite Ed25519+ML-DSA-87)"
```

- **ticket v2**: 複合 ID を持つサーバ（`--tri-id`）は、複合 ID の指紋を pin する version 2 の ticket を出す。
  このリリースより前のクライアントは「Unsupported ticket version: 2」で止まる（pin なしで接続することはない）。
  v2 の ticket を使うクライアントは、サーバが v3 しか話さないとき・ML-DSA の ID を出してきたときに接続を拒否する。
- **ML-DSA の ID と併用できる**: サーバが ML-DSA の ID と複合 ID の両方を持つ場合、相手が pin した方で応答する
  （旧い v1 の ticket の相手には ML-DSA の ID、v2 の ticket の相手には複合 ID）。
- **権限**: keyring の `authorize` / `revoke` は、v2 の束で登録した相手なら `--keybundle-handle` で指定できる
  （複合 ID の指紋が対象になる）。同じ相手が ML-DSA の ID でも接続するなら、その指紋への権限は別に与える。
- ペアリング（`--serve-pairing` / `--copy-bundle`）も `--tri-id` で複合 ID を使える（§7）。

### サーバ（シェルを提供する側）
```bash
nkct --serve-shell --mode pqc \
    --signing-privkey server/private_sign_pqc.key \
    --signing-pubkey  client/public_sign_pqc.key \
    [--shell-policy policy.txt] [--audit-log audit.log]
#   → 接続チケット nkct1… を表示（クライアントへ渡す）
```
- `--signing-pubkey` で**許可するクライアントを 1 つ pin**。複数許可は `--keyring-db <db>`
  （keyring の grants で認可。ペアリングか `--keyring-cmd authorize` で登録）。
- `--shell-policy` の各行（`--signing-pubkey` 単独 pin なら省略可＝pin した相手にフル shell。
  `--keyring-db` 使用時は**必須**＝複数ピアに無 policy のフル shell を出さない）:
  ```
  <クライアント指紋>  user=NAME  cmd-allow="ls,cat,uname"
  ```
  1 行目が指紋（空白区切り）、続く `user=` と `cmd-allow=` は**順不同**・どちらも任意。
  `user=` は昇格ではなくサーバ自身のユーザに限定。`cmd-allow` を付けると許可コマンドのみ
  （不在ならフル shell）。policy に無い指紋は拒否。
- `--audit-log` で接続・コマンドを記録。

### クライアント（シェルに入る側）
```bash
nkct --shell --connect <ticket> --mode pqc \
    --signing-privkey client/private_sign_pqc.key \
    --signing-pubkey  server/public_sign_pqc.key
#   → 対話 PTY。`Server authenticated successfully (auth: ML-DSA-65)` を確認
```
- `--signing-pubkey` で**サーバを pin**（なりすまし防止）。
- 一発コマンド実行は対話の代わりに `--shell-cmd "uname -a"`。

### 5.1 自分の署名鍵を keyring から（GPG 風）

自分の署名鍵を keyring に取り込み済み（§2.1/§3.1）なら、サーバ・クライアントとも
**自分の** `--signing-privkey` を省略できる — P2P identity が keyring の
`sign:<--dsa-algo>` スロットから自動解決される（scp §6・ペアリング §7 も同様）。
keyring や該当スロットが無ければ従来どおり匿名で動く（勝手にエラーにはならない。
匿名で行きたいときは `--allow-unauth` で解決自体をスキップ）。
**相手** を pin する `--signing-pubkey` はこれまでどおり必要。

---

## 6. P2P scp（踏み台レス PQC ファイル転送）

シェルと同じ相互 ML-DSA 認証の上で、fingerprint 単位の read/write ポリシー＋パス confinement
付きファイル転送。ライブ進捗バー付き。

### サーバ（ファイルを置く側）
```bash
nkct --serve-scp --mode pqc \
    --signing-privkey server/private_sign_pqc.key \
    --signing-pubkey  client/public_sign_pqc.key \
    --scp-policy scp.policy
#   → 接続チケット nkct1… を表示
```
- `--scp-policy` の各行:
  ```
  <クライアント指紋>  read="/srv"  write="/srv"
  ```
  そのクライアントが読める/書けるディレクトリを限定（配下にパス confinement）。
- 複数クライアントは `--keyring-db <db>` 併用（keyring の grants で認可）。

### クライアント（送受信する側）
```bash
# アップロード（put）: ローカル → リモート
nkct --scp-put local.tar /srv/local.tar --connect <ticket> --mode pqc \
    --signing-privkey client/private_sign_pqc.key \
    --signing-pubkey  server/public_sign_pqc.key

# ダウンロード（get）: リモート → ローカル
nkct --scp-get /srv/remote.tar local.tar --connect <ticket> --mode pqc \
    --signing-privkey client/private_sign_pqc.key \
    --signing-pubkey  server/public_sign_pqc.key
```
- 引数順: `--scp-put <ローカル> <リモート>` / `--scp-get <リモート> <ローカル>`。
- `--serve-scp` と `--serve-shell` は 1 プロセスでは排他（役割は 1 プロセス 1 つ）。
- **中断再開**: `--scp-get` に `--scp-resume` を付けると、中断した単一ファイルの
  ダウンロードを続きから再開できる（`wget -c` 相当）。中断時に `.<名前>.nkct-partial` が
  残り、再実行で先頭部分のハッシュ照合を経て残りだけ転送する。リモートが変わって
  いれば自動でフル再取得に切り替わる。`-r`（ディレクトリ）は非対応。

---

## 7. ペアリング（KeyBundle 自動登録 = `ssh-copy-id` 相当）

未登録のクライアントを、**ワンタイムトークン**で初回だけ安全に登録する。サーバは接続本人の指紋を
**keyring（redb: `<key-dir>/keyring.db`）の allowlist テーブルに per-service grants 付きで認可**し、
KeyBundle も同じ keyring に保存する。手動での指紋登録・鍵手渡し・平文 allowlist が要らなくなる。

### サーバ（登録を受け付ける側・単発）
```bash
nkct --serve-pairing --mode pqc \
    --signing-privkey server/private_sign_pqc.key \
    --key-dir server \
    --pairing-grant scp        # 付与するサービス（必須。shell|scp|forward|all）
#   → ワンタイムトークン・ticket・server 指紋を印字。1 クライアント登録して終了
```
- **ワンタイムトークンをクライアントへ out-of-band（口頭等）で渡す**（ticket と一緒に）。
- **複合 ID でのペアリング**: サーバ・クライアントの両方に `--tri-id` を付けると、v4 ハンドシェイク
  （`nkct/pairing/2`）で複合 ID どうしが認証し、クライアントは自分の複合 ID の **v2 の束**を送る。
  サーバは、接続時に認証した ID と束の持ち主が一致することを確かめて登録する（複合 ID の指紋で認可）。
  クライアント側は、keyring の複合 ID と暗号化鍵が同じ `--keybundle-handle` に入っている必要がある。
  サーバが旧版（v3 しか話さない）なら `--tri-id` なしで ML-DSA の ID でペアリングする。
- 認可（grants）も KeyBundle 実体も **`<key-dir>/keyring.db`（redb, 0600）** に書かれる。
  `--pairing-grant` は**必須**（least privilege: 既定値はなく、付与するサービスを明示する。
  例 `--pairing-grant scp` なら scp のみ）。
  平文 allowlist（旧 `--peer-allowlist`）は廃止済みで、認可は keyring のみ。
- root では拒否（サーバ user のファイルを書くだけで特権不要）。

### クライアント（自分を登録してもらう側）
```bash
nkct --copy-bundle --mode pqc --connect <ticket> --token - \
    --signing-privkey client/private_sign_pqc.key \
    --keybundle-handle alice --key-dir client
#   → OTP をプロンプトで入力（端末ならエコーなし）。パイプも可:
#      printf '%s' "$OTP" | nkct --copy-bundle ... --token -
#   → "registered alice …" が出れば成功
```
- **`--token` は `-` のみ受け付ける**（OTP をコマンドラインに直接書くとエラー）。
  argv は `/proc/<pid>/cmdline` で同一ホストの任意ローカルユーザーから読めるため、
  OTP を argv に置くと**ペアリングを横取りされる**（OTP が `--copy-bundle` の唯一の
  認可秘密で、ticket は秘密ではない）。パスフレーズ入力で待っている間が特に危険。
- サーバは **ticket に埋まった指紋**で自動的に pin される（`--signing-pubkey` 不要）。
- 鍵を keyring に取り込み済みなら `--signing-privkey` は省略可 — **KeyBundle 構築**
  （§1 の鍵リング直読）と**ハンドシェイク自己認証**（§5.1）の両方が keyring から賄われる。
- クライアントは自身の identity で**自己署名**し、サーバは
  「**handshake 指紋 == 送る KeyBundle の owner 指紋**」を照合してから登録する（接続本人が鍵所持を
  証明した identity だけを登録＝他人の bundle を代理登録できない）。

### 安全性
- **default-deny＋per-service**: 認可は keyring の grants で、`--pairing-grant` で付与した
  サービスだけ。さらに shell/scp の**中身**（コマンド／パス）は `--shell-policy`/`--scp-policy` で
  別途絞る（＝トランスポート認可と capability の二段）。
- サーバ側で `--serve-shell`/`--serve-scp`/`--serve-forward` は **`--keyring-db <db>`** を渡すと
  この keyring の grants を認可に使う（該当 grant が無い peer はサービス接続を拒否）。
- トークンは高エントロピー乱数＋失効（既定 5 分）＋定数時間比較。MITM はクライアントの server-pin
  で防ぐ。

### keyring（受け取った KeyBundle の保管と利用）

ペアリングで受け取った KeyBundle は、`handle → 固定指紋 + 束バイト` として **redb keyring**
（既定 `<key-dir>/keyring.db`、`--keyring-db` で上書き）に貯まる。束は公開データなので **素 redb ＋
0600** で保存（機密ではなく**完全性**を守る）。同じ handle を**別 identity** が乗っ取ることは拒否
される（同一 identity の再登録は冪等）。

```bash
nkct --keyring-cmd list   --key-dir server                  # 一覧（<指紋>  <handle>）
nkct --keyring-cmd add    --key-dir server \                # 手動追加（pin 必須）
    --recipient-keybundle alice.nkkb --recipient-fingerprint <64-hex> --keybundle-handle alice
nkct --keyring-cmd remove --key-dir server --keybundle-handle alice
nkct --keyring-cmd import --key-dir server                  # 旧 received/*.nkkb を移行
# 認可（allowlist テーブル）: handle か --recipient-fingerprint で指定
nkct --keyring-cmd authorize --key-dir server --keybundle-handle alice --pairing-grant shell,scp
nkct --keyring-cmd revoke    --key-dir server --keybundle-handle alice
```

貯めた束は、そのまま**暗号化の宛先**に使える（`--recipient-keybundle` + `--recipient-fingerprint`
を毎回渡す代わりに handle で引く）:

```bash
nkct --encrypt --mode pqc --recipient alice --key-dir server \
    secret.txt --output-file secret.enc
```

- `--recipient <handle>` は keyring から**束と固定指紋の両方**を引く。指紋は登録時（ペアリングの
  OTP+PoP、または `add` の `--recipient-fingerprint`）に確定した**独立アンカー**であって、束から
  導出したものではない（＝循環でない）。
- 旧版は `<key-dir>/received/<handle>.nkkb` にファイル保存していた。`--keyring-cmd import` で
  keyring に取り込める（取り込み後はファイル不要）。

---

## 認証モデル早見（P2P shell / scp 共通）

| 誰が誰を | 手段 |
|---|---|
| サーバ→クライアント | `--signing-pubkey <client_pub>`（1 つ pin）または `--keyring-db <db>`（複数、per-service grants） |
| クライアント→サーバ | `--signing-pubkey <server_pub>`（サーバを pin、なりすまし防止） |
| 認可（何ができるか） | サーバ側 policy を**クライアント指紋**でキーイング（shell=cmd-allow / scp=read・write） |

pin する公開鍵の指紋は `--fingerprint --signing-pubkey <pub>` で確認できる（§0）。

---

## サーバの同時接続制御（環境変数）

サーバは受け入れ枠を**2 つに分けて**管理する。未認証の接続（トランスポート確立 +
ハンドシェイク）と、確立済みセッション（chat / file / shell / forward / scp / pairing）は
別プールで、互いの枠を食わない。未認証のピアが大量に接続して黙り込んでもセッション枠は
奪われず、逆に長時間の shell や大容量転送が続いていても新規ハンドシェイクは止まらない。

| 環境変数 | 既定 | 意味 |
|---|---|---|
| `NKCT_MAX_UNAUTHENTICATED` | 32 | 未認証プール。1 枠あたり最大 `10s`（setup）+ `--handshake-timeout`（既定 15s）で必ず解放される |
| `NKCT_MAX_SESSIONS` | 10 | セッションプール。枠はセッション終了まで保持される（shell や大容量転送では無期限） |
| `NKCT_SESSION_ADMISSION_GRACE_SECS` | 5 | ハンドシェイク成功後、セッション枠が空くのを待つ上限。超えたら「at session capacity」で拒否。`0` = 一切待たず即拒否 |

```bash
# 例: 同時セッションを増やしたい常駐サーバ（systemd unit など）
NKCT_MAX_UNAUTHENTICATED=64 NKCT_MAX_SESSIONS=24 nkct --serve-scp ...
```

未認証プールは常にセッションプールより**大きく**しておく。逆にすると、誰でも消費できる
未認証枠が先に上限に達し、プールを分けた意味が失われる（その設定でも起動はするが警告が出る）。

**限界**: 未認証プールを埋める flood 自体は防げない。スロットリングは NodeId 単位で、
NodeId の生成は無料なので、識別子を回し続ける攻撃者は素通りする。プールを分けたことで
「確立済みセッションを巻き添えにできない」ところまでは封じ込めてあるが、完全な防止には
proof-of-work かオーバーレイ下位でのアドレス単位レート制限が要る（`KNOWN_ISSUES.md` 残余 #7）。

---

## メタデータをさらに絞る運用パターン（自前オーバーレイ）

内容は常に E2EE（PQC）で守られる。残るのは**接続メタデータ**——自分の IP・相手 NodeId・
通信の時刻/量。既定では iroh の n0 公開リレー経由になり、この第三者にメタデータが渡る
（起動時に `[nkct] privacy: …` 警告が出る）。これを**自分の管理下だけに閉じる**運用が
自前オーバーレイ + `--no-relay` の組み合わせ。

**構成**: 自分で運営する暗号ネットワーク（WireGuard 等）を一枚下に敷き、その内側で nkct を
直結させる。

```bash
# 例: WireGuard で拠点間トンネルを張り、その内側(10.0.0.0/24 等)で nkct を --no-relay 直結。
# サーバ側（オーバーレイ内アドレスで待ち受け）
nkct --serve-scp --no-relay --mode pqc \
    --signing-privkey server/private_sign_pqc.key \
    --keyring-db server/keyring.db --scp-policy scp.policy
#   → ticket を out-of-band で渡す（discovery は既定の none のまま）

# クライアント側（オーバーレイ経由で接続）
nkct --scp-get remote/file.enc local/file.enc --no-relay --mode pqc \
    --connect <ticket> --signing-privkey client/private_sign_pqc.key --key-dir client
```

**これで実現できること**
- **第三者観測点の排除**: n0 の公開リレー / discovery を使わない（`--no-relay` + `--discovery none`）。
  「誰が誰と通信したか」を外部インフラに渡さない。
- **実 IP の露出範囲を限定**: nkct から見える相手はオーバーレイ内の仮想 IP。実 IP は
  オーバーレイの参加者＋運営者（＝自分）に閉じる。
- **二重暗号**: オーバーレイ層 ＋ nkct の E2EE。
- 受動的なネットワーク観測から通信グラフを把握しにくくする。

**これは「匿名化」ではない（境界）**
- オーバーレイの入口 IP は自 ISP・経路上・接続先から見える（実 IP を消すのではなく、
  見せる先を替える）。
- 通信相手はあなたを一意に識別できる（P2P 直結の性質）。
- オーバーレイ運営者（自分）はメタデータを見られる（「第三者に渡さない」であって
  「誰にも見えない」ではない）。「自前」が信頼境界の要。
- トラフィック相関や「誰と通信しているか」の秘匿には mixnet 系が必要で、nkct のスコープ外。

**要点**: 自前オーバーレイは *匿名性* ではなく **メタデータの信頼境界を自分の手元に引き戻す**
手段。Tor は TCP のみで iroh（QUIC/UDP）とはそのまま組めないため、UDP を通す WireGuard/
Nebula/Yggdrasil 等が適合する。

---

## 動くデモ

`demos/` に各ユースケースのワンショット・デモ（vhs 収録）がある:
`p2p_shell_demo.sh`（ssh）/ `p2p_scp_demo.sh`（scp）/ `p2p_bundle_demo.sh`（KeyBundle 暗号化配送）。
README の該当 GIF も参照。
