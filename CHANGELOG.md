# Changelog

All notable changes to this project will be documented in this file.

リリース時は `[Unreleased]` を `[X.Y.Z] - YYYY-MM-DD` に書き換える。番号の意味と
手順は [docs/guides/RELEASING.md](./docs/guides/RELEASING.md)。

## [Unreleased]

### Security

- **`curve25519-dalek` を 5.1.0 に上げ、`x25519-dalek` を 2 → 3 にした**（RUSTSEC-2026-0620）。
  5.0.0 の AVX-512 バックエンドには、攻撃者が選んだ点のスカラー倍を誤って計算するバグがあった。
  この repo は手元の Linux ビルドで `target-cpu=native` を使うため、AVX-512 IFMA を持つ CPU（Zen 4/5 など）で
  ビルドすると、このバックエンドが選ばれていた。影響は Ed25519（iroh のノード鍵、MLS の署名）で、
  advisory によると最悪の場合は正しい署名が不正と判定される。配布バイナリは x86-64-v2/v3 に固定しているので対象外。
  `x25519-dalek` 2 が引いていた 4.1.3 は nightly でしか影響しないが、これで lock から消えた。

### Removed

- **OpenSSL バックエンド（`backend-openssl` / `backend-openssl-vendored`）を削除した**。暗号は純 Rust の
  `backend-rustcrypto` だけになり、`openssl` / `openssl-sys` / `openssl-src` への依存も消えた。配布バイナリは以前から
  RustCrypto 版だけなので、配布物の利用者に変化はない。OpenSSL 版で作った鍵・暗号文・署名はそのまま使える:
  OpenSSL 版の出力を `tests/fixtures/openssl_backend/` に固定し、RustCrypto 版が復号・検証・署名できることをテストする
  （それまでの `tests/interop.rs` / `tests/openssl_pqc.rs` の両バックエンド往復テストの代わり）。
  バルク暗号化のスループットは OpenSSL 版より低い（4 GiB・tmpfs で暗号化 約 3.1 → 1.8 GiB/s、復号 約 2.5 → 1.1 GiB/s）。
  `CryptoError::OpenSSL` は `CryptoError::Crypto` に改名した（メッセージは "Cryptographic operation failed: ..."）。

### Added

- **MLS のメンバーの P2P の ID に複合 ID を使えるようにした**（`--mls-cmd ... --tri-id`）。credential の binding が
  keyring の複合 ID（Ed25519 ‖ ML-DSA-87）を束ね（`NKC2`）、`project-policy` は複合 ID の指紋を出す。これで `--tri-id` で
  接続する相手を MLS のメンバー一覧から許可できる。`NKCB`（ML-DSA-65）のメンバーとは混在できるが、`NKC2` のメンバーがいる
  グループにこの変更より前の nkct は参加できない（[移行ガイド §8.5](./docs/guides/PQ_MIGRATION_GUIDE.md)）。
- **PQFS（受信箱経由の一回送信）に ML-KEM-1024 を足した**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 3c）。
  複合 ID（`--tri-id`）で新しく作る保存場所は、固定鍵と prekey が X25519 + ML-KEM-1024 になる（受信者の束 v2 の suite `0x02`、
  封筒 NKO1 version 2）。ML-DSA の ID の保存場所と既存の保存場所は X-Wing（ML-KEM-768）のまま（固定鍵は配った束に結び付いて
  いるので自動では移さない。上げるには新しい保存場所で作り直す。[移行ガイド §8](./docs/guides/PQ_MIGRATION_GUIDE.md)）。
  ML-KEM-1024 の束は、この変更より前の nkct では読めない。

- **保存場所の at-rest 鍵を ML-KEM-1024 にした**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 3b）。
  MLS・受信箱サーバ・prekey の DB の鍵（DEK）を、X25519 + ML-KEM-1024（HKDF-SHA512 / AES-256-GCM）で包む。
  既存の保存場所は **開いたときに自動で移る**: `at-rest.key` を v2 にし（旧い ML-KEM-768 の鍵も残す。鍵ファイルを共有する
  他の DB の旧い `.kek` を開けるように）、その DB の `.kek` を同じ DEK のまま包み直す。DB 本体は再暗号化しない。
  **移った後の `at-rest.key` は、これより前の nkct では読めない**ので、古いバイナリに戻す予定があれば先にバックアップを取る
  （[移行ガイド §8.6](./docs/guides/PQ_MIGRATION_GUIDE.md)）。
- **MLS グループチャットに suite `0xF103` を足し、新しい保存場所の既定にした**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 3a）。
  X25519 + ML-KEM-1024、HKDF-SHA256 + AES-256-GCM、Ed25519 ‖ ML-DSA-87。保存場所は作ったときのスイートを記録し、
  それより前からある保存場所は `0xF101` のまま動く（MLS はグループのスイートを変えられないので、移るには新しい保存場所で
  グループを作り直す。手順は [移行ガイド §8.5](./docs/guides/PQ_MIGRATION_GUIDE.md)）。スイートの違う KeyPackage / Welcome は
  理由を示して拒否する。KDF を SHA-256 のままにしたのは、グループ ID の 32 バイトを変えないため。
- **実験: P2P の鍵交換にも HQC-192 を加えた（v4+HQC）**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 2 の P2P 部分）。
  feature `experimental-hqc` のビルド同士は、P-384 + ML-KEM-1024 + HQC-192 で鍵を共有する（ALPN `nkct/shell/3+hqc1` など。
  どれか 1 つが破られずに残れば、記録された通信は読めない）。機能なしのビルドとは自動で v4 に戻る。
  HQC の暗号文（8,978 B）を受け取るため、フィールドごとに上限を決められる読み取り（`read_vec_max`）を足した。
  FIPS 207 は未確定なので、ワイヤ形式の互換は約束しない（形式が変わったら ALPN の `+hqc1` を上げる）。
- **[耐量子の多様化への移行ガイド](./docs/guides/PQ_MIGRATION_GUIDE.md)**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 7 段目）。
  旧来の ML-DSA-65 の ID と ML-KEM-768 の鍵から、3 鍵の複合 ID と ML-KEM-1024 へ移る手順を、推奨の順序と機能ごと
  （KeyBundle と移行声明、ファイル署名、P2P、ペアリング、PQFS、`--mode ecc`、HQC）にまとめた。
- **PQFS の prekey と受信者の束（NKB）を、3 鍵の複合 ID で署名できるようにした（`--prekey-cmd … --tri-id`）**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 6 段目の後半）。
  受信者の束は version 2 になり、持ち主は複合 ID、自己署名は 3 つすべて（Ed25519・ML-DSA-87・SLH-DSA）が必要。
  送信者が pin する指紋は複合 ID の指紋になる（v1 の束の pin は引き継がれない）。prekey は 1 つずつ Ed25519 ‖ ML-DSA-87 で
  署名し（約 5.9 KB。受信箱サーバの 1 つあたり 8 KiB の上限に収まるので、サーバの更新は要らない）、送信者は束の ID の種類で検証する。
  prekey のストアは署名した ID の種類を記録し、種類を混ぜると拒否する（切り替えは新しいストアで始める）。
  `--prekey-cmd` のヘルプにあった、古いサブコマンドの一覧も直した。
- **ペアリングでも 3 鍵の複合 ID を使えるようにした（`--serve-pairing` / `--copy-bundle` に `--tri-id`）**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 6 段目の前半）。
  v4 ハンドシェイク（`nkct/pairing/2`）で複合 ID どうしが認証し、クライアントは自分の複合 ID の v2 の束を送る。
  サーバは束を、接続時に認証した ID の指紋に対して検証する（ML-DSA の ID なら v1 の束、複合 ID なら v2 の束しか通らない）。
  `--copy-bundle --tri-id` はサーバが v3 しか話さないときは止まる（`--tri-id` なしなら従来どおり）。
- **P2P の認証に 3 鍵の複合 ID を使えるようにした（`--tri-id`）**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 5 段目の後半）。
  v4 ハンドシェイクで、開始側・応答側とも複合 ID（Ed25519 ‖ ML-DSA-87）で署名し、両方が通らないと受け付けない。
  ID の種類はフラグ（#5 bit2 / #10 bit1）で示し、どちらを要求するかは検証側の pin が決める。
  複合 ID の指紋は **ticket version 2** で運ぶ（v1 にビットを足すと、旧いクライアントが黙って pin なしで接続するため）。
  v2 の ticket で pin したクライアントは、v3 への後退や ML-DSA の ID を拒否する。ML-DSA の ID を併せ持つサーバは、
  相手が pin した方で応答する。keyring の `authorize` / `revoke` で、v2 の束で登録した相手を handle で指定できるようにした
  （#114 で入れた拒否を外した）。ペアリングは引き続き ML-DSA の ID を使う。
- **P2P ハンドシェイク v4: 鍵交換を ML-KEM-1024 にした**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 5 段目の前半）。
  chat・file・shell・fwd・scp・pairing の各 ALPN に v4 版（`nkct/chat/3`・`nkct/file/4`・`nkct/shell/3`・`nkct/fwd/3`・`nkct/scp/4`・
  `nkct/pairing/2`）を足した。v4 はエフェメラル ML-KEM を `--kem-algo` によらず ML-KEM-1024 にし、古典側の ECDH を
  P-256 から P-384 にし（CNSA 1.0 の曲線。NSA の勧告は P-384/P-521 以外の楕円曲線を非承認として棚卸しの対象に挙げる）、署名コンテキストと
  KDF のラベルも分けたので、v3 と v4 の署名や鍵が混ざることはない。クライアントは v4 と v3 の両方を提示し、
  サーバ（v4 を優先）が選ぶ。新しい者同士は v4、片方が旧版なら v3 で、旧版とも引き続きつながる。
  `--no-legacy-handshake` で v4 だけにできる（サーバは v3 を拒否し、クライアントは v3 を提示しない）。
  v4 では、サーバの静的 ML-KEM 鍵（#12）とチケットの暗号化鍵の指紋を、鍵の OID から読んだ強度で扱う。
  認証（Ed25519 ‖ ML-DSA-87 の 3 鍵 ID への移行）は後半で入れる。
- **ファイル署名 NKCS v3: 3 鍵の複合 ID で署名できるようにした**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 4 段目）。
  `--sign --sig-version 3` は keyring の複合 ID で、Ed25519・ML-DSA-87・SLH-DSA の 3 つの署名を付ける。
  `--verify` は署名ファイルから v3 を判別し、3 つすべての検証を求める。署名者の公開鍵は署名ファイルに入れ、
  検証側は `--signer-fingerprint` か `--signer <keyring の連絡先>` で信頼する署名者を必ず指定する。
  ファイルは一度読むだけで SHA3-512 を取る。v1 / v2 の署名の作成と検証は変わらない。使い方は [USAGE §3.2・§4](./USAGE.md)。
- **実験: `--mode multi`（P-256 + ML-KEM + HQC-192 のファイル暗号化、strategy 4）**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) §3.3）。
  feature `experimental-hqc` を付けたビルドだけで使える。3 つの KEM の共有秘密をまとめて鍵を導出し、
  KDF の salt をヘッダ全体の SHA3-256 にして、すべての暗号文を鍵導出に結び付けた。どれか 1 つの方式が
  破られずに残れば、中身は守られる。KeyBundle に HQC 鍵の usage `0x03` を足した（feature なしのビルドも
  読めるので、multi の束は hybrid の送信者にも使える）。HQC は `hqc-kem` 0.1.0-rc.0 の純 Rust 実装で、
  鍵ファイルの OID は仮の値。FIPS 207 の確定時に、鍵も暗号文も作り直しになる（互換性は約束しない）。
  使い方は [USAGE §1.2](./USAGE.md)。
- **3 鍵の複合 ID を keyring で作れるようにした**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 2 段目）。
  `--keyring-cmd gen-my-key --key-algo tri-id` で Ed25519・ML-DSA-87・SLH-DSA-SHA2-128s の鍵を生成し、
  1 回のトランザクションで keyring に入れる。鍵ファイルは書き出さない。`list-my-keys` は 3 行の下に複合 ID の
  fingerprint を出し、`remove-my-key --key-algo tri-id` は 3 行をまとめて消す。
  `import-my-key` は Ed25519（RFC 8410）と SLH-DSA の暗号化 PKCS#8 を種別判定できるようになった。
  SLH-DSA の秘密鍵は、読み込みのたびに seed から公開鍵の root を計算し直して照合する
  （依存 crate は保存された root を写すだけで、差し替えられた root を見逃していた）。
  この ID はまだ署名やハンドシェイクでは使わない（後続の段で使う）。
- **KeyBundle v2 と ID 移行声明を CLI から使えるようにした**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 3 段目の後半）。
  `--gen-keybundle --keybundle-version 2` は keyring の 3 鍵の複合 ID を持ち主にした束を出す。
  `--keyring-cmd add`・`import`・`--recipient-keybundle`・`--recipient` は v1 と v2 のどちらの束も受け付け、
  どちらが通るかは pin で決まる。`--keyring-cmd migrate-id` は旧 ML-DSA-65 の ID から複合 ID への
  移行声明を書き、`--keyring-cmd accept-migration` は keyring に pin 済みの相手を、声明と v2 の束で
  付け替える（pin が声明を検証したときのままの場合に限る）。使い方は [USAGE §1.1](./USAGE.md)。
  P2P の認証とペアリングはまだ v1 のまま。
- **KeyBundle v2（NKKB v2）と ID 移行声明（NKMI）をライブラリに追加した**（[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) Phase 1 の 3 段目）。
  NKKB v2 の所有者は Ed25519・ML-DSA-87・SLH-DSA の 3 鍵の ID で、自己署名は 3 つすべてが通らないと受け付けない。
  ピンは 3 鍵の指紋なので、v1 の束（ML-DSA 鍵の指紋でピン留め）と取り違えることはない。
  v1 にあった鍵ごとの keybind 署名は、自己署名と同じ内容しか守っていなかったので v2 ではなくした。
  NKMI は、旧 ML-DSA の ID から 3 鍵の ID へピンを移すための声明で、旧鍵と新しい ID の両方が署名する。
  CLI からはまだ使えない（次の段で入れる）。v1 の読み書きは変わらない。
- **[リリース規約と手順](./docs/guides/RELEASING.md)**: バージョン番号がこの repo で
  何を意味するか（互換性の契約は crate の版ではなく ALPN の版が担う）、いつ出すか、
  rc をいつ使うか、リリースの手順、失敗したときの戻し方、そして 2.2.0 の失敗から来る
  8 つの不変条件。

### Changed

- **`--mode ecc` での暗号化と署名を、既定で拒否するようにした**（互換性に影響する変更）。出力が P-256 だけで守られ、
  耐量子の層がないため。NSA の 2026-12-02 の勧告と、256 ビット楕円曲線が想定より弱い可能性があるという見方を受けた。
  これまでは警告を出すだけだった（#107）。ECC だけの出力がどうしても必要なときは `--allow-classical-only` を付ける
  （付けても警告は出る）。既存の ECC ファイルの復号・検証、ECC の鍵生成と KeyBundle 生成は、従来どおり警告だけで動く。
  他のモード（pqc / hybrid / multi）、P2P、MLS は P-256 を ML-KEM / ML-DSA と組み合わせているので影響しない。
- **新しく作る ML-KEM の暗号化鍵の既定を ML-KEM-768 から ML-KEM-1024 にした**（CNSA 2.0 の水準。[PQ 多様化設計](./docs/design/PQ_DIVERSITY_DESIGN.md) §8-7）。
  `--gen-enc-key`（pqc / hybrid / multi）は `--kem-algo` を省くと 1024 で作る。既存の 768 の鍵はそのまま使える:
  暗号化は受信者の鍵の長さから、復号はファイルのヘッダから方式を決め、鍵ファイルから KeyBundle を作るときも
  鍵の OID から方式を読む（これまでは `--kem-algo` の既定 768 と一致しない鍵を拒否していた）。keyring から作るときは、
  その ID の最も強い ML-KEM 鍵を束ねる。`--kem-algo` を明示したときは、鍵がその方式でなければ拒否する。
  P2P のハンドシェイクは交渉がないため、既存のピアとつながるよう ML-KEM-768 のまま（新 ALPN で 1024 にする）。
  P2P サーバに `--user-privkey` で静的な ML-KEM 鍵を渡す場合、v4 ハンドシェイク（下記）の相手にはどの強度の鍵でもよいが、
  v3 の相手（旧版）には `--kem-algo` と同じ強度の鍵でないとつながらない。
- **`--kem-algo` / `--dsa-algo` は、対応している値以外を起動時に拒否する**（ML-KEM-512/768/1024、
  ML-DSA-44/65/87）。これまでは任意の文字列を受け付け、長さ表にない名前ではハンドシェイクの長さ検査が
  素通りになっていた。ハンドシェイク側も、未知の方式は検査を飛ばさず拒否するようにした。
- **macOS universal バイナリの x86_64 スライスをリリース CI で実行するようにした。**
  これまで `ci.yml` はこのターゲットを `cargo build` するだけ（`cargo test` に
  `--target` はない）で、`release.yml` の P2P smoke は Apple Silicon ランナー上で
  走るため arm64 スライスを選ぶ。つまり出荷している fat バイナリの半分は、
  コンパイルされ lipo され公開されるまで一度も起動されていなかった（不変条件 2）。
  Rosetta 2 経由で `ci/artifact_p2p_smoke.sh` をもう一度走らせ、両スライスとも
  iroh 越しのラウンドトリップを要求する。

### Fixed

- **`backend-openssl-vendored` が OpenSSL 4.0 を使っているように見えて、実際は 3.6.3 だった。** `openssl-src` の直接依存は
  dependabot（#38）で 400（OpenSSL 4.0）に上がっていたが、ビルドを行う `openssl-sys` は 300 系しか受け付けないため、
  使われない写しが Cargo.lock に増えていただけだった。直接依存を `300.6` に戻し、400 への更新を dependabot で止めた。
  バイナリの中身は変わらない。README の「3.6.2」も実態に合わせた。
- **複合 ID での `--prekey-cmd init-identity --tri-id` が失敗していた**。固定鍵を作ってから署名者の種類を記録しようとしたため、
  ML-DSA の旧い保存場所と判定されて拒否されていた。種類を先に記録するようにした。
- **ML-KEM-512 / 1024 の受信者へ暗号化すると、復号できないファイルができていた。** KeyBundle や keyring の
  鍵に暗号化するとき、ヘッダの KEM 名は `--kem-algo`（既定 `ML-KEM-768`）から取っていた。一方、rustcrypto
  バックエンドは名前を無視して鍵長で方式を選んでいた。そのため 1024 の鍵へ暗号化すると、送信は成功するのに
  ヘッダは「768」になり、受信者は `OID mismatch` で復号できなかった。復号側も、ヘッダの KEM 名を
  `--kem-algo` の既定値で上書きしていたので、512 / 1024 のファイルは `--kem-algo` を付けないと復号できなかった。
  - 暗号化: 束や keyring から来た鍵は、その長さでパラメータセットを決める。
  - 復号: ヘッダに書かれた KEM 名を使う。
  - rustcrypto バックエンド: 渡された名前どおりに動き、鍵長が合わなければ拒否する。

### Security

- **`--mode ecc` で新しい出力を作ると警告を出すようにした。** `ecc` は楕円曲線だけで守る唯一の経路で
  （P-256 ECDH での暗号化、P-256 ECDSA での署名）、ほかの経路はすべて PQC と組み合わせている
  （hybrid ファイル、P2P ハンドシェイク、MLS）。楕円曲線が破られると、記録された ECC 暗号文は後から読め、
  署名は偽造できる。警告の対象は `--encrypt` / `--sign` / `--gen-enc-key` / `--gen-sign-key` /
  `--gen-keybundle`。`--decrypt` / `--verify` は既存ファイルを読むためのものなので警告しない。
  動作は変えておらず、新規出力での `ecc` は将来の非推奨化を予定している。
- **`cargo audit` の新規アドバイザリ 36 件を解消。**
  - hickory-net / proto / resolver 0.26.4（iroh 経由、DNSSEC 検証の不備など 23 件）、
    rustls 0.23.46、rustls-webpki 0.103.17、webpki-roots / root-certs 1.0.12、
    url 2.5.9、ctutils 0.4.8、pulldown-cmark 0.13.6 に更新。
  - **p256 0.13 → 0.14**（crypto-bigint 0.5 → 0.7.11、RUSTSEC-2026-0387）。
    定数時間のはずの演算に秘密依存の分岐が残っていた件で、rustcrypto バックエンドの
    P-256 ECDSA 署名と ECDH が該当する。コード変更は鍵生成の API 変更 1 か所のみ。
- quick-xml の除外（RUSTSEC-2026-0194 / 0195）を見直し。通知と plist の経路は更新で
  解消し、残る 2 経路（wayland-scanner、zbus_xml）はどちらも外部の XML を読まない
  GUI 専用経路。理由を書き直し、見直し期限を 2027-02-27 に延長。

### Removed

- **`--mls-cmd migrate-from-sqlcipher` と `legacy-sqlcipher-migration` feature を削除。**
  SQLCipher 形式の旧 MLS DB を redb へ一度だけ移す道具だったが、使う人はいない。
  これで rusqlite / libsqlite3-sys / mls-rs-provider-sqlite が依存から消え、
  SQLite のアドバイザリ RUSTSEC-2026-0459 も対象外になる。

### Documentation

- README の install 節に、古いツールチェーンで `rust-version` が表示されない件を追記
  （cargo 1.78 未満は lockfile v4 を読めず、要求バージョンに到達する前に止まる）。


## [2.2.1] - 2026-08-31

2.2.0 の Linux 成果物は **P2P が一切できなかった**。ビルドも、再現ビルドの
バイト一致も、ハッシュ照合も、実機での暗号往復も署名検証も通っていたが、そのどれも
ソケットを開かない。

### Fixed

- **musl ビルドが UDP パケット受信時に abort する** (`noq-udp` 1.1.0 → 1.2.0):
  `noq-udp` はソケットに `SO_TIMESTAMPNS` を設定し、返ってきた制御メッセージを
  `assert!(align_of::<T>() <= align_of::<C>())` を持つ `decode` で読む。musl の
  `cmsghdr` はアライメント 4（`cmsg_len` が `socklen_t`）、glibc は 8（`size_t`）。
  読む型 `timespec` はアライメント 8 なので、**musl では最初の 1 パケットで必ず落ちる**。
  アーキテクチャにも通信相手にも依存しない libc の ABI 差で、x86_64 と aarch64 の
  両方で再現した。上流 [n0-computer/noq#774](https://github.com/n0-computer/noq/issues/774)
  の既知問題で、[#776](https://github.com/n0-computer/noq/pull/776) が 1.2.0 で
  `SO_TIMESTAMPNS` を暫定的に無効化している（根本修正の #775 / #778 は未マージ）。
  この repo のコード変更は不要で、`Cargo.lock` の更新のみ。

### Added

- **`ci/artifact_p2p_smoke.sh`**: 成果物を起動し、iroh 越しに P2P シェルを張って
  リモートコマンドの出力が返ることを要求する。リリースワークフローの Linux x86_64 /
  Linux arm64 / macOS の各ジョブに追加した。

  この検査が無かったことが 2.2.0 の直接の原因である。CI のテストは **gnu** ビルドで
  走っており、musl バイナリはコンテナ内で作られるだけで**一度も実行されていなかった**。
  スクリプト自体は、修正版バイナリで通り 2.2.0-rc.2 の成果物で落ちることを確認して
  いる（上流も [#777](https://github.com/n0-computer/noq/pull/777) で musl の CI を
  追加しており、同じ結論に達している）。

### Notes

- 2.2.0 は crates.io に公開されていない。GitHub Release のみ存在する。

## [2.2.0] - 2026-08-30

2.1.0 から 60 の PR。crates.io への初回公開バージョンでもある。

### Breaking

- **実行ファイル名と crate 名を `nkct` に変更**: `nk-crypto-tool` から改名した。crates.io の
  crate 名も `nkct`（`cargo install nkct`）。旧名では入らない。呼び出しているスクリプト・
  systemd unit・alias は書き換えが必要。C-ABI 共有ライブラリも `libnkct.so` になる。
- **`--peer-allowlist` を廃止**: 認可は keyring の grants テーブルに一本化。平文の allowlist ファイルは読まれない。
- **`GRANT_ALL` の既定を廃止**: ペアリングで登録した相手に自動で全権が付かなくなった。keyring 経由の shell は明示的なポリシーを要求する。
- **TCP トランスポートを削除**: P2P は iroh (QUIC) のみ。
- **暗号ファイル v2 形式の削除**: 自前実装の AEAD を検証済みの one-shot API に置換した際に撤去 (監査 M5)。v3 のみを読む。
- **`--listen` → `--serve-chat`**: 全サーバの語彙を `serve-*` に統一。`--listen` は alias として残置。
- **SQLCipher → redb**: MLS / inbox / keyring のストアが純 Rust の redb に移行。`mls` は C 依存ゼロになりモバイルでビルドできる。旧 SQLCipher DB からの移行は `legacy-sqlcipher-migration` feature の移行ツールで行う。

### Added

- **MLS グループチャット (P1–P8)**: RFC 9420 ベース。Ed25519+ML-DSA-65 のハイブリッド署名、X25519+ML-KEM-768 のハイブリッド KEM (X-Wing)、remove_member と PCS、`nkct/mls/1` 越しの KeyPackage / Welcome、3 者ディスパッチ、Slint GUI、グループ内ファイル転送、グループ別アドレス帳、`mls rekey`。
- **P2P シェル (Phase 0–6)**: 踏み台レスの PTY ブリッジ。認可ポリシーとコマンド allowlist、監査ログ、レート制限、setuid 権限降格、`--tui` ステータスバー (接続メトリクス / ハイブリッド秘匿スタック表示)、Windows (ConPTY) 対応、MLS グループ membership の shell/forward ポリシーへの投影。
- **P2P scp (`nkct/scp/3`)**: 再帰転送 (`-r`)、`user=` ポリシー、レジューム付き get、ライブ進捗バー、put パイプライン化。
- **P2P ポートフォワード (Phase 3–5)**: `nkct/fwd/1` 上の多重化ローカル転送、リモートフォワード (`-R`)、SSH 風クレジットウィンドウによるチャネル毎フロー制御。
- **GPG 風 keyring (my-identities)**: 自分の鍵を keyring.db に封入。生成 / 復号 / 署名 / KeyBundle / P2P identity のすべてが鍵ファイル無しで動く (`gen-my-key`, sign 側の auto-match, keyring 由来のハンドシェイク identity)。
- **ペアリング (`nkct/pairing/1`)**: `ssh-copy-id` 相当の KeyBundle 自動登録。
- **PQ-FS / One-Time Prekey**: 静的 identity 鍵と署名付き recipient bundle、inbox 越しのワンショット封筒、PUBLISH/FETCH と NodeId 毎のレート制限、inbox COUNT による自動補充。
- **at-rest 暗号化**: DEK を AES-256-GCM でラップ (suite 0xF102)、KEK を DB に束縛して KEK すり替えを封じ、アンチロールバックカウンタを KEK に結合、TPM 2.0 NV カウンタ対応。
- **inbox store-and-forward (`nkct/inbox/1`)**: 保存時暗号化、ロールバックチェックポイント。
- **v3 チャンク化ストリーミング AEAD 形式** (`StreamingAeadProcessor`)。
- **`--qr`**: 任意の文字列を端末に QR 表示（外部ツール不要）。
- **モバイル**: UniFFI ブリッジと `MobileChatClient`、Android の Kotlin アプリ骨格。
- **P2P 運用系**: mDNS ローカル探索 (`--discovery local`)、永続ノード鍵による安定 NodeId、admission control の環境変数設定、n0 公開インフラにメタデータが渡る場合の警告。
- **Windows 対応**: shell (portable-pty)、`secure_fs` によるファイル安全性ハードニング、scp confinement の post-open 実パス再検証、CI。

### Platforms

初回の crates.io 公開に合わせ、リリース成果物を 2 つから 4 つに増やした。

| 対象 | 成果物 | 再現ビルド |
|---|---|---|
| Linux x86_64 | 静的 musl | あり |
| Linux arm64 | 静的 musl | あり |
| Windows x86_64 | `.exe` | なし |
| macOS | universal (arm64 + x86_64) | なし |

- **macOS**: CI で一度もビルドされていなかった。保留の根拠は「ring 0.17 aarch64-darwin の
  問題」とだけ記録されていたが、advisory ジョブを入れて実際に走らせたところ両 Apple ターゲット
  のビルド・clippy・**257 テスト全通過**。根拠は陳腐化していた。`src/scp.rs` の `F_GETPATH`
  による fd 再検証（Linux の `/proc/self/fd` と同格）は、このジョブができるまでどのターゲット
  でもコンパイルされたことがなかった（Rust は無効な `cfg` 分岐を型検査しないため）。
- **Linux arm64**: 258 テスト全通過。CPU フロアは crypto 拡張を**要求しない**。CI の arm64
  ランナーはサーバ級で拡張を持つため、フロアの誤りは CI では検出できない。実際に Raspberry
  Pi 4 上でクロスビルド版の ML-DSA-65 + ML-KEM-768 往復（AES-GCM / ChaCha20 とも）を確認した。
- 両プラットフォームとも CI ジョブを release-blocking にした。成果物を配る以上、失敗を
  握り潰す設定のままにはできない。
- Windows と macOS が再現ビルドでないことは、リリースノートと README に明記する。
- **macOS の Gatekeeper**: ブラウザで落とした成果物は quarantine 属性が付き、初回実行が
  必ずブロックされる（ダイアログの選択肢は「ゴミ箱に入れる」と「完了」だけで、そこからは
  開けない）。原因は notarization を行っていないことで、署名だけでは解決しない。
  `xattr -d com.apple.quarantine` で回避できることを含め README に記載した。
  リリース候補 v2.2.0-rc.2 を実機（macOS 26.6.2 / Apple M1）で踏んで確認した挙動。

### Changed

- **既定バックエンドを RustCrypto に**: プラットフォーム依存を減らし移植性を優先。OpenSSL は明示的な opt-in。
- **性能**: `aes-gcm` 0.11 世代への移行でファイルスループット +50〜60%。v3 チャンクの暗号化・復号でバッファ再利用と in-place 化、scp の bulk Data フレームを in-place で seal、QUIC 受信ウィンドウを 8 MiB に拡大、MLS ブロードキャストの並列ファンアウト。

### Fixed

- **P2P シェルの正常終了がエラー表示になっていた**: セッション終了時、サーバは `Frame::Exit`
  を書いた直後に戻り、呼び出し側が即座に `endpoint.close()` する。QUIC の CONNECTION_CLOSE は
  未確認のデータを捨てるので Exit フレームが失われ、クライアントは読み取りエラーを見る。
  クライアントの受信ループは「同期ずれをクリーンな切断に見せない」ため設計上あらゆる受信
  エラーを表示するので、Ctrl+D による普通の終了が
  `session ended: inbound frame decode failed: connection lost` と表示され、終了コードは 255
  になっていた。サーバは Exit 送信後に送信ストリームを finish し、クライアントが自分側を
  閉じるのを上限つきで待つようにした（相手の EOF が配送完了の証拠。固定の sleep より厳密で、
  実測でも待ち時間は増えない）。

### Security

2026-07 監査の 21 件と 2026-07-28 再スキャンの 5 件を含め、33 のセキュリティコミット。主なもの:

- 認証前のリソース枯渇: inbox DEPOSIT フラッド (H1) と POLL バッチのバイト数上限、容量到達時は退避ではなく拒否、prekey 公開のコスト下限、accept の pre-auth / session プール分離 (H2)。
- MLS: Commit / Proposal を signed cleartext ではなく PrivateMessage として封緘。SYNC 履歴を要求者自身の join epoch にクランプ。ファンアウトをそのグループに限定し、Remove 済みのロスターが保証を持ち越せないようにした。
- 鍵と形式: ECC 秘密鍵をパスフレーズで暗号化し PBKDF2 を 600k に (H1/H3)、Ticket パースの境界チェック (H2, DoS panic)、v2 IV 長 panic (M2)、ticket fingerprint バイパス (M3)。
- ファイルシステム: 受信ファイルを一時領域に置き AEAD タグ検証後にのみコミット、受信先ディレクトリの封じ込めを文字ブラックリストではなく `Path` で判定、中間 symlink の TOCTOU を Linux 以外にも拡張 (M4)。
- メモリ: `SecureBuffer` の munlock リーク修正、TPM 鍵一時ファイルの安全消去。
- リリースゲート自体の監査: ワークフローを grep ではなくパースして判定、ベースラインゲートにファイル集合の表明とフロアを追加。

### Notes

- ライブラリターゲット (`rlib` / `cdylib`) は bin とモバイル FFI シムのために存在するもので、**公開 API ではない**。semver 保証の対象外。
- Linux のリリースバイナリは `packaging/reproducible-build.sh` による再現可能ビルドで作られる。

## [2.1.0] - 2026-05-10

### Added
- **Transfer Mode Toggle (Phase 4 F1)**: GUI に Chat / File Send / File Receive の 3 択モード切替を追加 (`TransferMode` enum + `transfer-mode` プロパティ)。
- **Native File Dialogs (Phase 4 F1)**: `rfd` クレート経由で OS ネイティブのファイル/ディレクトリ選択ダイアログを統合。`gui-file-transfer` feature 配下で有効化。
- **`FilePickerProvider` trait**: ダイアログ起動経路をテストから差替可能にする抽象化 (Rfd / Noop / Mock 実装)。
- **保存ファイル名 UI 検証**: `/` `\` を含むファイル名入力に対する事前警告 (`file_picker::has_invalid_filename_chars`)。
- **保存先ディレクトリ書込権限チェック**: 選択時に `metadata` 経由で writable を確認しエラー表示。
- **GUI Listen Workflow (Phase 4 F2)**: FileReceive モードで GUI が listen 側として動作。「Generate Ticket and Wait」ボタンで ticket を生成・表示し、incoming 接続を 1 回 accept して自動 close。
- **`FileIOProvider` (Phase 4 F2)**: `src/network/mod.rs` にファイル backed の IOProvider を追加。`new_send` / `new_recv` で async 構築時にファイル handle を pre-open し、`stdin()` / `stdout()` の最初の呼出しのみ実 handle を返す one-shot 方式。
- **`NetworkProcessor::run_listen_once` (Phase 4 F2)**: single-shot listen API。ticket 生成後に on_ticket callback を発火、接続後に handshake 完了で on_handshake_done callback を発火、receive_file または chat_loop を 1 回実行して endpoint close。
- **`NetworkProcessor::start_with_ticket_callback` (Phase 4 F2)**: 既存 `start()` のリファクタ。ticket をコールバック経由で公開して GUI / CLI 両方で再利用可能化。
- **GUI File Send 統合 (Phase 4 F2)**: FileSend モードで Connect ボタン押下時、選択ファイルを `FileIOProvider::new_send` で開き、`run_connect_with_handshake_callback` 経由で送信。
- **GUI File Transfer UI (Phase 4 F2)**: `listening` / `generated-ticket` / `file-transfer-active` / `transfer-status` プロパティと `listen-display-visible` / `file-transfer-visible` / `connection-settings-visible` 計算プロパティで listen / 転送中 / 完了の状態遷移を UI に反映。
- **`ProgressCallback` type alias (Phase 4 F3)**: `pub type ProgressCallback = Arc<dyn Fn(u64, Option<u64>) + Send + Sync>` を `src/network/mod.rs` に追加。CLI / GUI 両方で進捗監視に利用可能。
- **`send_file_with_progress` / `receive_file_with_progress` (Phase 4 F3)**: 既存 `send_file` / `receive_file` を `_with_progress(_, _, _, _, _, None)` の薄ラッパに refactor。新 API は `64 KiB chunk counter` で進捗発火を制限。
- **`run_connect_with_handshake_callback_and_progress` / `run_listen_once_with_progress` (Phase 4 F3)**: iroh.rs の connect / listen API に進捗コールバック転送を追加。既存 API は `_with_progress(_, _, None)` の薄ラッパとして維持、CLI 互換性確保。
- **GUI 進捗 UI (Phase 4 F3)**: Slint UI に `transfer-progress` (float 0.0〜1.0) / `transfer-bytes` / `transfer-total` プロパティ + `ProgressIndicator` widget を統合。FileSend は `metadata().len()` から total を取得して進捗 % を表示、FileReceive は total 不明のため indeterminate animation。
- **`make_progress_pipeline` (Phase 4 F3)**: `tokio::sync::mpsc::channel(1)` ベースの latest-wins 進捗 channel + Slint pump task。`format_transfer_status` で「`<sent>/<total> bytes (<percent>%)`」形式の status 文字列を生成。

### Notes
- Cargo.toml version は v2.0.4 据置。F1〜F4 完了後に v2.1.0 として release tag を切る。
- F3 段階では転送速度 / ETA は未表示。必要なら F3.5 か v2.2 で追加検討 (handoff §1.2 F3-O1〜O3 推奨機能)。

### Known Issues / 既知の制限事項 (Gemini Trigger 3 §3.1 反映)
- **転送中キャンセル未対応 (v2.2 持ち越し)**: GUI File Send / File Receive 進行中に "cancel" 操作なし。途中で中断したい場合は **アプリケーションを終了する** (プロセス kill) こと。Listen 段階の cancel は実装済 (`listen-cancel` callback)。
- **後方互換性のスコープ**: F4 で iroh QUIC FIN race fix (writer.shutdown 追加) を適用。新版 sender は graceful close を送り、receiver の挙動は新旧両 sender に対して同一だが、未知の互換性 corner case を避けるため **CLI/GUI 共に v2.1.x 同士の組合せを推奨**。v2.0.x sender ↔ v2.1.x receiver の混在運用は明示的にはサポート対象外。
- **巨大ファイル UI 制限**: 10 GB 超のファイルは GUI File Send で開始前に reject 表示。`MAX_FILE_SIZE = 10 GiB` (`src/network/mod.rs`)。
- **CI 上で flaky な内部 test 8 件**: `src/network/iroh.rs` の `test_iroh_*` は `#[ignore]` で marking 済 (build-env では reliable に PASS)。CI には advisory として `cargo test -- --ignored` step あり。詳細は `PHASE5_ROADMAP.md §3.3`。
- **subprocess-based e2e test (test_pqc_e2e_cycle / test_hybrid_e2e_cycle)**: GitHub Actions ubuntu runner で原因不明の non-zero exit 失敗、`#[ignore]` で marking。build-env では PASS。`PHASE5_ROADMAP §3.x` で v2.2 調査予定。

## [2.0.4] - 2026-05-10

### Fixed
- **GUI handshake callback actually invoked**: The `run_connect_with_handshake_callback` API added in v2.0.3 declared the `on_handshake_done` parameter but never invoked it. Now wraps the FnOnce in `Option` and calls it after handshake completes, before `chat_loop` begins. This restores the intended UI transition: `Connect` → chat panel immediately (not after disconnect).
- **GuiStdin buffer overflow panic**: `GuiStdin::poll_read` previously called `buf.put_slice(&data)` directly, which panics when the channel-received `Vec<u8>` is larger than `buf.remaining()` (e.g. typing "hello\n" into a 1-byte read buffer). Refactored to a pending-buffer model: drain into local `VecDeque` first, then write up to `buf.remaining()` per poll. This eliminates the immediate "Connection closed by peer" disconnect on first message send.

### Phase 3 Status
- v2.0.4 marks Phase 3 as **build-verified + E2E-verified**: GUI builds, runs, and successfully exchanges messages bidirectionally over Iroh PQC chat. Self-loopback test (CLI listener + GUI connector) confirms full round-trip messaging.

## [2.0.3] - 2026-05-10

### Added
- **`run_connect_with_handshake_callback` API**: Extended `NetworkProcessor` with a callback parameter intended to fire after handshake but before `chat_loop` blocks, to enable GUI state transition. (Note: the callback was not actually invoked in v2.0.3; this was fixed in v2.0.4.)

### Fixed
- **CHAT_ACTIVE flag reset on session end**: The session-active flag is now explicitly reset on chat_loop completion (both Ok and Err paths), preventing "Chat session already active" errors on reconnect attempts after abnormal disconnects.

## [2.0.2] - 2026-05-10

### Fixed
- **Slint Property Bugs**: Corrected property modifiers in \`chat.slint\` from \`in\` to \`in-out\` for properties modified by internal UI logic (buttons, accepted handlers).
- **Thread Safety**: Refactored GUI background tasks to avoid capturing \`!Send\` Slint handles across \`.await\` points.
- **Error Mapping**: Fixed boxed error mapping in \`main.rs\` to satisfy \`anyhow\` bounds.
- **M2 Implementation Fixes**: Resolved various compilation errors in camera and QR scanning logic (incorrect method names, missing casts, missing features).

### Added
- **Testing Feature**: Added \`testing\` feature to expose library mocks for integration tests.

## [2.0.1] - 2026-05-09

### Fixed
- **M5 test coverage completion**: Added missing tests for Linux no-op and unsupported OS warnings.

### Documentation
- **SECURITY_PROFILE_GUI restoration**: Restored §1.5 (M2 QR threats) and §1.6 (M4 notification threats).

## [2.0.0] - 2026-05-09

### Added
- **Phase 3 GUI Completion**: Final stabilization of the Slint-based graphical user interface.
- **Privacy Mode (M5)**: Integrated screen capture prevention for Windows and macOS.
- **Unified GUI Binary**: The application now supports a full-featured graphical mode via the \`--gui\` flag.

### Changed
- **Major Version Upgrade**: Transitioned to v2.x to mark official GUI support.

## [1.0.0] - [1.4.1]
(See git history for older entries)
