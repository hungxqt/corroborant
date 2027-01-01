# Corroborant

[![CI](https://github.com/hungxqt/corroborant/actions/workflows/ci.yml/badge.svg)](https://github.com/hungxqt/corroborant/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hungxqt/corroborant?include_prereleases&label=release)](https://github.com/hungxqt/corroborant/releases/tag/v0.1.0-alpha.1)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%7C%20MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.98%2B-orange.svg)](rust-toolchain.toml)

Nền tảng đánh giá an ninh có quản trị, local-first. Mục tiêu: mọi kết quả đều chứng minh được,
không chỉ được phát hiện; mỗi tuyên bố dựa trên bằng chứng đã niêm phong, tái lập được, nằm trong
phạm vi và khung thời gian đã cấp phép.

> **Trạng thái:** Bản xem trước Phase P0 ([`v0.1.0-alpha.1`](https://github.com/hungxqt/corroborant/releases/tag/v0.1.0-alpha.1) pre-release) — governance kernel và
> phân tích thành phần phần mềm (SCA) cục bộ. Chưa sẵn sàng cho môi trường production.
> **[Tải bản dựng sẵn (binary)](#tải-bản-dựng-sẵn-pre-built-binaries)**

[English](README.md)

## Tải bản dựng sẵn (Pre-built Binaries)

Tải bản xem trước mới nhất (`v0.1.0-alpha.1`) tại [trang GitHub Release](https://github.com/hungxqt/corroborant/releases/tag/v0.1.0-alpha.1) hoặc bấm trực tiếp theo hệ điều hành:

| Hệ điều hành | Target | Tải trực tiếp |
| --- | --- | --- |
| Windows x86_64 | `x86_64-pc-windows-msvc` | [corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-x86_64-pc-windows-msvc.zip) |
| macOS Apple Silicon | `aarch64-apple-darwin` | [corroborant-0.1.0-alpha.1-aarch64-apple-darwin.tar.gz](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-aarch64-apple-darwin.tar.gz) |
| macOS Intel | `x86_64-apple-darwin` | [corroborant-0.1.0-alpha.1-x86_64-apple-darwin.tar.gz](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-x86_64-apple-darwin.tar.gz) |
| Linux x86_64 (static musl) | `x86_64-unknown-linux-musl` | [corroborant-0.1.0-alpha.1-x86_64-unknown-linux-musl.tar.gz](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-x86_64-unknown-linux-musl.tar.gz) |
| Linux ARM64 (static musl) | `aarch64-unknown-linux-musl` | [corroborant-0.1.0-alpha.1-aarch64-unknown-linux-musl.tar.gz](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/corroborant-0.1.0-alpha.1-aarch64-unknown-linux-musl.tar.gz) |

Mỗi gói nén gồm `bin/corro` (hoặc `bin/corro.exe`), plugin WASM đã ký (`lib/corroborant/plugins/corro-engine-sca/`), `trusted-keys.json` tương ứng và SBOM (`sbom/`). Tệp kiểm tra toàn vẹn: [SHA256SUMS](https://github.com/hungxqt/corroborant/releases/download/v0.1.0-alpha.1/SHA256SUMS), chữ ký không khóa Sigstore/cosign (`*.sigstore.json`) và SLSA v1 build provenance (tại [trang phát hành v0.1.0-alpha.1](https://github.com/hungxqt/corroborant/releases/tag/v0.1.0-alpha.1)).

Xác minh trước khi sử dụng:

```sh
sha256sum -c SHA256SUMS
cosign verify-blob \
  --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/hungxqt/corroborant/.github/workflows/release.yml@refs/tags/v0.1.0-alpha.1" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  <archive>
```

## Tính năng chính (Phase P0)

- **Execution Gate không thể giả mạo**: Mọi lượt scan đi qua một cổng thực thi có thứ tự (vòng đời
  engagement, khung thời gian kèm skew tolerance, kiểm tra scope trên 8 loại mục tiêu, rules of
  engagement và blackout, sandbox probe, ghi audit). Token `Permit<A>` không thể giả mạo bên ngoài
  `ExecutionGate::admit`.
- **SCA đa hệ sinh thái trong sandbox WebAssembly**: Phân tích manifest/lockfile của `Cargo`,
  `npm`, `Go` và `PyPI` bên trong sandbox Wasmtime component model (`wasm32-wasip2`), không có quyền
  hệ thống tệp hay mạng, giới hạn tài nguyên chặt chẽ và đầu ra tất định.
- **Đối chiếu advisory & xếp hạng rủi ro giải thích được**: Nhập ngoại tuyến (`corro vuln import`)
  và đồng bộ chỉ qua HTTPS (`corro vuln sync`) cho OSV, CISA KEV và EPSS với quy tắc ưu tiên phiên
  bản đơn điệu, khử trùng lặp alias và giải thích theo `corro.risk-order` v1. Catalogue thiếu và độ
  phủ không đầy đủ luôn được công bố trung thực.
- **Xuất SBOM & báo cáo tất định**: CycloneDX 1.7 / 1.6, SPDX 2.3, SARIF 2.1.0, JSON chuẩn hóa
  (`corro.scan/v1`, `corro.findings/v1`) và bảng dễ đọc.
- **Chuỗi bằng chứng & audit chống giả mạo**: Chuỗi bằng chứng liên kết băm theo từng engagement
  kèm neo Ed25519 (`corro evidence anchor` / `verify`) và chuỗi audit append-only theo boundary
  (`corro audit verify`). Khi phát hiện giả mạo, CLI in cảnh báo `CRITICAL:` (không bị tắt bởi
  `--quiet`) và thoát với mã `6`.
- **Quản trị vòng đời lưu giữ (Retention)**: Mức sàn theo từng class, ghi đè bằng policy đã ký bởi
  Administrator (`corro.retention-policy.v1`) và bảo vệ legal hold kiểu fail-closed (dữ liệu
  `custody` không bao giờ bị xóa ở P0).

## Bắt đầu nhanh

```sh
# 1. Khởi tạo store cục bộ, khóa Ed25519 và chấp nhận AUP
corro init
corro aup show

# 2. Tạo engagement cục bộ cho dự án và kiểm thử scope
cd /path/to/your-project
corro engagement new --local-quickstart
corro scope test ./       # exit 0: allowed
corro scope test /etc     # exit 5: scope-not-allowed

# 3. Nhập hoặc đồng bộ dữ liệu advisory
corro vuln import --source osv ./osv-npm-all.zip
corro vuln import --source kev ./known_exploited_vulnerabilities.json
corro vuln import --source epss ./epss_scores-current.csv.gz
corro vuln status

# 4. Chạy scan và xuất artifact
corro scan ./
corro findings list
corro sbom export --format cyclonedx --out sbom.cdx.json
corro sbom export --format spdx --out sbom.spdx.json

# 5. Xác minh chuỗi lưu ký
corro evidence verify
corro evidence anchor --out anchor.json
corro evidence verify --anchor anchor.json
corro audit verify
```

### Tích hợp CI Gate

```sh
corro gate ci ./ --fail-at high --strict-coverage --format sarif --out results.sarif
```

Hai profile có sẵn: `default` và `ci-strict` (`--profile ci-strict` đặt `fail_at = "high"`,
`strict_coverage = true` và `format = "sarif"`).

## Mã thoát ổn định

Chạy `corro exit-codes` để xem bảng dạng TSV (xem
[docs/reference/exit-codes.md](docs/reference/exit-codes.md)).

| Mã | Tên | Ý nghĩa |
| --- | --- | --- |
| `0` | `success` | Hoàn tất; không có finding vượt ngưỡng (và độ phủ đầy đủ khi bật `--strict-coverage`). |
| `1` | `runtime-error` | Lỗi runtime không mong muốn (bao gồm panic đã bắt). |
| `2` | `usage-error` | Tham số hoặc cấu hình không hợp lệ (gồm lỗi config nghiêm trọng và schema DB mới hơn). |
| `3` | `incomplete-coverage` | Độ phủ không đầy đủ khi bật `--strict-coverage` (hoặc có review item / thiếu catalogue bắt buộc); không bao giờ trả về `0`. |
| `4` | `findings-over-threshold` | Có finding đạt hoặc vượt ngưỡng (ưu tiên cao hơn độ phủ không đầy đủ). |
| `5` | `refused` | Quản trị từ chối thao tác (gate, phân quyền, AUP hoặc xác thực plugin); `scope test` trả về `5` khi deny. |
| `6` | `custody-not-intact` | Chuỗi bằng chứng hoặc chuỗi audit không còn nguyên vẹn. |

## Kiến trúc Workspace

| Crate | Vai trò |
| --- | --- |
| `corro` | Binary CLI chính kết nối handler, config, store, pipeline và plugin host |
| `corro-kernel` | Xác thực, phân quyền Cedar, AUP, engagement, scope, window, RoE, gate (`Permit<A>`), chuỗi bằng chứng & audit |
| `corro-engine-sca` | Trình phân tích SCA `wasm32-wasip2` (`Cargo`, `npm`, `Go`, `PyPI`) |
| `corro-plugin-host` | Sandbox Wasmtime component model, giới hạn tài nguyên, xác thực chữ ký và hợp đồng plugin |
| `corro-plugin-sdk` | Hợp đồng WIT và kiểu dữ liệu SDK dùng chung với plugin |
| `corro-advisory` | Bộ parser OSV/KEV/EPSS, đồng bộ HTTPS, so khớp phiên bản, khử alias và xếp hạng rủi ro |
| `corro-pipeline` | Một đường thực thi duy nhất, thu thập file, hàng đợi job và provenance manifest |
| `corro-export` | Xuất tất định CycloneDX 1.7/1.6, SPDX 2.3, SARIF 2.1.0 và JSON chuẩn hóa |
| `corro-store` / `corro-store-sqlite` | Hợp đồng trait lưu trữ, bộ test conformance và backend SQLite forward-only |
| `corro-config` | Schema `corro.toml` đóng, profile, retention policy có chữ ký và bộ chạy purge |
| `corro-model` | Mã hóa JCS chuẩn hóa, framed SHA-256, timestamp, duration, PURL, từ vựng rủi ro và che giấu bí mật |
| `xtask` | Kiểm tra layering, lint mã nguồn, xác thực schema, build plugin và đóng gói tái lập |

## Build từ mã nguồn

Cần toolchain Rust được ghim trong [`rust-toolchain.toml`](rust-toolchain.toml) (kèm target
`wasm32-wasip2`) và `wasm-tools 1.264.0`:

```sh
cargo install --locked wasm-tools --version 1.264.0
cargo build --locked -p corro
cargo xtask build-plugins --dev-key
cargo test --workspace --locked
cargo xtask layering
cargo xtask lint-sources
cargo xtask schemas
```

Lệnh `build-plugins --dev-key` tạo khóa ký dev và trust root cục bộ tại `target/dev-keys/`, cài
bundle đã ký vào `target/plugins/`. Các bản phát hành chính thức được ký ngoại tuyến trên hardware
token (xem [`release/README.md`](release/README.md)).

## Tài liệu

- Bắt đầu nhanh: [Tiếng Việt](docs/quickstart.vi.md) · [English](docs/quickstart.en.md)
- Tham chiếu: [CLI](docs/reference/cli.md) · [Mã thoát](docs/reference/exit-codes.md) · [Mã từ chối](docs/reference/refusal-codes.md) · [Sổ tay quản trị](docs/reference/governance-handbook.md)
- Phát hành & ký ngoại tuyến: [`release/README.md`](release/README.md)
- Thiết kế: [`docs/design/`](docs/design/)
- Quyết định kiến trúc: [`docs/decisions/`](docs/decisions/)

## Bảo mật, Đóng góp & Giấy phép

- Báo cáo lỗ hổng bảo mật riêng tư theo [SECURITY.md](SECURITY.md).
- Đóng góp theo Developer Certificate of Origin (`git commit -s`); xem [CONTRIBUTING.md](CONTRIBUTING.md) và [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Lõi, server và các binary dùng [Apache-2.0](LICENSE). Crate SDK và plugin dùng [MIT](LICENSE-MIT) hoặc [Apache-2.0](LICENSE), tùy chọn.
- Tên Corroborant theo [chính sách thương hiệu](TRADEMARKS.md).
