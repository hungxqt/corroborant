# Corroborant

[![CI](https://github.com/hungxqt/corroborant/actions/workflows/ci.yml/badge.svg)](https://github.com/hungxqt/corroborant/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hungxqt/corroborant?label=release)](https://github.com/hungxqt/corroborant/releases/latest)
[![License](https://img.shields.io/badge/license-Apache--2.0%20%7C%20MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.98%2B-orange.svg)](rust-toolchain.toml)

Nền tảng đánh giá an ninh có quản trị, local-first. Mục tiêu: mọi kết quả đều chứng minh được,
không chỉ được phát hiện; mỗi tuyên bố dựa trên bằng chứng đã niêm phong, tái lập được, nằm trong
phạm vi và khung thời gian đã cấp phép.

[English](README.md)

## Tính năng chính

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
- **Quản trị vòng đời lưu giữ & dữ liệu**: Mức sàn theo từng class, ghi đè bằng policy đã ký
  bởi Administrator (`corro.retention-policy.v1`), legal hold kiểu fail-closed, xuất dữ liệu tất
  định theo chủ thể, xóa chỉ bảng dẫn xuất (không bao giờ sửa chuỗi bằng chứng/audit) và hết hạn
  toàn chuỗi sau 7 năm qua tombstone + checkpoint có chữ ký.
- **Máy chủ nhóm tự host & vận hành fleet phòng thủ**: `corro-server` tùy chọn (PostgreSQL
  Row-Level Security, xác thực OIDC/Ed25519, đồng bộ có chữ ký, CSAF/OpenVEX, chiến dịch re-test,
  transactional outbox, mô phỏng sự kiện tổng hợp ngoại tuyến) và `corro-agent` (gRPC mTLS qua
  `tonic` + `rustls`, enrollment một lần, thu hồi chứng chỉ, rollout canary kèm auto-halt, tương
  quan sự cố dạng event-sourced, phản ứng phòng thủ có đảo ngược bắt buộc và đánh giá cloud posture
  chỉ đọc theo allowlist).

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
| `corro` | Binary CLI chính kết nối handler, config, store, pipeline, plugin host, MCP stdio host và IDE SARIF server |
| `corro-server` | Máy chủ nhóm tự host tùy chọn HTTP/JSON (`axum`/`tower`/`sqlx`), dịch vụ gRPC mTLS cho fleet (`tonic`), xác thực OIDC/Ed25519, đồng bộ có chữ ký và phục vụ Web UI |
| `corro-agent` | Agent runtime phòng thủ cho fleet (`tonic` + `rustls` mTLS), enrollment một lần, telemetry có chữ ký chuẩn hóa, health beacon và xác minh cập nhật chống hạ cấp |
| `corro-kernel` | Xác thực, phân quyền Cedar, AUP, engagement, project, scope, window, RoE, gate (`Permit<A>`), claim, reachability verdict, SLA, báo cáo, quản trị, quy tắc fleet/sự cố/phản ứng/cloud/erasure, chuỗi bằng chứng & audit |
| `corro-engine-sca` | Trình phân tích SCA `wasm32-wasip2` (`Cargo`, `npm`, `Go`, `PyPI`) |
| `corro-engine-static` | Trình phân tích chất lượng mã tĩnh, IaC và fingerprint bí mật `wasm32-wasip2` |
| `corro-plugin-host` | Sandbox Wasmtime component model, giới hạn tài nguyên, xác thực chữ ký và hợp đồng plugin |
| `corro-plugin-sdk` | Hợp đồng WIT và kiểu dữ liệu SDK dùng chung với plugin |
| `corro-advisory` | Bộ parser OSV/KEV/EPSS, đồng bộ HTTPS, so khớp phiên bản, khử alias và xếp hạng rủi ro |
| `corro-pipeline` | Một đường thực thi duy nhất, thu thập file, xử lý archive/OCI/SARIF/SBOM ngoài, reachability, provenance manifest và hàng đợi job |
| `corro-export` | Xuất tất định CycloneDX 1.7/1.6, SPDX 2.3/3.0.1, SARIF 2.1.0, báo cáo HTML/Markdown/JSON, chấm điểm chất lượng SBOM và JSON chuẩn hóa |
| `corro-store` / `corro-store-sqlite` / `corro-store-postgres` | Hợp đồng trait lưu trữ, bộ test conformance, backend SQLite cục bộ và backend PostgreSQL Row-Level Security |
| `corro-config` | Schema `corro.toml` đóng, profile, ngưỡng confidence, retention policy có chữ ký và bộ chạy purge |
| `corro-model` | Mã hóa JCS chuẩn hóa, framed SHA-256, timestamp, duration, PURL, từ vựng rủi ro và che giấu bí mật |
| `web/` | Giao diện web chỉ đọc React + TypeScript + Vite được phục vụ bởi `corro-server` |
| `xtask` | Kiểm tra layering, frozen migration, lint mã nguồn, schema, traceability, build plugin, xác thực trust root và đóng gói đa binary tất định |

## Tải bản dựng sẵn (Pre-built Binaries)

Tải gói nén theo hệ điều hành tại [GitHub Releases](https://github.com/hungxqt/corroborant/releases):

| Hệ điều hành | Target | Tệp phát hành |
| --- | --- | --- |
| Linux x86_64 (static musl) | `x86_64-unknown-linux-musl` | `corroborant-<ver>-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 (static musl) | `aarch64-unknown-linux-musl` | `corroborant-<ver>-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `aarch64-apple-darwin` | `corroborant-<ver>-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `x86_64-apple-darwin` | `corroborant-<ver>-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `x86_64-pc-windows-msvc` | `corroborant-<ver>-x86_64-pc-windows-msvc.zip` |

Mỗi gói nén phát hành chứa đủ ba binary sản phẩm (`corro`, `corro-server`, `corro-agent`), hai
plugin phân tích WebAssembly đã ký (`corro-engine-sca`, `corro-engine-static`), tài nguyên Web
Console chỉ đọc (`share/corroborant/web/`), `trusted-keys.json`, giấy phép và SBOM. Bản phát hành
cũng đi kèm `SHA256SUMS` (bao gồm cả gói nén và SBOM), chữ ký không khóa Sigstore/cosign
(`*.sigstore.json`) và SLSA v1 build provenance. Xác minh trước khi sử dụng:

```sh
sha256sum -c SHA256SUMS
cosign verify-blob \
  --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/hungxqt/corroborant/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  <archive>
```

## Build từ mã nguồn

Cần toolchain Rust được ghim trong [`rust-toolchain.toml`](rust-toolchain.toml) (kèm target
`wasm32-wasip2`) và `wasm-tools 1.264.0`:

```sh
cargo install --locked wasm-tools --version 1.264.0
cargo build --locked -p corro -p corro-server -p corro-agent
cargo xtask build-plugins --dev-key
cargo test --workspace --locked
cargo xtask layering
cargo xtask migrations-frozen
cargo xtask lint-sources
cargo xtask schemas
cargo xtask traceability
```

Lệnh `build-plugins --dev-key` tạo khóa ký dev và trust root cục bộ tại `target/dev-keys/`, cài cả
hai bundle đã ký (`corro-engine-sca` và `corro-engine-static`) vào `target/plugins/`. Các bản phát
hành chính thức được ký ngoại tuyến trên hardware token và bị chặn (fail closed) bởi
`cargo xtask release-check --tag vX.Y.Z` cho đến khi có khóa và chữ ký ngoại tuyến (xem
[`release/README.md`](release/README.md)).

Lưu ý phạm vi: Corroborant thuần túy phòng thủ — không hỗ trợ tấn công chủ động, thực thi payload,
đánh cắp thông tin xác thực hay né tránh phát hiện.

## Tài liệu

- Bắt đầu nhanh: [Tiếng Việt](docs/quickstart.vi.md) · [English](docs/quickstart.en.md)
- Tham chiếu: [CLI](docs/reference/cli.md) · [Mã thoát](docs/reference/exit-codes.md) · [Mã từ chối](docs/reference/refusal-codes.md) · [Sổ tay quản trị](docs/reference/governance-handbook.md) · [Vận hành](docs/reference/operations.md)
- Phát hành & ký ngoại tuyến: [`release/README.md`](release/README.md) · [CI/CD & đóng gói](docs/ci-cd.md)
- Thiết kế: [`docs/design/`](docs/design/)
- Quyết định kiến trúc: [`docs/decisions/`](docs/decisions/)

## Bảo mật, Đóng góp & Giấy phép

- Báo cáo lỗ hổng bảo mật riêng tư theo [SECURITY.md](SECURITY.md).
- Đóng góp theo Developer Certificate of Origin (`git commit -s`); xem [CONTRIBUTING.md](CONTRIBUTING.md) và [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Lõi, server và các binary dùng [Apache-2.0](LICENSE). Crate SDK và plugin dùng [MIT](LICENSE-MIT) hoặc [Apache-2.0](LICENSE), tùy chọn.
- Tên Corroborant theo [chính sách thương hiệu](TRADEMARKS.md).
