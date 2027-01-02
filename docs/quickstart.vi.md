# Hướng dẫn bắt đầu nhanh Corroborant (Tiếng Việt)

Corroborant cung cấp governance kernel cục bộ, trình phân tích thành phần phần mềm (SCA) chạy
trong sandbox WebAssembly (`crates.io`, `npm`, `Go`, `PyPI`), xuất SBOM tất định (CycloneDX
1.7/1.6 và SPDX 2.3), đối chiếu advisory (OSV, KEV, EPSS), xếp hạng rủi ro (`corro.risk-order`
v1), cùng chuỗi bằng chứng và chuỗi audit chống giả mạo.

## Yêu cầu

- Toolchain Rust được ghim trong `rust-toolchain.toml` (kèm target `wasm32-wasip2`).
- `wasm-tools` (`cargo install --locked wasm-tools --version 1.264.0`) để đóng gói component WASM.

## 1. Build CLI và plugin bundle cho môi trường phát triển

```sh
cargo build --locked -p corro -p corro-server -p corro-agent
cargo xtask build-plugins --dev-key
```

Lệnh `build-plugins --dev-key` tạo khóa ký dev và trust root tại `target/dev-keys/` và cài cả hai
bundle đã ký (`corro-engine-sca` và `corro-engine-static`) vào `target/plugins/`.

Với bản phát hành chính thức, bỏ `--dev-key` và ký digest in ra ngoại tuyến trên hardware token
(xem [`release/README.md`](../release/README.md)).

## 2. Khởi tạo store cục bộ và chấp nhận AUP

```sh
corro init
corro aup show
```

`corro init` sinh khóa Ed25519 cục bộ (quyền `0700`/`0600` trên Unix), tạo SQLite store, ghi nhận
isolation boundary, hiển thị chính sách sử dụng hợp lệ (AUP) và yêu cầu chấp nhận. Không cần mạng.

## 3. Tạo engagement và kiểm thử scope

```sh
cd /path/to/your-project
corro engagement new --local-quickstart
corro scope test ./       # exit 0: allowed
corro scope test /etc     # exit 5: scope-not-allowed
```

`scope test` kiểm tra thử bộ khớp scope mà không phân giải DNS hay chạy công cụ nào.

## 4. Nhập hoặc đồng bộ dữ liệu advisory

Nhập ngoại tuyến:

```sh
corro vuln import --source osv ./osv-npm-all.zip
corro vuln import --source kev ./known_exploited_vulnerabilities.json
corro vuln import --source epss ./epss_scores-current.csv.gz
corro vuln status
```

Hoặc đồng bộ trực tuyến (chỉ HTTPS):

```sh
corro vuln sync --source osv --source kev --source epss
```

Mọi catalogue thiếu luôn được công bố trong báo cáo độ phủ và xếp hạng; cổng CI phụ thuộc vào
catalogue thiếu không bao giờ trả về `0`.

## 5. Chạy scan có quản trị và xuất artifact

```sh
corro scan ./
corro findings list
corro findings list --format json
corro sbom export --format cyclonedx --out sbom.cdx.json
corro sbom export --format spdx --out sbom.spdx.json
```

Dùng trong pipeline CI:

```sh
corro gate ci ./ --fail-at high --strict-coverage --format sarif --out results.sarif
```

Xem [`docs/reference/exit-codes.md`](reference/exit-codes.md) cho bảng mã thoát ổn định
(`0`–`6`), [`docs/reference/refusal-codes.md`](reference/refusal-codes.md) cho mã từ chối của
gate, và [`docs/reference/cli.md`](reference/cli.md) cho tài liệu đầy đủ các lệnh CLI.

## 6. Xác minh chuỗi bằng chứng và audit

```sh
corro evidence verify
corro evidence anchor --out anchor.json
corro evidence verify --anchor anchor.json
corro audit verify
```

Nếu chuỗi bằng chứng hoặc chuỗi audit bị sửa, xóa hoặc cắt đuôi, Corroborant in cảnh báo
`CRITICAL:` ra stderr (kể cả khi bật `--quiet`), ghi `evidence.tamper_detected`, và thoát với mã
`6`.

## 7. Quản lý retention

```sh
corro retention status
corro retention load-policy ./signed-retention-policy.json
corro retention run
```

Thời gian lưu giữ lớn hơn hoặc bằng mức sàn của từng class luôn hợp lệ. Muốn rút ngắn dưới mức
sàn cần policy đã ký bởi Administrator (hash domain `corro.retention-policy.v1`). Dữ liệu
`custody` không bao giờ bị xóa bởi lệnh `retention run` thông thường. Việc hết hạn toàn chuỗi chỉ
được thực hiện sau 7+ năm kể từ mọi liên kết bằng tombstone và checkpoint đã ký
(`corro governance expire-chain`). Xem thêm các mẫu cấu hình tại `examples/config/*.toml`.
