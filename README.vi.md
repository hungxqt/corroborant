# Corroborant

Nền tảng đánh giá an ninh có quản trị, local-first. Mục tiêu: mọi kết quả đều chứng minh được, không chỉ được phát hiện;
mỗi tuyên bố dựa trên bằng chứng đã niêm phong, tái lập được, nằm trong phạm vi và khung thời gian đã cấp phép.

> Trạng thái: đang xây dựng phase P0 (governance kernel và phân tích thành phần phần mềm cục bộ).
> Chưa sẵn sàng cho môi trường production.

[English](README.md)

## P0 mang lại gì

- `corro init`, `corro engagement new --local-quickstart`, `corro scan ./`: SBOM, danh sách finding xếp theo rủi ro và báo cáo độ phủ trung thực; không cần server, không cần mạng ngoài việc tải dữ liệu advisory.
- Một execution gate có thứ tự (vòng đời, window, scope, rules of engagement, sandbox, audit) với kiểu permit không thể giả mạo.
- Chuỗi bằng chứng chống giả mạo cho mỗi engagement và chuỗi audit cho mỗi boundary.
- Exit code ổn định cho CI: `0` thành công, `1` lỗi runtime, `2` lỗi sử dụng, `3` độ phủ không đầy đủ, `4` có finding vượt ngưỡng, `5` bị từ chối, `6` chuỗi lưu ký không nguyên vẹn.

## Build từ mã nguồn

Cần toolchain Rust được ghim trong `rust-toolchain.toml` (rustup tự cài).

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo xtask layering
```

## Tài liệu

- Bắt đầu nhanh: [Tiếng Việt](docs/quickstart.vi.md) · [English](docs/quickstart.en.md)
- Tham chiếu: [CLI](docs/reference/cli.md) · [Mã thoát](docs/reference/exit-codes.md) · [Mã từ chối](docs/reference/refusal-codes.md) · [Sổ tay quản trị](docs/reference/governance-handbook.md)
- Thiết kế: [`docs/design/`](docs/design/)
- Quyết định: [`docs/decisions/`](docs/decisions/)

## Giấy phép

Lõi, server và các binary dùng [Apache-2.0](LICENSE). Crate SDK và plugin dùng [MIT](LICENSE-MIT) hoặc [Apache-2.0](LICENSE), tùy chọn.
Đóng góp theo Developer Certificate of Origin, xem [CONTRIBUTING.md](CONTRIBUTING.md).
Tên sản phẩm theo [chính sách thương hiệu](TRADEMARKS.md). Báo cáo lỗ hổng: [SECURITY.md](SECURITY.md).
