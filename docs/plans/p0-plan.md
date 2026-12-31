# Kế hoạch triển khai Phase P0 — Corroborant

> P0 = **governance kernel + SCA cục bộ**, bản dùng được đầu tiên. Ba binary: `corro` (CLI), `corro-server`, `corro-agent`. Ở P0 chỉ `corro` có chức năng; hai binary còn lại giữ tên và trả về thông báo phase.
>
> Tài liệu thiết kế đã duyệt (được chép vào `docs/design/` ngay trong commit đầu tiên): `proposal.md`, `proposal-appendix-traceability.md`, `functional-spec.md`. Kế hoạch này sắp xếp công việc theo thiết kế đó, không quyết định lại kiến trúc. Các điểm thiết kế để mở được chốt ở đây và ghi thành ghi chú quyết định `docs/decisions/0001-p0-foundations.md` (R-15).

## Mục lục

1. Phạm vi P0
2. Kiến trúc workspace P0
3. Mô hình dữ liệu P0
4. Phân rã công việc (milestone)
5. Phụ thuộc, giấy phép, toolchain
6. Cổng chất lượng & CI
7. Tiêu chí hoàn thành P0 & kịch bản demo
8. Rủi ro & câu hỏi kỹ thuật mở
9. Đặc tả scaffold cho commit đầu tiên
10. Tóm tắt

---

## 1. Phạm vi P0

### 1.1 Trong phạm vi

Theo roadmap P0 của proposal:

- `corro-kernel`: engagement (scope / window / RoE), execution gate có thứ tự trả về `Permit<A>` (type-state), evidence chain, audit chain theo boundary, authz bằng Cedar với quyết định có thứ tự, acceptable-use theo từng operator, retention cục bộ.
- `corro-store` (trait) + `corro-store-sqlite` + bộ conformance test dùng chung (chạy trên SQLite ở P0; PostgreSQL chạy cùng bộ test từ P1).
- `corro-pipeline`: **một** đường thực thi scan, đi qua hàng đợi job (R-14).
- Module B tối thiểu: inventory từ lockfile (4 ecosystem: crates.io, npm, Go, PyPI), SBOM (CycloneDX 1.7 / 1.6 JSON, SPDX 2.3 JSON), catalogue advisory cục bộ (OSV + KEV + EPSS, import offline và sync theo lệnh), matching, **risk-ordering policy v1** có version và `rank_explanation` cho từng mục, coverage disclosure trung thực.
- `corro`: `init`, `aup`, `engagement`, `scope test`, `scan`, `sbom export`, `findings list`, `gate ci`, `vuln`, `evidence`, `audit`, `retention`, `config`, `exit-codes`; exit code ổn định.
- Canonical encoding do sản phẩm sở hữu, pinned: JCS (RFC 8785, profile số nguyên), SHA-256 có khung length-prefixed + domain-separated, RFC 3339 UTC 6 chữ số phân giây, ISO 8601 duration.
- Retention cục bộ: `retention_class` gán lúc ghi, mức sàn, purge job idempotent, raw output và log 30 ngày, rút ngắn cần policy ký + audit entry.
- Sandbox P0: analyzer SCA là WebAssembly component (`wasm32-wasip2`) chạy trong Wasmtime với fuel, giới hạn bộ nhớ, deadline theo epoch, không có quyền mạng/FS. Không có helper out-of-process ở P0.

### 1.2 Ngoài phạm vi P0

| Hạng mục | Phase |
| --- | --- |
| PostgreSQL + RLS, `corro-server`, web UI, sync signed event log, `corro push`, neo RFC 3161 | P1 |
| Findings triage (đồ thị trạng thái, comment, assign, re-test), SLA, report render, provenance đầy đủ | P1 |
| SAST / secret / IaC, project & lịch sử chất lượng, reachability, AI-assist qua MCP, confidence bar config | P1 |
| Quét archive và container image, import SBOM bên ngoài, quét licence, SBOM quality score, SPDX 3.0.1 | P1 |
| Continuous monitoring advisory (lịch sync, reconciliation, advisory hit present→absent→retracted, CSAF, retraction có chữ ký), OpenVEX | P2 |
| Re-test campaign, notification outbox, remote-write journal, fair scheduling, leader election | P2 |
| Nhóm tấn công (gói riêng đã ký), kill switch, OS sandbox cho helper | P3 |
| Fleet agent (`corro-agent`), detection, response, cloud posture, legal hold/erasure/export đầy đủ, hết hạn chuỗi 7 năm | P4 |

### 1.3 Năng lực (C*) trong P0

| Năng lực | Mức ở P0 | Phần còn lại |
| --- | --- | --- |
| C1 Engagement | Đầy đủ, trừ offensive RoE | Offensive RoE (INV-8) → P3 |
| C2 Execution gate + sandbox | Đầy đủ cho đường WASM; P0 không spawn tiến trình con | Posture enqueue-only của server → P1; OS sandbox + egress permit → P3 |
| C3 SCA & SBOM | Thư mục nguồn, 4 ecosystem, CycloneDX/SPDX, coverage | Archive, image, licence, quality score, import SBOM → P1 |
| C4 Vulnerability intelligence | Import/sync theo lệnh, union, alias winner, revision đơn điệu, đếm partial | Continuous monitoring, advisory hit, retraction ký → P2 |
| C8 Findings | Chỉ danh tính ổn định + liệt kê (trạng thái `new`) | Triage → P1 |
| C10 Evidence custody | Seal idempotent, chuỗi, verify tăng tiến có checkpoint, head ký ed25519, anchor xuất ra file | RFC 3161, export/import chuỗi → P1 |
| C11 Audit | Đầy đủ (local) | Postgres per-boundary lock → P1 |
| C14 Provenance | Run manifest + producer manifest cho pipeline SCA | Nhiều producer, scanner bên thứ ba → P1 |
| C23 Identity / authz / AUP | Identity cục bộ, quyết định có thứ tự (Cedar), AUP theo operator | SSO/federation, credential server → P1 |
| C24 Data governance | Retention class, mức sàn, purge, kiểm legal hold fail-closed | Lệnh hold/erasure/export → P4 |
| C25 CLI & CI gate | Đầy đủ cho SCA | — |

Không có trong P0: C5, C6, C7, C9, C12, C13, C15–C22.

### 1.4 Quy tắc P0 phải cưỡng chế đầy đủ

`INV-2, INV-3, INV-4, INV-5, INV-6, INV-7, INV-9, INV-10, INV-11, INV-12, INV-13, INV-14, INV-15, INV-16, INV-17, INV-18, INV-20, INV-21, INV-22, INV-23, INV-46, INV-47, INV-48, INV-50, INV-51, INV-52, INV-89, INV-91, INV-94, INV-96, INV-98, INV-99, INV-102`, và `R-1, R-2, R-6, R-10, R-11, R-12, R-14, R-16, R-19, R-20`.

Ghi chú cách cưỡng chế ở P0:

- `INV-11`: P0 không có code nào spawn tiến trình; arch-lint cấm `std::process::Command` trong mọi crate sản phẩm (xtask được miễn).
- `INV-12/13`: sandbox là Wasmtime; probe thất bại ⇒ `Refusal{sandbox-unavailable | resource-limits-unavailable}`; scheduler cục bộ không claim job khi probe thất bại.
- `INV-47`: "báo động không tắt được" ở P0 là cảnh báo critical trên stderr, không bị `--quiet` chặn, kèm exit `6`; kênh thông báo đầy đủ là phần của `INV-86` (P2).
- `INV-48`: phát hiện cắt đuôi bằng anchor xuất ra file (`corro evidence anchor`) và bằng head chuỗi bằng chứng được ghi vào audit chain sau mỗi scan.
- `INV-102`: gate cục bộ là gate duy nhất; gate phía server dùng lại đúng crate kernel ở P1.

### 1.5 Quy tắc cưỡng chế một phần ở P0 (phần còn lại theo phase)

| Quy tắc | Phần có ở P0 | Hoàn thiện ở |
| --- | --- | --- |
| INV-19 | Không có đường retraction nào: affected set là hợp của mọi revision | P2 (retraction chỉ bằng tài liệu ký) |
| INV-37 | Danh tính finding theo (engagement, dedup key) | P1 (optimistic concurrency khi triage) |
| INV-49 | Chỉ ký head nguyên vẹn, khác rỗng (ed25519 cục bộ) | P1 (neo RFC 3161) |
| INV-59, INV-60 | Manifest canonical có hash; định nghĩa "complete coverage" cho chiều SCA | P1 |
| INV-86 | Cảnh báo CLI bắt buộc | P2 (kênh thông báo) |
| INV-90 | Credential lưu dạng hash khóa công khai; private key không vào DB | P1 (xoay = thu hồi, federation) |
| INV-92 | Purge kiểm legal hold, checker lỗi ⇒ không xóa | P4 (lệnh hold, erasure) |
| INV-93 | Một pipeline duy nhất | P1 (parity test local vs server) |
| INV-95 | Mọi hàng mang `boundary_id`, mọi API store bắt buộc `BoundaryId` | P1 (RLS) |
| INV-97 | SBOM, finding, kết quả gate đều có evidence + provenance | P1+ cho các loại kết quả mới |
| INV-100 | Coverage cho chiều SCA | P1 (reachability, SAST), P2 (campaign) |
| INV-104 | Retention class, mức sàn, purge, redactor cho log/evidence | P3 (dữ liệu tấn công), P4 (erasure) |
| INV-105 | Job id tất định, idempotency key, ghi terminal có fencing | P2 (remote-write journal) |
| R-13 | Trait + conformance trên SQLite | P1 (PostgreSQL chạy cùng bộ test) |
| R-15 | Bảng exit code, mã refusal, risk-order doc sinh từ code + doc-sync test | P1+ |

### 1.6 Quy tắc để lại cho phase sau

| Phase | Quy tắc |
| --- | --- |
| P1 | INV-1, INV-24–29, INV-30–36, INV-38–40, INV-42–45, INV-53, INV-54, INV-61–64, R-3, R-4, R-5, R-8, R-17 |
| P2 | INV-41, INV-55–58, INV-85, INV-87, INV-88, R-9 |
| P3 | INV-8, INV-65–73, INV-103, R-7 (kill switch), R-18 |
| P4 | INV-75–84, R-7 (response halt) |

---

## 2. Kiến trúc workspace P0

### 2.1 Danh sách crate và quy tắc phân tầng

Quy tắc phân tầng nằm ở **một nơi**: `arch/layering.toml`. Test `xtask/tests/layering.rs` và lệnh `cargo xtask layering` đọc file này; CI thất bại khi có cạnh phụ thuộc nội bộ không được liệt kê, chu trình, nhãn licence sai, crate ngoài bị cấm, hoặc vượt ngân sách binary.

| Crate | Licence | Trách nhiệm | Được phụ thuộc (nội bộ) | Cấm (ngoài) |
| --- | --- | --- | --- | --- |
| `corro-model` | Apache-2.0 | Kiểu domain, canonical encoding (JCS, khung SHA-256, thời gian, duration), ID tất định, từ vựng rủi ro (R-2), `risk_order` v1, redactor | — | tokio, reqwest, hyper, sqlx, wasmtime, cedar-policy |
| `corro-plugin-sdk` | MIT OR Apache-2.0 | Contract WIT `corroborant:sca@0.1.0` + kiểu Rust thuần cho analyzer | — | tokio, reqwest, hyper, sqlx, wasmtime |
| `corro-engine-sca` | MIT OR Apache-2.0 | Parser lockfile (thuần tính toán), build thành component `wasm32-wasip2` | sdk | tokio, reqwest, hyper, sqlx, wasmtime |
| `corro-store` | Apache-2.0 | Trait `Store` + `WorkQueue`, `UnitOfWork`, lỗi | model | reqwest, hyper, wasmtime |
| `corro-store-sqlite` | Apache-2.0 | Backend SQLite (sqlx), migrator forward-only | model, store | reqwest, hyper, wasmtime |
| `corro-store-conformance` | Apache-2.0 | Bộ test hành vi chung cho mọi backend (dev-only) | model, store | — |
| `corro-kernel` | Apache-2.0 | Gate, `Permit`, scope, window, RoE, engagement lifecycle, authz (Cedar), AUP, evidence, audit, data governance | model, store | tokio, reqwest, hyper, sqlx, wasmtime |
| `corro-config` | Apache-2.0 | Cấu hình typed, profile, validator (skew, retention floor) | model, kernel | reqwest, hyper, sqlx, wasmtime |
| `corro-plugin-host` | Apache-2.0 | Registry plugin ký, Wasmtime host, `SandboxProbe`, chạy analyzer bằng `Permit` | model, kernel, sdk | reqwest, hyper, sqlx |
| `corro-advisory` | Apache-2.0 | Catalogue (OSV/KEV/EPSS), import/sync, so sánh version, matching | model, store | wasmtime |
| `corro-export` | Apache-2.0 | CycloneDX, SPDX, SARIF, JSON canonical | model | tokio, reqwest, hyper, sqlx, wasmtime |
| `corro-pipeline` | Apache-2.0 | Một đường scan: acquire → detect → analyze → SBOM → match → prioritise → derive → seal | model, store, kernel, plugin-host, advisory, export | reqwest, hyper |
| `corro` | Apache-2.0 | Binary CLI + lib (cây lệnh, exit code) | model, config, store, store-sqlite, kernel, plugin-host, advisory, export, pipeline | — |
| `corro-server` | Apache-2.0 | Stub P0 (P1: server) | model, config, store, kernel, pipeline, export | — |
| `corro-agent` | Apache-2.0 | Stub P0 (P4: agent) | model, config | — |
| `corro-testkit` | Apache-2.0 | Clock cố định, timestamp, golden helper (chỉ dev-dependency) | model | — |
| `xtask` | Apache-2.0 | Arch-lint, build plugin, kiểm migration, schema | — | — |

Luật bổ sung (CI cưỡng chế qua `layering.toml` vì mọi cạnh không liệt kê đều bị cấm):

- Engine (`corro-engine-*`) chỉ phụ thuộc `corro-plugin-sdk`. Không crate nào phụ thuộc engine; engine chỉ chạy qua plugin host (R-14: không có đường in-process thứ hai).
- Chỉ binary phụ thuộc adapter lưu trữ (`corro-store-sqlite`); kernel và pipeline chỉ thấy trait.
- dev-dependency được dùng thêm các crate trong `dev` (testkit, conformance, sqlite cho integration test); cạnh dev không tính vào phát hiện chu trình.
- Ngân sách binary sản phẩm `product_binaries = 4` (R-19); hiện dùng 3.
- `unsafe_code = "forbid"` toàn workspace ở P0.

Lý do tách `corro-advisory` khỏi nhóm engine: nó ghi vào store (catalogue), mà thiết kế cấm engine chạm store; vì vậy nó là dịch vụ host-side thuộc lõi (Apache-2.0). Phần parse dữ liệu target (lockfile do người khác viết, đầu vào không tin cậy) nằm trong engine chạy sandbox.

### 2.2 Governance kernel: kiểu công khai và trait

Kernel P0 đồng bộ với `Store` qua `async fn` trong trait (RPITIT, không cần runtime). Chữ ký mục tiêu sau M3 (scaffold có bản đồng bộ tối thiểu, xem §9):

```rust
// corro-kernel::action — tập hành động đóng; chỉ kernel định nghĩa được
mod sealed { pub trait Sealed {} }
pub trait Action: sealed::Sealed + Send + Sync + 'static {
    const NAME: &'static str;              // "sca.analyze"; tool family = phần trước dấu '.' (INV-7)
}
pub enum ScaAnalyze {}                     // P0 chỉ có hành động này
pub fn tool_family_of(action_name: &str) -> &str;

// corro-kernel::permit — token nhận vào, không tạo được ngoài kernel (INV-96)
#[must_use]
pub struct Permit<A: Action> { /* engagement, target, admitted_at, audit_seq, PhantomData<fn() -> A> — tất cả private */ }
impl<A: Action> Permit<A> {
    pub(crate) fn new(..) -> Self;        // chỉ gate.rs gọi (arch-lint grep)
    pub fn engagement(&self) -> &EngagementId;
    pub fn target(&self) -> &Target;
    pub fn admitted_at(&self) -> UtcTimestamp;
    pub fn audit_seq(&self) -> u64;
    pub fn action_name(&self) -> &'static str;
}
// Không Clone/Copy/Default/Deserialize. Runner nhận Permit theo giá trị ⇒ một permit = một lần chạy.

// corro-kernel::authz — quyết định có thứ tự (INV-89), cũng trả token không giả được
pub struct Authorization<A: Action> { /* private */ }
pub enum AuthzStep { Authenticated, KnownCredentialKind, BootstrapOnlyForDeploymentOperator,
    SsoSatisfied, MembershipIfRequired, RecoveryCredentialAllowlist, PlatformOnlyRequiresBootstrap,
    RoleHoldsPermission }
pub struct Authorizer { /* cedar_policy::PolicySet built-in, hash của policy set */ }
impl Authorizer {
    pub fn decide<A: Action>(&self, principal: &Principal, credential: &Credential,
        resource: &ResourceRef) -> Result<Authorization<A>, Refusal>;
    pub fn decide_operation(&self, principal: &Principal, credential: &Credential,
        op: Operation, resource: &ResourceRef) -> Result<Authorized, Refusal>; // lệnh không chạy công cụ
}

// corro-kernel::aup — INV-91, R-6
pub struct AcceptableUse { pub version: &'static str, pub sha256: Digest32, pub text: &'static str }
pub fn require_current_acceptance(acceptances: &[AupAcceptance], principal: &PrincipalId,
    boundary: &BoundaryId, current: &AcceptableUse) -> Result<(), Refusal>;

// corro-kernel::window — một rule duy nhất (INV-6, R-1)
pub const MAX_SKEW_SECONDS: u32 = 300;
pub struct SkewTolerance(u32);             // mặc định 0
pub enum WindowBound { At(UtcTimestamp), Open }   // Open phải viết tường minh trong policy
pub struct AuthorizationWindow { pub start: WindowBound, pub end: WindowBound }
impl AuthorizationWindow { pub fn check(&self, now: UtcTimestamp, skew: SkewTolerance) -> Result<(), RefusalReason>; }

// corro-kernel::roe
pub struct RulesOfEngagement { /* tool_families: BTreeSet<String> (không rỗng), blackouts: Vec<Blackout> */ }
pub struct Blackout { pub start: UtcTimestamp, pub end: UtcTimestamp }

// corro-kernel::scope — thuần, không I/O (INV-2, INV-3)
pub enum Target { Domain(DomainName), Ip(IpAddr), Cidr(Cidr), Url(UrlTarget),
    Repository(RepoRef), Image(ImageRef), CloudAccount(CloudAccount), Process(String) }
pub enum ScopeEntry { Valid(Pattern), Malformed { raw: String, error: ScopeParseError } }
pub struct Scope { pub allow: Vec<ScopeEntry>, pub deny: Vec<ScopeEntry> }
pub enum ScopeDecision { Allowed { allow_index: usize }, Denied { deny_index: usize }, NotAllowed }
impl Scope { pub fn decide(&self, target: &Target) -> ScopeDecision; }

// corro-kernel::gate — một gate có thứ tự (INV-9, INV-10, INV-12, INV-13)
pub enum GateStep { Lifecycle, Window, Scope, ToolFamily, Blackout, Sandbox, Audit } // thứ tự khai báo = thứ tự đánh giá
pub enum TargetBinding { Live(Target), Artifact(Target) }   // Artifact bỏ bước Scope, giữ mọi bước khác
pub struct EngagementSnapshot { pub id, pub status, pub window, pub scope, pub roe }
pub trait SandboxProbe { fn probe(&self) -> Result<(), RefusalReason>; }
pub trait GateAudit {
    fn record_allow(&mut self, d: &GateDecision) -> impl Future<Output = Result<u64, AuditFailure>> + Send;   // phải commit
    fn record_refusal(&mut self, d: &GateDecision) -> impl Future<Output = Result<(), AuditFailure>> + Send; // best-effort
}
pub struct ExecutionGate { skew: SkewTolerance }
impl ExecutionGate {
    pub async fn admit<A: Action>(&self, auth: Authorization<A>, engagement: &EngagementSnapshot,
        binding: &TargetBinding, now: UtcTimestamp, sandbox: &dyn SandboxProbe,
        audit: &mut impl GateAudit) -> Result<Permit<A>, Refusal>;
}

// corro-kernel::refusal — lỗi, không bao giờ là giá trị dễ nhầm là cho phép
#[non_exhaustive] pub enum RefusalReason { /* mã kebab-case ổn định, xem bảng dưới */ }
pub struct Refusal { reason: RefusalReason }   // impl std::error::Error; step() suy ra từ reason
impl Refusal { pub fn code(&self) -> &'static str; pub fn reason(&self) -> RefusalReason; pub fn step(&self) -> RefusalStep; }
// RefusalStep (M3) = GateStep ∪ {Authz(AuthzStep), AcceptableUse, Engagement, Plugin, Retention}
```

Scaffold (§9.4) có bản đồng bộ của `admit` (không `Authorization`, `GateAudit` đồng bộ, `Refusal::step()` trả `GateStep`); M3 chuyển sang chữ ký trên.

Thứ tự kiểm tra trong `admit` (dừng ở từ chối đầu tiên): 1 lifecycle (chỉ `draft|active`) → 2 window (± skew ở cạnh có giới hạn) → 3 scope (deny trước; bỏ qua khi `Artifact`) → 4a tool family → 4b blackout (blackout được nới rộng thêm skew ở hai cạnh, để dung sai không bao giờ thu hẹp lệnh cấm) → 5 sandbox + limit → 6 audit cho allow (commit lỗi ⇒ `audit-unavailable`). Từ chối được trả về bất kể việc ghi audit của nó thành công hay không (INV-10). Authz (INV-89) và AUP (INV-91) chạy **trước** gate: không lấy được `Authorization<A>` thì không gọi được `admit`.

Thứ tự trong authz (mỗi bước chỉ bỏ bớt quyền): authenticated (khóa cục bộ nạp được và fingerprint khớp credential đã enrol, chưa thu hồi) → credential kind đã biết (`local-key`, `bootstrap-local`) → bootstrap chỉ cho Deployment Operator → SSO (local: "không yêu cầu", ghi vào trace) → membership → recovery credential trong allowlist đóng → hành động platform-only cần bootstrap → Cedar: role có permission. Policy set Cedar P0 là built-in, có version, hash ghi vào audit.

Mã refusal ổn định P0 (bảng sinh từ code thành `docs/reference/refusal-codes.md`, doc-sync test so sánh):

| Bước | Mã |
| --- | --- |
| authz | `unauthenticated`, `unknown-credential-kind`, `bootstrap-requires-deployment-operator`, `sso-required`, `membership-required`, `recovery-credential-not-allowed`, `platform-only-requires-bootstrap`, `permission-denied` |
| AUP | `acceptable-use-not-accepted` |
| engagement | `retest-authorisation-incomplete` (INV-5, lúc activate), `engagement-transition-invalid` |
| gate | `engagement-not-executable`, `window-not-started`, `window-ended`, `scope-denied`, `scope-not-allowed`, `tool-family-not-permitted`, `blackout-active`, `sandbox-unavailable`, `resource-limits-unavailable`, `audit-unavailable` |
| plugin | `plugin-signature-invalid`, `plugin-contract-mismatch` |
| retention | `retention-policy-unsigned`, `retention-below-floor` |

**Scope matcher (M3)**, tất cả là hàm thuần trên dữ liệu đã chuẩn hóa:

- Domain: chuẩn hóa bằng `url::Host::parse` (IDNA → A-label, chữ thường); `*.example.com` khớp sub-domain mọi cấp, không khớp apex.
- IP: IPv4-mapped IPv6 (`::ffff:a.b.c.d`) chuẩn hóa thành IPv4.
- CIDR: allow cần target nằm trọn trong và cùng address family; deny khớp khi giao nhau.
- URL: scheme + host + effective port + path-prefix theo segment (`/apple` không khớp `/applesauce`); bỏ query và fragment. Target URL cũng được so với entry domain/IP/CIDR qua host của nó.
- Repository: đường dẫn cục bộ so theo containment sau khi pipeline đã canonicalize (thao tác FS nằm ở acquisition, không ở matcher); Windows và macOS so không phân biệt hoa thường, Linux phân biệt; URL repository HTTPS so khớp chính xác sau chuẩn hóa (host chữ thường, bỏ `.git`).
- Image: tham chiếu không có registry chuẩn hóa về `docker.io/library/<name>`; entry không tag/digest khớp mọi tag/digest của repository đó; entry có tag hoặc digest khớp chính xác.
- Cloud account: `<provider>:<account-id>` khớp chính xác. Process: id mờ khớp chính xác.
- Entry lỗi cú pháp được giữ lại dạng `Malformed`: ở deny thì khớp mọi target, ở allow thì không cấp gì. `engagement new` in cảnh báo cho từng entry lỗi.

### 2.3 Store abstraction và bản SQLite

```rust
// corro-store
pub struct UnitOfWork { writes: Vec<Write> }          // áp theo thứ tự chèn
pub enum Write {                                      // biến thể P0, mỗi aggregate có expected_version
    PutBoundary(BoundaryRecord), PutPrincipal(..), PutCredential(..), PutAupAcceptance(..),
    PutEngagement { record: EngagementRecord, expected_version: Option<u64> },
    SetEngagementStatus { engagement, expected_version, status },
    AppendEvidence { engagement, expected_head: Option<ChainHead>, link: EvidenceLink },
    PutEvidenceCheckpoint(..), PutBlob { blake3, sha256, bytes, retention_class },
    PutScanRun(..), PutProducerManifest(..), PutComponents(..), PutCoverage(..),
    PutMatches(..), UpsertFindings(..), PutRanking(..),
    PutAdvisoryRevision(..), PutKev(..), PutEpss(..), PutSyncRun(..),
    EnqueueJob(JobSpec), PutRetentionPolicy(..), PurgeBlobContent { blake3 },
}
pub enum Statement { Write(Write), AppendAudit(AuditDraft) }   // audit luôn là statement cuối (INV-52)

pub trait Store: Send + Sync {
    fn commit(&self, b: &BoundaryId, work: UnitOfWork, audit: AuditDraft)
        -> impl Future<Output = Result<CommitReceipt, StoreError>> + Send;
    fn append_audit(&self, b: &BoundaryId, audit: AuditDraft)       // dùng cho refusal (best-effort)
        -> impl Future<Output = Result<CommitReceipt, StoreError>> + Send;
    fn evidence_head(&self, b: &BoundaryId, e: &EngagementId) -> impl Future<Output = Result<Option<ChainHead>, StoreError>> + Send;
    fn evidence_links(&self, b: &BoundaryId, e: &EngagementId, from_seq: u64, limit: u32) -> impl Future<Output = Result<Vec<EvidenceLink>, StoreError>> + Send;
    fn audit_links(&self, b: &BoundaryId, from_seq: u64, limit: u32) -> impl Future<Output = Result<Vec<AuditLink>, StoreError>> + Send;
    fn get_engagement(&self, b: &BoundaryId, e: &EngagementId) -> impl Future<Output = Result<Option<EngagementRecord>, StoreError>> + Send;
    fn get_blob(&self, b: &BoundaryId, blake3: &Blake3Digest) -> impl Future<Output = Result<Option<Blob>, StoreError>> + Send;
    // + các truy vấn đọc P0: list_engagements, scan_run, components, matches, findings, rankings,
    //   advisory_affected(ecosystem, name), kev(cve), epss(cve), catalogue_status, legal_holds, retention_due
}
pub trait WorkQueue: Send + Sync {
    fn claim(&self, worker: &WorkerId, kinds: &[JobKind], lease: Duration, now: UtcTimestamp)
        -> impl Future<Output = Result<Option<ClaimedJob>, StoreError>> + Send;  // tăng fencing_token
    fn complete(&self, b: &BoundaryId, job: &JobId, fencing_token: u64, outcome: JobOutcome,
        work: UnitOfWork, audit: AuditDraft) -> impl Future<Output = Result<CommitReceipt, StoreError>> + Send; // token cũ ⇒ StoreError::Fenced
}
pub enum StoreError { Conflict { entity, expected, found }, Fenced, NotFound(String), Unavailable(String), Integrity(String) }
```

Mọi API nhận `&BoundaryId` (không thể truyền boundary rỗng: kiểu đã kiểm). Không có API ghi nào bỏ qua audit; refusal dùng `append_audit` riêng.

`corro-store-sqlite`:

- `sqlx 0.9.1` (`default-features = false`, features `runtime-tokio`, `sqlite-bundled`); truy vấn runtime `sqlx::query`, không dùng macro compile-time.
- PRAGMA mỗi kết nối: `journal_mode = WAL`, `synchronous = FULL`, `foreign_keys = ON`, `busy_timeout = 5000`, `trusted_schema = OFF`.
- Mọi commit dùng `BEGIN IMMEDIATE`; audit link tính trong cùng transaction: đọc head boundary, `corro_model::audit::link(prev, draft)`, insert, rồi `COMMIT`.
- Evidence append: kiểm `expected_head` khớp head hiện tại trong transaction, có `UNIQUE(boundary_id, engagement_id, seq)`; không khớp ⇒ `StoreError::Conflict`, kernel đọc lại head và re-chain (tối đa 8 lần), đọc head lỗi ⇒ seal lỗi, không bao giờ fork với predecessor rỗng (INV-46).
- Job claim: `UPDATE job SET state='leased', lease_owner=?, lease_expires_at=?, fencing_token=fencing_token+1 WHERE id = (SELECT id ... ORDER BY not_before, id LIMIT 1) RETURNING ...`; terminal write có điều kiện `fencing_token = ?`.
- Migrator riêng (không dùng macro của sqlx): migration nhúng bằng `include_str!`, bảng `corro_migrations(version, name, sha256, applied_at)`; từ chối mở DB khi migration đã áp có SHA-256 khác (bị sửa) hoặc DB có version cao hơn binary (fail-closed).

### 2.4 Canonical encoding (`corro-model`)

| Thứ | Quy định |
| --- | --- |
| JSON canonical | Profile `corro-jcs-1` = RFC 8785 giới hạn số nguyên trong `[-(2^53-1), 2^53-1]`; số thực bị từ chối (`CanonError::NonIntegerNumber`). Tên thành viên sắp theo **UTF-16 code unit** như RFC 8785 §3.2.3; schema của sản phẩm chỉ dùng khóa ASCII `[a-z0-9_]` nên thứ tự này trùng thứ tự code point mà proposal nêu. Escape: `\"`, `\\`, `\b \f \n \r \t`, ký tự `< 0x20` khác thành `\u00xx` chữ thường; mọi ký tự khác giữ nguyên UTF-8. Độ sâu tối đa 128. Decoder strict (M1) từ chối khóa trùng, BOM, khoảng trắng thừa ở bản ghi cần canonical. |
| Giá trị thập phân | Biểu diễn fixed-point số nguyên: CVSS theo phần mười (`u8`, 0–100), EPSS và percentile theo phần trăm nghìn (`u32`, 0–100000), confidence theo basis point (`u16`, 0–10000, dùng từ P1). |
| Khung băm | `SHA-256("CORRO-H1" ‖ u16_be(len(domain)) ‖ domain ‖ u64_be(len(payload)) ‖ payload)`; domain khớp `[a-z][a-z0-9.-]{0,127}`; toàn bộ domain nằm trong registry `corro_model::hash::domains` (một nơi). Hiển thị `sha256:<64 hex thường>`. |
| Băm nội dung artifact | SHA-256 thuần của byte (để bên thứ ba kiểm bằng `sha256sum`); BLAKE3 làm khóa content-addressing nội bộ của blob store. |
| Thời gian | RFC 3339 UTC, hậu tố `Z`, đúng 6 chữ số phân giây: `2027-01-04T09:30:00.000000Z`; năm 0001–9999; không leap second; parse canonical chỉ nhận đúng dạng này; parse "lenient" (M1) nhận offset/phân giây tùy ý rồi chuẩn hóa. Text sắp xếp từ điển = thứ tự thời gian. |
| Duration | ISO 8601 giới hạn `PnD`, `PTnH`, `PTnM`, `PTnS` và tổ hợp `PnDTnHnMnS`; cấm năm, tháng, tuần (độ dài thay đổi). Dạng canonical: bỏ thành phần 0, `PT0S` cho 0. Lưu nội bộ là số giây. |
| ID | `<prefix>-<32 hex thường>` = 128 bit đầu của khung băm với domain `corro.id.<kind>.v1` trên JCS của khóa tự nhiên. |

### 2.5 Evidence chain và audit chain

`EvidenceLink` (một chuỗi cho mỗi engagement, append-only, một successor):

```text
{ boundary, engagement, seq (1..), prev ("sha256:…"; seq 1 dùng genesis = H("corro.evidence.genesis.v1", JCS{boundary, engagement})),
  content_sha256, content_blake3, content_type, size, captured_at, producer, retention_class,
  idempotency_key }
link_hash = H("corro.evidence.link.v1", JCS(link không gồm link_hash))
```

- Seal idempotent (INV-50): cùng `(engagement, idempotency_key)` và cùng `content_sha256` ⇒ trả link cũ; khác nội dung ⇒ `SealError::IdempotencyConflict`.
- Verify (R-11): mặc định tăng tiến từ checkpoint mới nhất (checkpoint = `{engagement, seq, link_hash}` ký ed25519 bằng khóa operator, domain `corro.evidence.checkpoint.v1`); kiểm chữ ký checkpoint, kiểm link tại seq checkpoint vẫn có đúng hash, rồi băm lại mọi link sau đó và nội dung blob của chúng. `--full` băm lại toàn bộ. Checkpoint thiếu hoặc chữ ký sai ⇒ tự chuyển sang verify đầy đủ. Mọi lệnh xuất dữ liệu (`sbom export`, `findings list`, `gate ci`) chạy verify tăng tiến trước; báo cáo/xuất từ chối khi chuỗi không nguyên vẹn.
- Chuỗi gãy (INV-47): đánh dấu not-intact, ghi `evidence.tamper_detected` vào audit, in cảnh báo critical, exit `6`.
- Cắt đuôi (INV-48): `corro evidence anchor --out f` xuất `{engagement, seq, link_hash, signed_at}` ký ed25519; `verify --anchor f` báo not-intact khi head đó không còn trong chuỗi. Sau mỗi scan, head chuỗi bằng chứng được ghi vào audit entry `scan.completed`, nên xóa đuôi evidence mà không sửa audit cũng bị phát hiện.
- Ký head (INV-49 phần P0): chỉ ký head nguyên vẹn, khác rỗng.
- Nội dung đã purge theo retention: link giữ nguyên, blob đánh dấu `purged_at`; verify bỏ qua bước băm nội dung với blob đã purge và báo "nội dung đã xóa theo retention, hash còn lại".

`AuditLink` (một chuỗi cho mỗi boundary, R-10):

```text
{ boundary, seq, prev, at, actor (PrincipalId), action ("engagement.activate"), subject, outcome (allowed|refused|recorded),
  reason (mã refusal | null), details (JCS, đã qua redactor) }
link_hash = H("corro.audit.link.v1", JCS(...))
```

Audit là statement cuối của transaction (INV-52, ép bằng `UnitOfWork::into_statements`). `corro audit verify` kiểm chuỗi (tăng tiến/đầy đủ, cùng cơ chế checkpoint).

Redactor dùng chung (`corro_model::redact`): kiểu `Redacted<T>` có `Debug`/`Display` in `[redacted]`; hàm `redact_url` bỏ userinfo, query, fragment và thay giá trị path parameter; layer `tracing` áp redactor cho mọi field có tên trong danh sách nhạy cảm. Nội dung file target **không bao giờ** được lưu: evidence chỉ chứa manifest (đường dẫn tương đối, SHA-256, kích thước) của file đã đưa cho analyzer.

### 2.6 Ranh giới plugin host ở P0

- Contract: WIT `corroborant:sca@0.1.0`, world `sca-analyzer`, export `analyze(files: list<input-file>) -> result<analyze-output, string>`. Analyzer không có import nào ngoài các interface WASI mà `std` của `wasm32-wasip2` cần.
- Host (`corro-plugin-host`): `wasmtime 52.0.1` + `wasmtime-wasi 52.0.1`, Component Model, chế độ đồng bộ. `WasiCtx` rỗng: không preopen thư mục, không env, không args, không socket, không phân giải tên; wall clock và monotonic clock cố định; random tất định; stdout/stderr bị giới hạn và bỏ. `Config::consume_fuel(true)`, `epoch_interruption(true)` + luồng tăng epoch theo deadline, `StoreLimits` giới hạn bộ nhớ, `cranelift_nan_canonicalization(true)`. Cache biên dịch dùng tính năng `cache` của Wasmtime (không gọi `Component::deserialize`, vì đó là API `unsafe`).
- Giới hạn mặc định (config `[sandbox]`, chỉ được nâng/hạ trong trần): fuel 100 000 000 000, bộ nhớ 1 GiB, deadline 300 s, output 64 MiB. Vượt fuel/deadline/output ⇒ kết quả *incomplete* với gap `resource-limit` (INV-94), không bao giờ "sạch".
- `SandboxProbe` cho Wasmtime: tạo engine với đúng cấu hình trên và một component thử nhúng sẵn; lỗi ⇒ `sandbox-unavailable`; giới hạn bằng 0 hoặc không áp được ⇒ `resource-limits-unavailable`.
- Plugin bundle: `plugins/<name>/{component.wasm, manifest.json, manifest.sig}`. `manifest.json` là JCS `{"schema":"corro.plugin-manifest/v1","name","version","contract":"corroborant:sca@0.1.0","tool_family":"sca","component_sha256"}`; chữ ký ed25519 trên khung băm domain `corro.plugin-manifest.v1`. Registry từ chối khi chữ ký sai, `component_sha256` lệch, hoặc contract khác (`plugin-signature-invalid`, `plugin-contract-mismatch`).
- Trust root: `[plugins] trusted_keys` trong config; `corro init` ghi khóa phát hành của dự án; build dev dùng khóa dev do `cargo xtask build-plugins --dev-key` sinh trong `target/dev-keys/`.
- `run_sca(permit: Permit<ScaAnalyze>, input: AcquiredInput) -> Result<ScaOutput, RunError>` nhận permit theo giá trị. Output của analyzer chỉ là dữ liệu; mọi hiệu ứng (lưu, seal) do pipeline làm.

### 2.7 Pipeline SCA

Một đường duy nhất: `pipeline::submit(ScanRequest) -> JobId` ghi job `scan` (idempotency key = `{engagement, ordinal}`), rồi `LocalScheduler::run_until_idle()` claim và chạy job đó. CLI không có đường gọi pipeline nào khác.

| Bước | Việc | Quy tắc |
| --- | --- | --- |
| 0. Admit | Authz → AUP → `ExecutionGate::admit::<ScaAnalyze>` với target `Repository(<thư mục đã canonicalize>)` | INV-9, 10, 89, 91 |
| 1. Acquire | Duyệt thư mục theo thứ tự byte của đường dẫn tương đối (`/`), không theo symlink; chỉ đọc file có tên được nhận diện; bỏ thư mục trong `scan.exclude` của engagement (mỗi exclusion được công bố là `excluded-by-policy`); giới hạn: 64 MiB/file, 512 MiB tổng, 100 000 entry. Vượt giới hạn, file không đọc được, symlink trỏ thư mục hoặc mang tên manifest ⇒ gap. | INV-15, C3 governance |
| 2. Detect | Phân loại theo tên file: `Cargo.lock`/`Cargo.toml`, `package-lock.json`/`npm-shrinkwrap.json`/`package.json`, `go.mod`/`go.sum`, `poetry.lock`/`uv.lock`/`requirements*.txt`/`pyproject.toml` | — |
| 3. Analyze | Plugin host chạy `corro-engine-sca`. Manifest không có lockfile ⇒ gap `missing-lockfile`; dòng requirements không ghim `==` ⇒ gap `unpinned-version`; parse lỗi ⇒ gap `parse-error`. Cùng component (purl@version) có checksum khác nhau giữa các lockfile ⇒ bỏ checksum đó (INV-17, mọi ecosystem). `replace` của Go chuyển cả danh tính lẫn checksum sang module thay thế. URL `resolved` trong lockfile được redactor bỏ credential trước khi rời sandbox. | INV-14, 17, 31 (một phần) |
| 4. SBOM | CycloneDX 1.7 (mặc định), CycloneDX 1.6, SPDX 2.3 — đều tất định: không timestamp tự do (dùng thời điểm admit), `serialNumber` = `urn:uuid:` dựng từ 128 bit của H("corro.sbom.serial.v1", serial seed cố định trước khi tạo SBOM, ví dụ `{engagement, run, input_manifest_sha256}`; ghi seed vào run manifest) với bit version/variant của UUIDv8; component sắp theo purl. | INV-14, 99 |
| 5. Match | Với mỗi component: tra mọi revision advisory của (ecosystem, tên); affected = hợp của mọi revision mọi tài liệu (INV-18); đánh giá OSV: `versions` tường minh hoặc range `SEMVER` (crates.io, npm, Go — bỏ tiền tố `v`, so bằng `semver::Version::cmp_precedence`) hoặc `ECOSYSTEM` (PyPI, PEP 440 qua `pep440_rs`); range `GIT` hoặc kiểu lạ ⇒ cặp (advisory, component) `undecided`, gap `range-unevaluable`. Nhóm alias (union-find trên `id`+`aliases`): winner tất định = id nhỏ nhất theo thứ tự ưu tiên tiền tố (`CVE-` < `GHSA-` < `RUSTSEC-` < `GO-` < `PYSEC-` < khác) rồi thứ tự byte; các id khác được giữ trong `withheld_aliases` và hiển thị (INV-20). Ecosystem có component mà catalogue chưa từng import ⇒ gap `advisory-coverage-missing` (INV-15). | INV-15, 16, 18, 20 |
| 6. Prioritise | `corro_model::risk_order::v1` (xem dưới) | R-15 |
| 7. Derive | Finding `kind = dependency`, dedup key `dependency:<winner_id>:<purl@version>`, `FindingId = H(engagement, dedup_key)`; quét lại cập nhật tại chỗ (`last_seen_run`). | INV-16, 37 (một phần) |
| 8. Seal & provenance | Seal (theo thứ tự): input manifest, output thô của analyzer (`raw-output`), SBOM, match + ranking, run manifest. Producer manifest và run manifest là JCS có hash (INV-59 phần P0). Audit `scan.completed` mang head evidence. | INV-46, 50, 97 |

**Coverage (INV-15, INV-60 phần P0).** Chiều `sca` của một run là `complete` khi và chỉ khi: run do sản phẩm tự chạy và đã seal; analyzer kết thúc trong giới hạn; không có gap thuộc {`unreadable`, `size-limit`, `symlink-not-followed`, `parse-error`, `missing-lockfile`, `unpinned-version`, `range-unevaluable`, `advisory-coverage-missing`, `resource-limit`}; hash run manifest tính lại khớp. Ngược lại là `partial` kèm danh sách gap có mã lý do. Exclusion khai trong policy được công bố nhưng không làm coverage thành partial (nằm ngoài target đã khai). Tuổi catalogue từng ecosystem được công bố (`catalogue_as_of`) nhưng không tự đổi trạng thái coverage.

**Risk ordering v1 (`model::risk_order`).** Hàm thuần, tất định; descriptor policy `{"id":"corro.risk-order","version":1,"epss_high_band_pcm":10000}` là JCS, hash của nó ghi cùng mỗi ranking. Thứ tự:

1. Tầng 1: KEV **và** (reachable hoặc exposed). Tầng 2: KEV. Tầng 3: EPSS ≥ 0.10 (10000 pcm). Tầng 4: theo band CVSS critical > high > medium > low > none.
2. Trong tầng (và cùng band ở tầng 4): reachability (reachable = unknown trước not-reachable) → asset criticality (unknown = cao nhất) → exposure (unknown = exposed) → CVSS base score giảm dần → dedup key theo byte.
3. Thiếu dữ liệu không làm tụt hạng: reachability unknown tính như reachable (P0 chưa có phân tích reachability nên mọi mục KEV ở tầng 1); CVSS thiếu tính như critical; nhiều vector ⇒ lấy điểm cao nhất (v4 nếu tính được, v3.x qua crate `cvss`).
4. KEV/EPSS: thiếu bản ghi khi catalogue KEV/EPSS đã import ⇒ "không có trong KEV" / "dưới band"; chưa từng import ⇒ coi như "không có", và lời giải thích ghi `"kev":{"value":"unknown","treated_as":"not-listed","reason":"catalogue-not-imported"}` (xem câu hỏi Q2 ở §8).
5. `rank_explanation` (JCS, có trong JSON, trong `properties` của SARIF và trong bảng): version + hash policy, tầng và điều kiện đã khớp, từng giá trị khóa kèm nguồn (revision advisory, ngày KEV, ngày điểm EPSS) và mọi giá trị "được coi là".

### 2.8 Cây lệnh CLI P0

```text
corro [--config <PATH>] [--profile <NAME>] <command>
  init [--non-interactive] [--accept-aup <VERSION>] [--data-dir <PATH>]
  aup show | aup accept <VERSION>
  engagement new (--policy <FILE> | --local-quickstart [--target <PATH>])
  engagement activate|complete|archive|use <ID>
  engagement show [<ID>] [--policy] | engagement list
  scope test <TARGET> [--kind domain|ip|cidr|url|repository|image|cloud-account|process] [--engagement <ID>]
  scan [<PATH>=.] [--engagement <ID>] [--strict-coverage]
  sbom export [--run <ID>] [--format cyclonedx|cyclonedx-1.6|spdx] [--out <FILE>]
  findings list [--run <ID>] [--format table|json|sarif] [--out <FILE>]
  gate ci [<PATH>=.] [--engagement <ID>] [--fail-at critical|high|medium|low] [--strict-coverage] [--format table|json|sarif] [--out <FILE>]
  vuln import --source osv|kev|epss <PATH> | vuln sync [--source …]… | vuln status
  evidence verify [<ENGAGEMENT>] [--full] [--anchor <FILE>] | evidence anchor [<ENGAGEMENT>] --out <FILE>
  audit verify [--full]
  retention status | retention run | retention load-policy <FILE>
  config check
  exit-codes
```

- `engagement new --local-quickstart`: tạo engagement slug `local-quickstart` (ID tất định — chạy lại với cùng policy là no-op), scope allow `repository = <target đã canonicalize>`, window `start = now`, `end = "open"` (mở có chủ ý, được in ra), RoE `tool_families = ["sca"]`, `scan.exclude = [".git", "node_modules", "target"]`; chuyển `draft → active` (hai audit entry) và đặt làm engagement hiện tại.
- `gate ci`: chạy đúng pipeline như `scan`, rồi áp ngưỡng: finding có band severity (R-2; CVSS thiếu = critical) ≥ `--fail-at` là vượt ngưỡng. Profile `ci-strict` = `--fail-at high --strict-coverage --format sarif`.
- Mọi thông điệp người đọc đi stderr; dữ liệu máy đọc đi stdout hoặc `--out`.

### 2.9 Output formats và exit codes

| Format | Dùng cho | Ghi chú |
| --- | --- | --- |
| `table` | Người đọc, mặc định khi là TTY | Luôn có dòng coverage và số gap |
| `json` | Máy đọc | JCS, có `schema` (`corro.findings/v1`, `corro.scan/v1`, `corro.coverage/v1`) |
| `sarif` | IDE/CI | SARIF 2.1.0; `run.properties.coverage` = trạng thái + gap; `result.properties.rank_explanation`; đường dẫn tương đối với `uriBaseId = "%SRCROOT%"` |
| `cyclonedx`, `cyclonedx-1.6`, `spdx` | SBOM | Tất định |

Exit codes (hợp đồng CI ổn định, INV-94; bảng sinh bằng `corro exit-codes` và doc-sync test):

| Code | Tên | Ý nghĩa |
| --- | --- | --- |
| 0 | `success` | Chạy xong, không vượt ngưỡng; dưới `--strict-coverage` còn có nghĩa coverage complete |
| 1 | `runtime-error` | Lỗi runtime không mong đợi (gồm panic, bắt bằng `catch_unwind`) |
| 2 | `usage-error` | Tham số/cấu hình sai, gồm cấu hình fatal (retention rút ngắn thiếu policy, skew vượt trần) |
| 3 | `incomplete-coverage` | Coverage partial dưới `--strict-coverage`; không bao giờ là xanh |
| 4 | `findings-over-threshold` | Có finding ≥ ngưỡng |
| 5 | `refused` | Governance từ chối (gate, authz, AUP); `refusal.code` trong output; `scope test` trả 5 khi deny |
| 6 | `custody-not-intact` | Chuỗi bằng chứng hoặc audit không nguyên vẹn |

Mã 5 và 6 là phần bổ sung của kế hoạch này (0–4 giữ nguyên như proposal); ghi vào `docs/decisions/0001-p0-foundations.md`. Khi vừa vượt ngưỡng vừa thiếu coverage dưới strict, trả `4` (kết quả xác định và hành động được); coverage partial vẫn được ghi trong output. Không có `--strict-coverage`: coverage partial không đổi exit code nhưng luôn hiện trong output. Các mã 1, 2, 5, 6 dừng lệnh ngay nên không cộng dồn.

---

## 3. Mô hình dữ liệu P0

### 3.1 Thực thể (bảng SQLite; mọi bảng có `boundary_id`)

| Bảng | Khóa | Trường chính | `retention_class` |
| --- | --- | --- | --- |
| `boundary` | `id` | `kind='local'`, `install_key_fp`, `created_at` | custody |
| `principal` | `id` | `kind` (`human`/`machine`/`deployment-operator`), `display_name` | finding-history |
| `credential` | `id` | `principal_id`, `kind` (`local-key`/`bootstrap-local`), `key_sha256`, `revoked_at` | finding-history |
| `role_binding` | (`principal_id`,`role`) | `role` (`administrator`,`analyst`,`reviewer`,`viewer`) | finding-history |
| `aup_acceptance` | (`principal_id`,`aup_version`) | `aup_sha256`, `accepted_at` | custody |
| `engagement` | `id` | `slug` (duy nhất/boundary), `status`, `version`, `policy_jcs`, `policy_sha256`, `archived_at` | finding-history |
| `scan_run` | `id` | `engagement_id`, `ordinal`, `target`, `status`, `admitted_at`, `finished_at`, `run_manifest_sha256`, `coverage_status` | finding-history |
| `producer_manifest` | (`scan_run_id`,`producer`) | `manifest_jcs`, `sha256` (producer trùng ⇒ từ chối) | finding-history |
| `component` | (`scan_run_id`,`purl`) | `ecosystem`, `name`, `version`, `checksum`, `scope`, `source_paths` | finding-history |
| `component_edge` | (`scan_run_id`,`parent`,`child`) | — | finding-history |
| `coverage_entry` | (`scan_run_id`,`dimension`,`subject`,`reason`) | `status` | finding-history |
| `advisory_source` | `id` | `kind` (`osv`/`kev`/`epss`), `ecosystem`, `state` (`live`/`disabled`/`archived`) | finding-history |
| `sync_run` | `id` | `source_id`, `input_sha256`, `status` (`complete`/`partial`/`failed`), `processed`, `skipped`, `quarantined`, `unattached` | finding-history |
| `advisory_revision` | (`advisory_id`,`modified`) | `source_id`, `doc_sha256`, `doc_jcs`, `sync_run_id` | finding-history |
| `advisory_affected` | (`advisory_id`,`doc_sha256`,`ecosystem`,`package`) | `ranges_jcs`, `versions_jcs` | finding-history |
| `advisory_alias` | (`advisory_id`,`alias`) | — | finding-history |
| `kev_entry` | `cve_id` | `date_added`, `catalog_version` | finding-history |
| `epss_score` | `cve_id` | `score_pcm`, `percentile_pcm`, `score_date`, `model_version` | finding-history |
| `vuln_match` | (`scan_run_id`,`dedup_key`) | `winner_id`, `withheld_aliases`, `purl`, `status` (`affected`/`undecided`) | finding-history |
| `finding` | `id` | `engagement_id`, `dedup_key`, `kind`, `status='new'`, `first_seen_run`, `last_seen_run`, `version` | finding-history |
| `ranking` | (`scan_run_id`,`finding_id`) | `policy_id`, `policy_version`, `policy_sha256`, `position`, `tier`, `explanation_jcs` | finding-history |
| `blob` | `blake3` | `sha256`, `size`, `content`, `purged_at` | theo link |
| `evidence_link` | (`engagement_id`,`seq`) | như §2.5; `UNIQUE(engagement_id, idempotency_key)` | custody (7 năm) |
| `evidence_checkpoint` | (`engagement_id`,`seq`) | `link_hash`, `signer_fp`, `signature` | custody |
| `audit_link` | (`boundary_id`,`seq`) | như §2.5 | custody (7 năm) |
| `job` | `id` | `kind` (`scan`,`catalogue-import`,`purge`), `idempotency_key`, `state`, `payload_jcs`, `lease_owner`, `lease_expires_at`, `fencing_token`, `attempts`, `not_before`, `result_jcs` | operational |
| `retention_policy` | `id` | `policy_jcs`, `sha256`, `signature`, `approved_by`, `loaded_at` | custody |
| `legal_hold` | `id` | `subject_kind`, `subject_id`, `placed_by`, `reason`, `placed_at`, `released_at` (P0: chỉ bảng + checker) | custody |

Catalogue advisory ở P0 mang `boundary_id` như mọi hàng khác (local chỉ có một boundary). Cách chia sẻ catalogue giữa nhiều boundary trên server là việc thiết kế của P1.

Retention class P0 và mức sàn (mặc định = sàn, theo proposal §11 #12): `raw-output` 30 ngày (local), `finding-history` vòng đời engagement + 2 năm sau archive, `custody` 7 năm (hết hạn cả chuỗi là P4), `secret-fingerprint` theo vòng đời finding (P1 mới có dữ liệu), `operational-log` 30 ngày, `offensive-capture` (dành cho P3). Log vận hành là file JSON-lines xoay vòng theo ngày trong data dir, purge theo cùng job.

### 3.2 Định danh

| ID | Khóa tự nhiên (JCS) | Domain |
| --- | --- | --- |
| `bnd-…` | `{"install_key": <hex khóa công khai lúc init>}` | `corro.id.boundary.v1` |
| `prn-…` | `{"boundary","kind","key_fp"}` | `corro.id.principal.v1` |
| `eng-…` | `{"boundary","slug"}` | `corro.id.engagement.v1` |
| `run-…` | `{"engagement","ordinal"}` (ordinal tăng trong transaction) | `corro.id.scan-run.v1` |
| `job-…` | `{"boundary","kind","idempotency_key"}` | `corro.id.job.v1` |
| `syn-…` | `{"boundary","source","input_sha256"}` (import lại cùng file là no-op) | `corro.id.sync-run.v1` |
| `fnd-…` | `{"engagement","dedup_key"}` | `corro.id.finding.v1` |
| Component | purl canonical (Package-URL 1.1, tên npm có scope mã hóa `%40`, tên PyPI chuẩn hóa PEP 503) | — |
| Evidence link | `link_hash` | `corro.evidence.link.v1` |
| Audit link | (`boundary`, `seq`) + `link_hash` | `corro.audit.link.v1` |

Không có ID ngẫu nhiên trong dữ liệu được so sánh, băm hay hiển thị cho khách hàng. Ngoại lệ duy nhất là khóa ed25519 sinh ở `init` (32 byte từ `getrandom`).

### 3.3 Chiến lược migration

- Forward-only, không bao giờ sửa file đã phát hành. Mỗi backend có thư mục riêng (`crates/corro-store-sqlite/migrations/NNNN_<tên>.sql`; P1 thêm Postgres) với cùng số version logic; conformance test chứng minh hành vi giống nhau.
- `xtask migrations-frozen` so SHA-256 của mọi migration với `migrations/FROZEN.sha256`; một migration được thêm vào danh sách này khi phát hành chứa nó, CI thất bại nếu file trong danh sách thay đổi.
- Trước bản phát hành đầu (0.1.0), P0 gộp schema thành `0001_p0.sql`; sau đó chỉ thêm file mới.
- Backfill một lần (R-20): file mang header `-- corro:backfill expires=<version>`; arch-lint thất bại khi version hiện tại vượt `expires`. P0 không có backfill.
- Ngân sách migration (R-19): `arch/layering.toml` `[budget] migrations_per_backend = 12` cho P0.
- Mở DB: áp migration thiếu trong transaction; DB mới hơn binary ⇒ từ chối mở (exit 2) với thông báo version.

---

## 4. Phân rã công việc (milestone)

Đơn vị ước lượng: ngày-kỹ-sư (nk). S ≤ 5 nk, M 6–20 nk, L 21–40 nk. Tổng ≈ 315 nk (≈ 63 tuần-kỹ-sư) + 20 % dự phòng ≈ 380 nk; với 5 kỹ sư là ~16 tuần làm việc, trong khung 4–5 tháng của proposal.

**Critical path:** M0 → M1 → M2 → M3 → M4 → M7 → M9.
**Song song:** M5 (sau M0; engine chỉ cần SDK, host cần M3 cho `Permit`), M6 (sau M2), M8 (sau M3 + M4).

```mermaid
flowchart LR
  M0 --> M1 --> M2 --> M3 --> M4 --> M7 --> M9
  M0 --> M5a["M5 engine"]
  M3 --> M5b["M5 host"]
  M5a --> M5b --> M7
  M2 --> M6 --> M7
  M3 --> M8
  M4 --> M8 --> M7
```

Quy ước verify chung cho mọi task: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo xtask layering` đều xanh. Mỗi task dưới đây chỉ ghi phần test riêng.

### M0 — Scaffold (commit đầu) — 7 nk, critical path

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 0.1 | Tạo cây thư mục, file gốc, licence, tài liệu, CI theo §9 | `cargo build --workspace --locked` xanh trên Linux/macOS/Windows | CI matrix | S |
| 0.2 | Slice thật: canonical JSON, khung SHA-256, ID, timestamp (`corro-model`) | Vector vàng khớp trên 3 OS | unit + golden | S |
| 0.3 | Slice thật: `Permit`, `ExecutionGate` đồng bộ, refusal, window, RoE, lifecycle, scope exact (`corro-kernel`) | Permit không dựng được ngoài kernel | unit (bảng thứ tự) + type-level (`compile_fail` doctest) + fault-injection (audit lỗi) | S |
| 0.4 | Layering test + `arch/layering.toml` | Test âm (cạnh cấm, chu trình, licence sai) báo đúng | unit | S |

### M1 — Canonical & model hoàn chỉnh — 20 nk

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 1.1 | Decoder JCS strict (`canon::from_slice_strict`: từ chối khóa trùng, số thực, BOM, không canonical) | Mọi bản ghi canonical đọc vào rồi ghi ra giống từng byte | property (`proptest`: encode∘decode∘encode = encode), fuzz (`cargo fuzz` target `canon_decode`) | M |
| 1.2 | `UtcTimestamp::parse_lenient`, `CanonDuration` ISO 8601 | Cùng instant ⇒ cùng text trên mọi locale/TZ | unit + property + golden | S |
| 1.3 | Từ vựng rủi ro (R-2): `Severity` band, `CvssScore` (phần mười), `EpssPcm`, `Criticality`, `Exposure`, `Reachability` | Một thang duy nhất dùng ở mọi nơi | unit | S |
| 1.4 | `risk_order::v1` + `RankExplanation` | Bảng golden 40 mục; unknown reachability không bao giờ xếp dưới reachable | golden + property (thay `reachable` bằng `unknown` không làm tụt vị trí) + explanation test (mọi giá trị "được coi là" có trong giải thích) | M |
| 1.5 | Purl (Package-URL 1.1) cho 4 ecosystem; redactor (`Redacted<T>`, `redact_url`) | Purl round-trip; URL có userinfo/query bị bỏ | unit + property | S |
| 1.6 | Job determinism cross-platform: test golden chạy trên 3 OS trong CI | Cùng digest trên Linux/macOS/Windows | golden (cross-platform) | S |

### M2 — Store + SQLite + conformance — 35 nk

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 2.1 | Trait `Store`, `WorkQueue`, `UnitOfWork`, `Write` đầy đủ cho P0 | Biên dịch; không API ghi nào bỏ qua audit | unit | M |
| 2.2 | Migrator + `0001_p0.sql` + `xtask migrations-frozen` | Migration bị sửa ⇒ từ chối mở; DB mới hơn ⇒ exit 2 | integration | M |
| 2.3 | SQLite: commit với audit cuối, optimistic concurrency, evidence append có expected head, blob store | Conformance xanh | conformance | L |
| 2.4 | `corro-store-conformance`: các case `audit-is-last`, `failed-write-rolls-back-audit`, `audit-failure-rolls-back-writes`, `optimistic-conflict`, `evidence-single-successor` (N tác vụ đồng thời), `seal-idempotent`, `job-claim-lease-fencing`, `stale-fencing-token-rejected`, `boundary-isolation` (2 boundary), `deterministic-read-order` | Chạy trên SQLite; sẵn sàng cho Postgres | conformance + concurrency + fault-injection | M |

### M3 — Governance kernel — 50 nk (critical path)

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 3.1 | Engagement policy (`corro.engagement/v1` TOML, `deny_unknown_fields`), decode window/scope/RoE; INV-5 khi activate | Window thiếu cạnh ⇒ lỗi (phải ghi `"open"`); re-test thiếu window có giới hạn hoặc tool family ⇒ `retest-authorisation-incomplete` | unit + state-machine | M |
| 3.2 | Scope matcher 8 kiểu target | INV-2/3 cho mọi kiểu; ví dụ biên ở §2.2 | unit + property/fuzz (deny thắng với mọi tổ hợp; entry lỗi ở deny khớp mọi target; ở allow không cấp gì) + arch-lint (`xtask lint-sources`: cấm `to_socket_addrs`, `lookup_host`, `TcpStream`, `UdpSocket`, `std::process::Command` trong crate sản phẩm) | L |
| 3.3 | Gate async trên `Store` (audit allow qua `commit`, refusal qua `append_audit`) | Thứ tự 7 bước; INV-10 | unit (bảng thứ tự đầy đủ), fault-injection (audit lỗi trên allow ⇒ refuse; trên deny ⇒ vẫn trả refusal), type-level (`trybuild` với `.stderr` sinh bằng toolchain pin) | M |
| 3.4 | Authz có thứ tự + Cedar policy set built-in (`cedar-policy 4.16.0`) + `Authorization<A>` | Mỗi bước chỉ bỏ bớt quyền; machine principal không có hành động nào ngoài `exec.*` do scheduler gán | unit (bảng thứ tự), Cedar policy test, property (thêm bước không bao giờ mở thêm quyền) | M |
| 3.5 | Identity cục bộ: khóa operator ed25519 (file quyền 0600 / ACL user trên Windows), credential lưu SHA-256 khóa công khai, bootstrap principal | `init` tạo boundary + 2 principal; credential thu hồi ⇒ `unauthenticated` | unit + integration | M |
| 3.6 | AUP theo operator & boundary (INV-91, R-6): văn bản AUP nhúng, version + hash; hành động được bảo vệ ở P0 = activate engagement + mọi thực thi qua gate | Version mới ⇒ từ chối tới khi chấp nhận; chấp nhận của operator A không mở cho B | unit + per-operator test | S |
| 3.7 | Audit service: `AuditDraft` builder, redactor cho `details`, verify chuỗi tăng tiến | Mọi hành động P0 quy được actor | concurrency (2 boundary ghi song song không chặn nhau — R-10) + attribution + tamper-injection | M |
| 3.8 | Sinh `docs/reference/refusal-codes.md` từ `RefusalReason::ALL`; doc-sync test | File trong repo khớp output | doc-sync | S |

### M4 — Evidence custody — 25 nk (critical path)

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 4.1 | `EvidenceService::seal` (idempotent, re-chain khi tranh chấp head, tối đa 8 lần) | Không fork, không predecessor rỗng | concurrency (head contention 16 tác vụ) + idempotency/duplicate + fault-injection (đọc head lỗi ⇒ seal lỗi) | M |
| 4.2 | Verify tăng tiến + checkpoint ký + `--full` | Phát hiện sửa nội dung blob, sửa link, xóa link giữa, cắt đuôi (qua anchor và audit) | tamper-injection (mỗi kiểu một test) + perf (verify 100 000 link tăng tiến < 1 s sau checkpoint) | M |
| 4.3 | Head ký + `evidence anchor`/`verify --anchor`; cảnh báo critical + exit 6; audit `evidence.tamper_detected` | Cảnh báo in kể cả với `--quiet` | integration | S |
| 4.4 | Purge nội dung giữ hash: verify sau purge vẫn intact | — | tamper-injection sau purge | S |

### M5 — Plugin host + WASM sandbox + engine SCA — 45 nk (song song)

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 5.1 | Engine: parser `Cargo.lock`, `package-lock.json` v2/v3 + `npm-shrinkwrap.json`, `go.mod` + `go.sum` (gồm `replace`), `poetry.lock`, `uv.lock`, `requirements*.txt` (chỉ `==`); gap cho manifest thiếu lockfile; INV-17 | Fixture mỗi ecosystem ⇒ inventory golden | golden + unit (INV-17 ở cả 4 ecosystem) + fuzz (`sca_parse` cho từng parser) | L |
| 5.2 | WIT hoàn chỉnh + guest binding (`wit-bindgen 0.64.1`, `crate-type = ["cdylib","rlib"]`, binding chỉ biên dịch khi `target_arch = "wasm32"`) | `cargo build -p corro-engine-sca --target wasm32-wasip2 --release` tạo component | build + `wasm-tools component wit` khớp WIT | S |
| 5.3 | `cargo xtask build-plugins [--dev-key]`: build, ký manifest, xuất `target/plugins/` | Bundle verify được bằng registry | integration | S |
| 5.4 | Host Wasmtime: `WasiCtx` rỗng tất định, fuel/epoch/memory/output limit, `SandboxProbe` thật, `run_sca(Permit, …)` | Hết fuel/deadline ⇒ gap `resource-limit`, không panic | integration + fault-injection (probe lỗi ⇒ refuse; component cố mở file/mạng ⇒ lỗi WASI, run thất bại) + determinism (chạy 2 lần cùng input ⇒ output byte giống nhau) | L |
| 5.5 | Registry plugin: kiểm chữ ký, hash, contract | Ký sai/lệch hash ⇒ `plugin-signature-invalid` | unit + signature test | S |

### M6 — Advisory catalogue, matching, risk ordering — 40 nk (song song)

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 6.1 | Import OSV (zip của ecosystem hoặc thư mục JSON, schema OSV 1.9.x), KEV JSON, EPSS CSV(.gz) | Đếm processed/skipped/quarantined/unattached; status `partial` khi có gì bị bỏ (INV-22); nguồn không `live` không ghi được (INV-21); revision cũ hơn bị bỏ, cùng nội dung là no-op (INV-23) | integration (fixture) + unit + fault-injection (nguồn disabled) | L |
| 6.2 | `vuln sync` qua HTTPS (`reqwest 0.13.6`, rustls + provider `ring`): URL nguồn nằm trong config mặc định; ghi `input_sha256` | Sync ghi giống import từ cùng file | integration (server HTTP cục bộ phục vụ fixture); job nightly kiểm URL thật | M |
| 6.3 | So sánh version: SemVer (crates.io, npm, Go), PEP 440 (PyPI) | Bảng vector cho từng ecosystem | unit + property (thứ tự toàn phần, bắc cầu) | M |
| 6.4 | Matching: union mọi revision/tài liệu (INV-18), nhóm alias + winner tất định (INV-20), `undecided` cho range không đánh giá được, gap `advisory-coverage-missing` | Không bao giờ "clean" khi thiếu catalogue | property (merge là hợp, giao hoán, kết hợp) + golden + coverage-disclosure | M |
| 6.5 | Ranking dùng `risk_order::v1` với dữ liệu KEV/EPSS/CVSS thật | Golden ranking cho fixture "demo-app" | golden | S |

### M7 — Pipeline, export, CLI — 50 nk (critical path)

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 7.1 | `corro-pipeline`: submit → job → `LocalScheduler`; 9 bước §2.7; provenance manifest | Một đường duy nhất | integration end-to-end + arch-lint (pipeline không phụ thuộc engine) + parity chuẩn bị cho P1 (pipeline nhận `impl Store`) | L |
| 7.2 | `corro-export`: CycloneDX 1.7/1.6, SPDX 2.3, SARIF 2.1.0, JSON | Output tất định; validate schema | golden + schema (`xtask schemas`: tải schema chính thức với SHA-256 ghim lúc thêm, validate bằng `jsonschema 0.68.0`) | M |
| 7.3 | `corro-config`: file `corro.toml`, profile built-in + `[profiles.<tên>]` (chỉ khóa `fail_at`, `strict_coverage`, `format`), validator | Khóa lạ ⇒ exit 2 | unit + arch-lint (đếm khóa config ≤ 40) | M |
| 7.4 | Handler cho mọi lệnh §2.8; output table/json/sarif; `catch_unwind` ⇒ exit 1 | Demo §7.2 chạy | integration (gọi binary bằng `assert_cmd`-style helper trong testkit) | L |
| 7.5 | Exit-code contract test: mỗi mã 0–6 có một kịch bản thật | Bảng khớp `corro exit-codes` và tài liệu | exit-code contract + doc-sync | S |
| 7.6 | Coverage-disclosure test tổng hợp: thiếu lockfile, file quá lớn, catalogue thiếu ecosystem, hết fuel ⇒ không bao giờ exit 0 dưới strict | — | coverage-disclosure | S |

### M8 — Retention & data governance cục bộ — 15 nk (song song)

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 8.1 | Validator retention: dài hơn sàn luôn OK; ngắn hơn cần `retention_policy` ký (khóa Administrator, domain `corro.retention-policy.v1`) có lý do | Thiếu policy ⇒ lỗi fatal, exit 2, log mức error | config-validation | S |
| 8.2 | Nạp/đổi policy ⇒ audit entry (actor, class, cũ/mới, hash); audit lỗi ⇒ policy không hiệu lực | — | fault-injection | S |
| 8.3 | Purge job idempotent (id tất định theo class, đối tượng, ngày hết hạn), kiểm legal hold, checker lỗi ⇒ không xóa + retry + log warning; chạy cuối `scan` và qua `retention run` | Raw output > 30 ngày bị purge nội dung, hash còn | idempotency + fault-injection + retention test + tamper-injection (verify sau purge) | M |

### M9 — Hardening & phát hành 0.1.0 — 30 nk (critical path)

| # | Task | Nghiệm thu | Test | Cỡ |
| --- | --- | --- | --- | --- |
| 9.1 | Leak test: fixture chứa URL có credential trong lockfile và giá trị bí mật trong env; grep store, blob, log, SBOM, SARIF | Không có giá trị nào xuất hiện | leak test | S |
| 9.2 | Fuzz campaign (canon decode, policy decode, scope parse, từng parser) ≥ 1 giờ mỗi target trong job nightly; corpus commit dưới `fuzz/corpus` | Không crash | fuzz | S |
| 9.3 | Release workflow (§6.3): build tái lập, SBOM, provenance, ký | Hai lần build Linux musl cho cùng SHA-256 | reproducibility check | M |
| 9.4 | Tài liệu: Quickstart (vi/en), tham chiếu CLI sinh từ clap, governance handbook cho các INV của P0, ghi chú quyết định | Doc-sync xanh | doc-sync | M |
| 9.5 | Dogfood: chạy `corro gate ci` trên chính repo trong CI | Exit 0 hoặc 4 có lý do được ghi | CI | S |
| 9.6 | Rà soát exit criteria §7.1, demo §7.2 trên 3 OS | Checklist ký bởi 2 maintainer | — | S |

---

## 5. Phụ thuộc, giấy phép, toolchain

### 5.1 Toolchain

- `rust-toolchain.toml`: `channel = "1.101.0"` (stable hiện hành, phát hành 2026-12-24), components `rustfmt`, `clippy`, target `wasm32-wasip2`.
- MSRV `rust-version = "1.98"`: crate đòi cao nhất là `wasmtime`/`wasmtime-wasi 52.0.1` (`rust_version = 1.98.0`). Mỗi lần nâng Wasmtime có thể nâng MSRV; hai việc đi cùng một PR. CI có job `msrv` chạy `cargo +1.98.0 check --workspace --all-targets --locked`.
- Edition 2024, resolver 3.

### 5.2 Crate bên ngoài (phiên bản mới nhất trên crates.io tại thời điểm lập kế hoạch)

| Crate | Version | Licence | Dùng ở | Lý do |
| --- | --- | --- | --- | --- |
| serde | 1.0.230 | MIT OR Apache-2.0 | model, kernel, config, export, advisory | Serialization |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | model, export, advisory | `Value` làm đầu vào JCS; parse OSV/KEV |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | model | SHA-256 cho chuỗi, ID, anchor |
| blake3 | 1.8.9 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | store-sqlite, kernel | Content addressing nội bộ |
| thiserror | 2.0.27 | MIT OR Apache-2.0 | mọi lib | Kiểu lỗi |
| clap | 4.6.10 (`derive`) | MIT OR Apache-2.0 | corro | CLI typed (R-12) |
| toml | 1.2.3 | MIT OR Apache-2.0 | config, kernel (policy), engine (Cargo/poetry/uv lock), xtask | TOML 1.1 |
| tokio | 1.55.1 | MIT | store-sqlite, pipeline, corro, advisory | Runtime cho sqlx/reqwest (cấm trong kernel/model/engine) |
| sqlx | 0.9.1 (`runtime-tokio`, `sqlite-bundled`, không default) | MIT OR Apache-2.0 | store-sqlite | Một API cho SQLite và Postgres (R-13) |
| cedar-policy | 4.16.0 | Apache-2.0 | kernel | Quyết định authz (INV-89) |
| ed25519-dalek | 3.0.0 | BSD-3-Clause | kernel, plugin-host | Ký checkpoint, anchor, plugin manifest, retention policy |
| getrandom | 0.4.4 | MIT OR Apache-2.0 | kernel | Sinh khóa (`SigningKey::from_bytes` trên 32 byte ngẫu nhiên) |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | kernel | Xóa khóa khỏi bộ nhớ |
| url | 2.5.9 | MIT OR Apache-2.0 | kernel (scope), model (purl/redact) | Parse URL/host WHATWG + IDNA |
| semver | 1.0.28 | MIT OR Apache-2.0 | advisory | So sánh SemVer (`cmp_precedence`) |
| pep440_rs | 0.7.3 | Apache-2.0 OR BSD-2-Clause | advisory | Version PyPI |
| cvss | 3.0.0 | Apache-2.0 OR MIT | advisory | Điểm CVSS v3.x/v4 từ vector |
| wasmtime | 52.0.1 (không default; `runtime`, `cranelift`, `component-model`, `std`, `cache`) | Apache-2.0 WITH LLVM-exception | plugin-host | Sandbox WASM (INV-12) |
| wasmtime-wasi | 52.0.1 (không default; chỉ phần p2 đồng bộ) | Apache-2.0 WITH LLVM-exception | plugin-host | WASI rỗng tất định |
| wit-bindgen | 0.64.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | engine-sca (chỉ wasm32) | Guest binding |
| reqwest | 0.13.6 (không default; `rustls-no-provider`, `http2`, `stream`) | MIT OR Apache-2.0 | advisory | `vuln sync` |
| rustls | 0.23.49 (không default; `ring`, `std`, `tls12`) | Apache-2.0 OR ISC OR MIT | advisory | Provider `ring` để build không cần CMake/NASM trên Windows |
| zip | 9.10.1 (không default; `deflate`) | MIT | advisory | Đọc OSV `all.zip` |
| flate2 | 1.2.0 | MIT OR Apache-2.0 | advisory | EPSS `.csv.gz` |
| csv | 1.4.0 | Unlicense/MIT | advisory | EPSS CSV |
| tracing | 0.1.45 | MIT | mọi crate có I/O | Log có cấu trúc |
| tracing-subscriber | 0.3.24 | MIT | corro | JSON-lines + layer redactor |
| directories | 6.0.0 | MIT OR Apache-2.0 | config | Đường dẫn config/data theo OS |
| proptest | 1.12.0 | MIT OR Apache-2.0 | dev | Property test |
| trybuild | 1.0.128 | MIT OR Apache-2.0 | dev (kernel) | Type-level test |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | dev | Thư mục tạm |
| jsonschema | 0.68.0 | MIT | xtask | Validate SBOM/SARIF |
| libfuzzer-sys | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | `fuzz/` (workspace riêng) | Fuzz |

Công cụ (cài bằng `cargo install --locked`): cargo-deny 0.22.3, cargo-audit 0.23.0, cargo-cyclonedx 0.5.10, cargo-auditable 0.7.8, cargo-vet 0.10.5, cargo-fuzz 0.13.2, wasm-tools 1.264.0.

Chuẩn mở được pin: RFC 8785, RFC 3339, ISO 8601 (duration), FIPS 180-4 (SHA-256), RFC 8032 (Ed25519), CycloneDX 1.7.2 và 1.6.2, SPDX 2.3, SARIF 2.1.0, OSV schema 1.9.3, Package-URL 1.1.1, CVSS v3.1/v4.0. RFC 3161 và OpenVEX 0.2.0 dùng từ P1/P2.

### 5.3 Chính sách licence (cargo-deny)

- Cho phép: `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `MIT`, `MIT-0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `Unlicense`, `BSL-1.0`, `Unicode-3.0`, `CDLA-Permissive-2.0`. `NCSA` chỉ trong workspace `fuzz/` (không phát hành). Mọi licence khác (gồm MPL-2.0, GPL, AGPL, LGPL, OpenSSL) làm CI thất bại.
- Cấm crate: `openssl`, `openssl-sys`, `native-tls` (dùng rustls), `aws-lc-sys` (dùng `ring`).
- Nguồn: chỉ crates.io; git source và registry lạ bị từ chối.
- Crate trong workspace: arch-lint kiểm nhãn `license` theo nhóm (Apache-2.0 cho lõi, `MIT OR Apache-2.0` cho SDK/plugin); cargo-deny cũng kiểm chúng (`[licenses.private] ignore = false`).
- P0 không publish lên crates.io (`publish = false` toàn workspace). Việc publish SDK/plugin crate (kèm file licence trong từng crate) được quyết khi contract WIT ổn định ở P1.

---

## 6. Cổng chất lượng & CI

### 6.1 Cổng bắt buộc trên mọi PR (`.github/workflows/ci.yml`)

| Job | Lệnh | Nền tảng |
| --- | --- | --- |
| `fmt` | `cargo fmt --all --check` | Linux |
| `clippy` | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Linux |
| `test` | `cargo test --workspace --locked` (gồm golden cross-platform, layering test, doctest `compile_fail`) | ubuntu-24.04, macos-15, windows-2025 |
| `layering` | `cargo xtask layering` | Linux |
| `msrv` | `cargo +1.98.0 check --workspace --all-targets --locked` | Linux |
| `deny` | `cargo deny --locked check` | Linux |
| `audit` | `cargo audit --deny warnings` | Linux |
| `dco` | Mọi commit của PR có trailer `Signed-off-by:` | Linux, chỉ PR |

Bổ sung theo milestone: M2 `conformance` (đã nằm trong `test`), M5 `plugins` (`cargo xtask build-plugins --dev-key` + test e2e WASM), M7 `schemas` (`cargo xtask schemas`), M9 `fuzz-nightly`, `sync-nightly` (URL nguồn advisory thật), `cargo vet --locked`, `migrations-frozen`, `lint-sources`, `dogfood`.

Lint chung (`[workspace.lints]`): `unsafe_code = "forbid"`, `rust_2018_idioms = warn`; clippy `all = warn`, `dbg_macro`, `todo`, `unimplemented`, `unwrap_used`, `expect_used` = deny (`clippy.toml` cho phép unwrap/expect trong test). Thay đổi trong `crates/corro-kernel/` cần review của 2 maintainer (CODEOWNERS thêm khi tổ chức trên nền tảng lưu trữ mã được tạo).

### 6.2 Arch-lint (layering check)

`cargo xtask layering` + `xtask/tests/layering.rs` đọc `arch/layering.toml` và mọi `Cargo.toml` thành viên; báo: crate không có trong policy, cạnh nội bộ không cho phép (theo section dependencies/build/dev và cả `target.*`), crate ngoài bị cấm, chu trình, nhãn licence sai, vượt ngân sách binary sản phẩm. M3 thêm `xtask lint-sources` (API mạng trong kernel, `std::process::Command` trong crate sản phẩm, `Permit::new(` ngoài `gate.rs`), M2 thêm ngân sách migration.

### 6.3 Phát hành (M9, `.github/workflows/release.yml`, chạy khi push tag `v*`)

1. Build trong container `rust:1.101.0-alpine` ghim theo digest cho `x86_64-unknown-linux-musl` và `aarch64-unknown-linux-musl`; runner macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`) và Windows (`x86_64-pc-windows-msvc`).
2. Biến môi trường tái lập: `SOURCE_DATE_EPOCH` = thời điểm commit của tag, `CARGO_INCREMENTAL=0`, `RUSTFLAGS="--remap-path-prefix=$PWD=/build --remap-path-prefix=$CARGO_HOME=/cargo"`; Windows thêm `-C link-arg=/Brepro`; profile `dist` (`lto = "fat"`, `codegen-units = 1`).
3. `cargo auditable build --profile dist --locked -p corro` (nhúng danh sách phụ thuộc vào binary); `cargo xtask build-plugins` ký bằng khóa phát hành.
4. SBOM CycloneDX của workspace bằng `cargo cyclonedx`; chạy chính `corro sbom export` trên repo để có SBOM thứ hai đối chiếu.
5. Archive `corroborant-<ver>-<target>.{tar.gz,zip}` gồm `bin/corro`, `lib/corroborant/plugins/…`, licence, NOTICE, SBOM; `SHA256SUMS`.
6. Ký keyless Sigstore (`cosign sign-blob --bundle`) cho từng archive và `SHA256SUMS`; provenance SLSA v1 / in-toto bằng GitHub artifact attestation; timestamp RFC 3161 trong bundle Sigstore.
7. Cổng tái lập: job thứ hai build lại hai target musl độc lập; SHA-256 phải trùng, không trùng thì release dừng.

Mục tiêu tái lập P0: Linux musl bit-for-bit (bắt buộc); Windows MSVC với `/Brepro` (mục tiêu, đo và báo cáo); macOS best-effort (chữ ký mã và linker làm khác byte).

### 6.4 Nền tảng hỗ trợ

Tier 1 (CI test mọi PR, có binary phát hành): Linux x86_64/aarch64 (musl tĩnh), macOS aarch64/x86_64, Windows x86_64 MSVC. Analyzer chạy giống nhau trên cả ba vì sandbox là WASM.

---

## 7. Tiêu chí hoàn thành P0 & kịch bản demo

### 7.1 Exit criteria (từ roadmap, cụ thể hóa)

1. `corro scan` chạy analyzer trong sandbox WASM; probe sandbox thất bại ⇒ exit 5 `sandbox-unavailable`.
2. Scan sinh SBOM (CycloneDX 1.7/1.6, SPDX 2.3, validate schema), finding xếp hạng có `rank_explanation`, SARIF 2.1.0.
3. `corro gate ci` trả đúng 0/2/3/4/5/6 theo contract test (M7.5).
4. Evidence chain seal/verify; mọi kiểu tamper-injection (sửa nội dung, sửa link, xóa giữa, cắt đuôi) bị phát hiện, exit 6.
5. Conformance suite xanh trên SQLite trong CI 3 OS.
6. Leak test xanh: không secret/credential/target riêng tư trong log, evidence, store, SBOM, SARIF.
7. Reachability unknown không bao giờ làm tụt hạng (golden + property).
8. Rút ngắn retention thiếu policy ⇒ lỗi cấu hình, exit 2.
9. CI đủ cổng §6.1; layering, licence, MSRV xanh; release 0.1.0 có SBOM, provenance, chữ ký; build Linux musl tái lập.
10. Kịch bản demo §7.2 hoàn tất dưới 5 phút trên máy sạch (không tính tải catalogue lần đầu).

### 7.2 Kịch bản demo "onboarding trong vài phút"

```bash
# 0. Cài đặt: giải nén bản phát hành, kiểm chữ ký
cosign verify-blob --bundle corroborant-0.1.0-x86_64-unknown-linux-musl.tar.gz.sigstore.json \
  --certificate-identity "<release workflow identity published in SECURITY.md>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  corroborant-0.1.0-x86_64-unknown-linux-musl.tar.gz
tar xzf corroborant-0.1.0-x86_64-unknown-linux-musl.tar.gz && export PATH="$PWD/corroborant-0.1.0/bin:$PATH"

# 1. Khởi tạo: config, khóa operator, store SQLite, chấp nhận AUP
corro init                       # in văn bản AUP, hỏi chấp nhận; không cần mạng
corro aup show                   # version đang hiệu lực

# 2. Engagement local
cd ~/src/demo-app
corro engagement new --local-quickstart
corro scope test ./              # exit 0: allowed (allow #0)
corro scope test /etc            # exit 5: scope-not-allowed

# 3. Catalogue (mạng, một lần) hoặc offline
corro vuln sync --source osv --source kev --source epss
#   hoặc: corro vuln import --source osv ./osv-npm-all.zip
corro vuln status                # coverage catalogue theo ecosystem + ngày

# 4. Scan: SBOM + finding + coverage
corro scan ./
corro findings list              # thứ tự rủi ro, mỗi dòng có tầng và lý do
corro findings list --format json | head
corro sbom export --format cyclonedx --out sbom.cdx.json

# 5. Cổng CI
corro gate ci ./ --fail-at high --strict-coverage --format sarif --out results.sarif; echo "exit=$?"

# 6. Chứng minh custody
corro evidence verify            # intact
corro evidence anchor --out anchor.json
sqlite3 ~/.local/share/corroborant/store.sqlite \
  "DELETE FROM evidence_link WHERE seq = (SELECT MAX(seq) FROM evidence_link)"   # giả lập cắt đuôi
corro evidence verify --anchor anchor.json; echo "exit=$?"   # CRITICAL ... exit=6
```

Kết quả mong đợi ở bước 4: dòng `coverage: complete` hoặc `coverage: partial (N gaps)` kèm lý do; bước 5: exit 0, 3 hoặc 4 tùy dự án; bước 6: exit 6 và audit có `evidence.tamper_detected`.

---

## 8. Rủi ro & câu hỏi kỹ thuật mở

### 8.1 Rủi ro

| Rủi ro | Giảm thiểu |
| --- | --- |
| Wasmtime nâng major hằng tháng, kéo theo MSRV | Pin chính xác trong `Cargo.lock`; nâng theo quý trong một PR kèm MSRV; chỉ dùng API Component Model đồng bộ ổn định |
| Thời gian biên dịch component mỗi lần chạy | Cache của Wasmtime trong data dir; đo trong M5 (mục tiêu < 1 s khi cache nóng) |
| SBOM/advisory lớn (OSV npm `all.zip` hàng trăm MB) làm `vuln sync` chậm | Import streaming theo từng entry zip; sync chọn ecosystem; CI dùng cache của file DB |
| Tamper-evidence cục bộ có giới hạn: người có toàn quyền máy có thể viết lại cả store lẫn khóa | Công bố rõ trong tài liệu; anchor xuất ra ngoài máy; RFC 3161 và server ở P1 |
| Dữ liệu EPSS/KEV đổi URL | URL là giá trị config; job `sync-nightly` báo sớm; import offline luôn có |
| Bộ parser lockfile bỏ sót định dạng mới | Gap `parse-error`/`unsupported-format` thay vì im lặng; fuzz + golden theo version định dạng |
| Khác biệt hệ điều hành ở canonicalize đường dẫn và hoa thường | Test scope repository chạy trên 3 OS; matcher chỉ so dữ liệu đã chuẩn hóa |
| Kernel phình to | Ngân sách kích thước (`xtask` đếm dòng `corro-kernel`, cảnh báo > 15 000) và review 2 maintainer |

### 8.2 Câu hỏi cần chủ sở hữu

1. **Q1 — Quản lý khóa phát hành.** **Đã quyết (2026-12-30), xem [0002](../decisions/0002-release-signing-and-missing-catalogues.md).** Ai giữ khóa ed25519 ký plugin bundle và retention-policy mặc định của dự án, giữ ở đâu (hardware token, GitHub environment có reviewer bắt buộc), và quy trình xoay khóa. Kế hoạch giả định: khóa offline do 2 maintainer giữ, release workflow ký trong environment có phê duyệt. Quyết định: plugin bundle và retention policy mặc định ký bằng khóa ed25519 offline trên hardware token; binary phát hành ký keyless Sigstore/cosign qua OIDC trong environment CI cần phê duyệt; danh sách khóa công khai nằm trong repo, mỗi lần xoay khóa được ký bằng khóa trước; một khóa maintainer khi chỉ có một maintainer, từ maintainer thứ hai cần cả hai khóa.
2. **Q2 — KEV/EPSS chưa từng import.** **Đã quyết (2026-12-30), xem [0002](../decisions/0002-release-signing-and-missing-catalogues.md).** Proposal nói thiếu dữ liệu không làm tụt hạng và liệt kê reachability, criticality, exposure, CVSS. Với KEV/EPSS chưa có catalogue, kế hoạch đọc là "coi như không có trong KEV / dưới band" và ghi rõ trong `rank_explanation`; cách khác là coi mọi mục như KEV (đẩy tất cả lên tầng 2), làm thứ tự mất tác dụng. Cần chủ sở hữu xác nhận cách đọc này cho risk-ordering policy v1. Quyết định: giữ cách đọc "không có trong KEV / dưới band" kèm lời giải thích trong `rank_explanation`; cả ranking mang `ordering_coverage: partial` kèm cảnh báo; `corro gate ci` không bao giờ trả pass cho policy phụ thuộc KEV hoặc EPSS khi dữ liệu đó thiếu, mà trả exit code độ phủ không đầy đủ (`3`).

Mọi điểm còn lại đã được chốt trong kế hoạch (danh sách ở `docs/decisions/0001-p0-foundations.md`, §9.6).

---

## 9. Đặc tả scaffold cho commit đầu tiên

Scaffold = khung biên dịch được + slice thật đầu tiên (canonical encoding và admission token). Nội dung dưới đây là chuẩn về hành vi và API. Sau khi tạo file, chạy `cargo fmt --all` một lần: khoảng trắng do rustfmt quyết định. Nếu clippy báo một lint, sửa tối thiểu mà không đổi hành vi hay API. Không có `todo!()`/`unimplemented!()` trong scaffold.

### 9.1 Cây thư mục

```text
corroborant/
├── .cargo/config.toml
├── .gitattributes
├── .github/
│   ├── pull_request_template.md
│   └── workflows/ci.yml
├── .gitignore
├── Cargo.toml
├── Cargo.lock                      # sinh bởi `cargo generate-lockfile`, được commit
├── CODE_OF_CONDUCT.md
├── CONTRIBUTING.md
├── LICENSE                         # Apache-2.0 nguyên văn
├── LICENSE-MIT
├── NOTICE
├── README.md                       # English
├── README.vi.md                    # Tiếng Việt
├── SECURITY.md
├── TRADEMARKS.md
├── arch/layering.toml
├── clippy.toml
├── deny.toml
├── rust-toolchain.toml
├── rustfmt.toml
├── docs/
│   ├── decisions/
│   │   ├── README.md
│   │   └── 0001-p0-foundations.md
│   └── design/
│       ├── functional-spec.md
│       ├── proposal-appendix-traceability.md
│       └── proposal.md
├── crates/
│   ├── corro/                {Cargo.toml, src/lib.rs, src/main.rs, src/cli.rs, src/exit.rs}
│   ├── corro-advisory/       {Cargo.toml, src/lib.rs}
│   ├── corro-agent/          {Cargo.toml, src/main.rs}
│   ├── corro-config/         {Cargo.toml, src/lib.rs}
│   ├── corro-engine-sca/     {Cargo.toml, src/lib.rs, src/detect.rs}
│   ├── corro-export/         {Cargo.toml, src/lib.rs}
│   ├── corro-kernel/         {Cargo.toml, src/lib.rs, src/action.rs, src/engagement.rs, src/gate.rs,
│   │                          src/permit.rs, src/refusal.rs, src/roe.rs, src/scope.rs, src/window.rs}
│   ├── corro-model/          {Cargo.toml, src/lib.rs, src/canon.rs, src/ecosystem.rs, src/engagement.rs,
│   │                          src/hash.rs, src/id.rs, src/time.rs}
│   ├── corro-pipeline/       {Cargo.toml, src/lib.rs}
│   ├── corro-plugin-host/    {Cargo.toml, src/lib.rs}
│   ├── corro-plugin-sdk/     {Cargo.toml, src/lib.rs, wit/sca.wit}
│   ├── corro-server/         {Cargo.toml, src/main.rs}
│   ├── corro-store/          {Cargo.toml, src/lib.rs}
│   ├── corro-store-conformance/ {Cargo.toml, src/lib.rs}
│   ├── corro-store-sqlite/   {Cargo.toml, src/lib.rs}
│   └── corro-testkit/        {Cargo.toml, src/lib.rs}
└── xtask/
    ├── Cargo.toml
    ├── src/{lib.rs, main.rs, layering.rs}
    └── tests/layering.rs
```

`docs/design/` chứa bản sao nguyên văn của ba tài liệu thiết kế đã duyệt (`proposal.md`, `proposal-appendix-traceability.md`, `functional-spec.md`), giữ tên file để liên kết tương đối trong `proposal.md` vẫn đúng. Chuyển line ending sang LF khi chép.

### 9.2 File gốc

**`Cargo.toml`**

```toml
[workspace]
resolver = "3"
members = ["crates/*", "xtask"]

[workspace.package]
version = "0.0.0"
edition = "2024"
rust-version = "1.98"
license = "Apache-2.0"
authors = ["The Corroborant Authors"]
publish = false

[workspace.dependencies]
# Internal crates (path only; never published in P0).
corro-advisory = { path = "crates/corro-advisory" }
corro-config = { path = "crates/corro-config" }
corro-engine-sca = { path = "crates/corro-engine-sca" }
corro-export = { path = "crates/corro-export" }
corro-kernel = { path = "crates/corro-kernel" }
corro-model = { path = "crates/corro-model" }
corro-pipeline = { path = "crates/corro-pipeline" }
corro-plugin-host = { path = "crates/corro-plugin-host" }
corro-plugin-sdk = { path = "crates/corro-plugin-sdk" }
corro-store = { path = "crates/corro-store" }
corro-store-conformance = { path = "crates/corro-store-conformance" }
corro-store-sqlite = { path = "crates/corro-store-sqlite" }
corro-testkit = { path = "crates/corro-testkit" }

# External crates used by the scaffold. Later milestones add the rest of §5.2 here.
clap = { version = "4.6.10", features = ["derive"] }
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
sha2 = "0.11.3"
thiserror = "2.0.27"
toml = "1.2.3"

[workspace.lints.rust]
unsafe_code = "forbid"
rust_2018_idioms = { level = "warn", priority = -1 }

[workspace.lints.clippy]
all = { level = "warn", priority = -1 }
dbg_macro = "deny"
todo = "deny"
unimplemented = "deny"
unwrap_used = "deny"
expect_used = "deny"

[profile.dev]
debug = "line-tables-only"

[profile.release]
codegen-units = 1
lto = "thin"
incremental = false
debug = false

[profile.dist]
inherits = "release"
lto = "fat"
strip = "symbols"
```

**`rust-toolchain.toml`**

```toml
[toolchain]
channel = "1.101.0"
components = ["rustfmt", "clippy"]
targets = ["wasm32-wasip2"]
profile = "minimal"
```

**`rustfmt.toml`**

```toml
edition = "2024"
style_edition = "2024"
newline_style = "Unix"
use_field_init_shorthand = true
use_try_shorthand = true
```

**`clippy.toml`**

```toml
allow-unwrap-in-tests = true
allow-expect-in-tests = true
```

**`.cargo/config.toml`**

```toml
[alias]
xtask = "run --package xtask --"
```

**`.gitattributes`**

```text
* text=auto eol=lf
*.rs text eol=lf
*.toml text eol=lf
*.md text eol=lf
*.yml text eol=lf
*.json text eol=lf
*.sql text eol=lf
*.wit text eol=lf
*.lock text eol=lf
*.wasm binary
*.zip binary
*.gz binary
*.png binary
```

**`.gitignore`**

```text
/target/
/fuzz/target/
/fuzz/artifacts/
*.profraw
.DS_Store
/.corro-dev/
```

**`deny.toml`** (cargo-deny 0.22)

```toml
[graph]
all-features = true
targets = [
  "x86_64-unknown-linux-gnu",
  "x86_64-unknown-linux-musl",
  "aarch64-unknown-linux-musl",
  "x86_64-apple-darwin",
  "aarch64-apple-darwin",
  "x86_64-pc-windows-msvc",
  "wasm32-wasip2",
]

[advisories]
yanked = "deny"
unmaintained = "workspace"
unsound = "all"
ignore = []

[licenses]
allow = [
  "Apache-2.0",
  "Apache-2.0 WITH LLVM-exception",
  "MIT",
  "MIT-0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "Zlib",
  "CC0-1.0",
  "Unlicense",
  "BSL-1.0",
  "Unicode-3.0",
  "CDLA-Permissive-2.0",
]
confidence-threshold = 0.93

[licenses.private]
ignore = false

[bans]
multiple-versions = "warn"
wildcards = "deny"
allow-wildcard-paths = true
deny = [
  { name = "openssl", reason = "TLS uses rustls" },
  { name = "openssl-sys", reason = "TLS uses rustls" },
  { name = "native-tls", reason = "TLS uses rustls" },
  { name = "aws-lc-sys", reason = "rustls uses the ring provider" },
]

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
```

**`arch/layering.toml`**

```toml
# Single source of truth for internal dependency layering (checked by `cargo xtask layering`
# and xtask/tests/layering.rs).
#   deps    = internal crates allowed in [dependencies] and [build-dependencies]
#   dev     = extra internal crates allowed in [dev-dependencies]
#   forbid  = external crates this crate must never depend on (normal/build sections)
#   licence = exact `license` value required in the crate manifest
#   product = binaries of this crate count toward the R-19 budget
# Any internal edge not listed here fails CI.

[budget]
product_binaries = 4

[crate.corro-model]
licence = "Apache-2.0"
deps = []
forbid = ["tokio", "reqwest", "hyper", "sqlx", "wasmtime", "cedar-policy"]

[crate.corro-plugin-sdk]
licence = "MIT OR Apache-2.0"
deps = []
forbid = ["tokio", "reqwest", "hyper", "sqlx", "wasmtime"]

[crate.corro-engine-sca]
licence = "MIT OR Apache-2.0"
deps = ["corro-plugin-sdk"]
forbid = ["tokio", "reqwest", "hyper", "sqlx", "wasmtime"]

[crate.corro-store]
licence = "Apache-2.0"
deps = ["corro-model"]
dev = ["corro-testkit"]
forbid = ["reqwest", "hyper", "wasmtime"]

[crate.corro-store-sqlite]
licence = "Apache-2.0"
deps = ["corro-model", "corro-store"]
dev = ["corro-store-conformance", "corro-testkit"]
forbid = ["reqwest", "hyper", "wasmtime"]

[crate.corro-store-conformance]
licence = "Apache-2.0"
deps = ["corro-model", "corro-store"]

[crate.corro-kernel]
licence = "Apache-2.0"
deps = ["corro-model", "corro-store"]
dev = ["corro-testkit", "corro-store-sqlite"]
forbid = ["tokio", "reqwest", "hyper", "sqlx", "wasmtime"]

[crate.corro-config]
licence = "Apache-2.0"
deps = ["corro-model", "corro-kernel"]
dev = ["corro-testkit"]
forbid = ["reqwest", "hyper", "sqlx", "wasmtime"]

[crate.corro-plugin-host]
licence = "Apache-2.0"
deps = ["corro-model", "corro-kernel", "corro-plugin-sdk"]
dev = ["corro-testkit"]
forbid = ["reqwest", "hyper", "sqlx"]

[crate.corro-advisory]
licence = "Apache-2.0"
deps = ["corro-model", "corro-store"]
dev = ["corro-testkit", "corro-store-sqlite"]
forbid = ["wasmtime"]

[crate.corro-export]
licence = "Apache-2.0"
deps = ["corro-model"]
dev = ["corro-testkit"]
forbid = ["tokio", "reqwest", "hyper", "sqlx", "wasmtime"]

[crate.corro-pipeline]
licence = "Apache-2.0"
deps = ["corro-model", "corro-store", "corro-kernel", "corro-plugin-host", "corro-advisory", "corro-export"]
dev = ["corro-testkit", "corro-store-sqlite"]
forbid = ["reqwest", "hyper"]

[crate.corro]
licence = "Apache-2.0"
product = true
deps = [
  "corro-model", "corro-config", "corro-store", "corro-store-sqlite", "corro-kernel",
  "corro-plugin-host", "corro-advisory", "corro-export", "corro-pipeline",
]
dev = ["corro-testkit"]

[crate.corro-server]
licence = "Apache-2.0"
product = true
deps = ["corro-model", "corro-config", "corro-store", "corro-kernel", "corro-pipeline", "corro-export"]

[crate.corro-agent]
licence = "Apache-2.0"
product = true
deps = ["corro-model", "corro-config"]

[crate.corro-testkit]
licence = "Apache-2.0"
deps = ["corro-model"]

[crate.xtask]
licence = "Apache-2.0"
deps = []
```

**`.github/workflows/ci.yml`**

```yaml
name: ci

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true

env:
  CARGO_TERM_COLOR: always
  CARGO_INCREMENTAL: "0"
  RUST_BACKTRACE: "1"
  TOOLCHAIN: "1.101.0"
  MSRV: "1.98.0"

jobs:
  fmt:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - run: rustup toolchain install "$TOOLCHAIN" --profile minimal --component rustfmt
      - run: cargo fmt --all --check

  clippy:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - run: rustup toolchain install "$TOOLCHAIN" --profile minimal --component clippy
      - run: cargo clippy --workspace --all-targets --locked -- -D warnings

  test:
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-24.04, macos-15, windows-2025]
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@v5
      - run: rustup toolchain install ${{ env.TOOLCHAIN }} --profile minimal
      - run: cargo test --workspace --locked

  layering:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - run: rustup toolchain install "$TOOLCHAIN" --profile minimal
      - run: cargo xtask layering

  msrv:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - run: rustup toolchain install "$MSRV" --profile minimal
      - run: cargo +"$MSRV" check --workspace --all-targets --locked

  deny:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - run: rustup toolchain install "$TOOLCHAIN" --profile minimal
      - run: cargo install --locked cargo-deny --version 0.22.3
      - run: cargo deny --locked check

  audit:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
      - run: rustup toolchain install "$TOOLCHAIN" --profile minimal
      - run: cargo install --locked cargo-audit --version 0.23.0
      - run: cargo audit --deny warnings

  dco:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
      - name: Every commit carries a DCO sign-off
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
        run: |
          set -euo pipefail
          status=0
          for sha in $(git rev-list --no-merges "$BASE_SHA..$HEAD_SHA"); do
            if ! git show -s --format=%B "$sha" | grep -Eq '^Signed-off-by: .+ <.+>$'; then
              echo "::error::commit $sha has no 'Signed-off-by:' trailer (see CONTRIBUTING.md)"
              status=1
            fi
          done
          exit "$status"
```

Việc của M9: ghim mọi action theo full commit SHA, thêm cache, thêm các job ở §6.1.

**`.github/pull_request_template.md`**

```markdown
## What and why

## Rules touched (INV-* / R-*) and the tests that prove them

## Checklist
- [ ] Every commit is signed off (`git commit -s`, see CONTRIBUTING.md)
- [ ] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo xtask layering` pass
- [ ] Changes to `crates/corro-kernel/` have two maintainer reviews
```

### 9.3 Mẫu `Cargo.toml` của crate

Mọi crate dùng mẫu sau; chỉ khác `name`, `description`, `license` (nếu khác workspace) và danh sách dependency ghi ở từng crate.

```toml
[package]
name = "<crate>"
description = "<one line>"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true          # crate SDK/plugin: license = "MIT OR Apache-2.0"
authors.workspace = true
publish.workspace = true

[dependencies]
# xem từng crate

[lints]
workspace = true
```

| Crate | `license` | `[dependencies]` | `[dev-dependencies]` |
| --- | --- | --- | --- |
| corro-model | workspace | `serde.workspace = true`, `serde_json.workspace = true`, `sha2.workspace = true`, `thiserror.workspace = true` | — |
| corro-plugin-sdk | `"MIT OR Apache-2.0"` | — | — |
| corro-engine-sca | `"MIT OR Apache-2.0"` | `corro-plugin-sdk.workspace = true` | — |
| corro-store | workspace | `corro-model.workspace = true`, `thiserror.workspace = true` | — |
| corro-store-sqlite | workspace | `thiserror.workspace = true` | — |
| corro-store-conformance | workspace | — | — |
| corro-kernel | workspace | `corro-model.workspace = true`, `thiserror.workspace = true` | `corro-testkit.workspace = true` |
| corro-config | workspace | `corro-kernel.workspace = true`, `thiserror.workspace = true` | — |
| corro-plugin-host | workspace | `corro-kernel.workspace = true` | — |
| corro-advisory | workspace | `corro-model.workspace = true` | — |
| corro-export | workspace | — | — |
| corro-pipeline | workspace | — | — |
| corro | workspace | `clap.workspace = true` | — |
| corro-server | workspace | — | — |
| corro-agent | workspace | — | — |
| corro-testkit | workspace | `corro-model.workspace = true` | — |
| xtask | workspace (`name = "xtask"`, `version = "0.0.0"`, `publish = false`) | `toml.workspace = true` | — |

Crate binary (`corro`, `corro-server`, `corro-agent`) không cần mục `[[bin]]`: Cargo tự nhận `src/main.rs`.

### 9.4 Mã nguồn từng crate

#### `crates/corro-model`

`src/lib.rs`

```rust
//! Corroborant domain model and product-owned canonical encodings.
//!
//! Everything that is hashed, compared, de-duplicated or shown to a client is
//! encoded through this crate, so results do not depend on host, platform,
//! locale or run order (INV-99, R-16).

pub mod canon;
pub mod ecosystem;
pub mod engagement;
pub mod hash;
pub mod id;
pub mod time;

pub use canon::{CanonError, to_canonical_bytes, to_canonical_value_bytes};
pub use ecosystem::Ecosystem;
pub use engagement::EngagementStatus;
pub use hash::{Digest32, HashDomain, HashDomainError, framed_sha256, sha256};
pub use id::{BoundaryId, EngagementId, IdError, PrincipalId};
pub use time::{Clock, SystemClock, TimeError, UtcTimestamp};
```

`src/canon.rs`

```rust
//! RFC 8785 (JSON Canonicalization Scheme) encoder owned by Corroborant.
//!
//! Profile `corro-jcs-1`: RFC 8785 restricted to integers in the I-JSON safe
//! range. Non-integer numbers are rejected, so canonical bytes never depend on
//! floating-point formatting. Object members are sorted by their names as
//! UTF-16 code units (RFC 8785, section 3.2.3).

use serde::Serialize;
use serde_json::{Number, Value};

/// Largest integer magnitude allowed in canonical JSON (2^53 - 1).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Maximum nesting depth accepted by the encoder.
pub const MAX_DEPTH: usize = 128;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Errors raised while producing canonical JSON.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonError {
    /// A number with a fraction or an exponent was found.
    #[error("canonical JSON accepts integers only")]
    NonIntegerNumber,
    /// An integer outside the I-JSON safe range was found.
    #[error("integer outside the range -(2^53-1)..=2^53-1")]
    IntegerOutOfRange,
    /// The value nests deeper than 128 levels.
    #[error("value nests deeper than 128 levels")]
    TooDeep,
    /// The value could not be converted to JSON.
    #[error("value cannot be represented as JSON: {0}")]
    NotJson(String),
}

/// Encodes any serialisable value as canonical JSON bytes.
pub fn to_canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonError> {
    let json = serde_json::to_value(value).map_err(|error| CanonError::NotJson(error.to_string()))?;
    to_canonical_value_bytes(&json)
}

/// Encodes a JSON value as canonical bytes.
pub fn to_canonical_value_bytes(value: &Value) -> Result<Vec<u8>, CanonError> {
    let mut out = Vec::with_capacity(64);
    write_value(value, &mut out, 0)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), CanonError> {
    if depth > MAX_DEPTH {
        return Err(CanonError::TooDeep);
    }
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(number) => write_number(number, out)?,
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (index, (name, member)) in members.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(name, out);
                out.push(b':');
                write_value(member, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_number(number: &Number, out: &mut Vec<u8>) -> Result<(), CanonError> {
    if number.is_f64() {
        return Err(CanonError::NonIntegerNumber);
    }
    match number.as_i64() {
        Some(int) if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&int) => {
            out.extend_from_slice(int.to_string().as_bytes());
            Ok(())
        }
        _ => Err(CanonError::IntegerOutOfRange),
    }
}

fn write_string(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            control if u32::from(control) < 0x20 => {
                let code = u32::from(control);
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(code >> 4) as usize]);
                out.push(HEX[(code & 0x0f) as usize]);
            }
            other => {
                let mut buffer = [0_u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canon(value: &Value) -> String {
        String::from_utf8(to_canonical_value_bytes(value).unwrap()).unwrap()
    }

    #[test]
    fn members_are_sorted_and_whitespace_is_removed() {
        let value = json!({"b": 1, "a": [true, null, "x"]});
        assert_eq!(canon(&value), r#"{"a":[true,null,"x"],"b":1}"#);
    }

    #[test]
    fn member_names_sort_by_utf16_code_units() {
        // RFC 8785 section 3.2.3: U+1F600 (surrogate D83D) sorts before U+FB33.
        let value = json!({
            "\u{20ac}": "Euro Sign",
            "\r": "Carriage Return",
            "\u{fb33}": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "\u{1f600}": "Emoji: Grinning Face",
            "\u{80}": "Control",
            "\u{f6}": "Latin Small Letter O With Diaeresis"
        });
        let expected = concat!(
            "{\"\\r\":\"Carriage Return\",",
            "\"1\":\"One\",",
            "\"\u{80}\":\"Control\",",
            "\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",",
            "\"\u{20ac}\":\"Euro Sign\",",
            "\"\u{1f600}\":\"Emoji: Grinning Face\",",
            "\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
        assert_eq!(canon(&value), expected);
    }

    #[test]
    fn control_characters_use_lowercase_unicode_escapes() {
        let value = json!("a\u{1}b\"c\\d\u{1f}");
        assert_eq!(canon(&value), "\"a\\u0001b\\\"c\\\\d\\u001f\"");
    }

    #[test]
    fn non_integer_numbers_are_rejected() {
        assert_eq!(
            to_canonical_value_bytes(&json!(1.5)),
            Err(CanonError::NonIntegerNumber)
        );
        assert_eq!(
            to_canonical_value_bytes(&json!(1.0)),
            Err(CanonError::NonIntegerNumber)
        );
    }

    #[test]
    fn integers_outside_the_safe_range_are_rejected() {
        let too_big = json!(9_007_199_254_740_992_i64);
        assert_eq!(
            to_canonical_value_bytes(&too_big),
            Err(CanonError::IntegerOutOfRange)
        );
        assert_eq!(canon(&json!(-9_007_199_254_740_991_i64)), "-9007199254740991");
    }

    #[test]
    fn serialisable_structs_encode_like_their_json_value() {
        #[derive(Serialize)]
        struct Sample {
            zeta: u32,
            alpha: &'static str,
        }
        let bytes = to_canonical_bytes(&Sample { zeta: 7, alpha: "x" }).unwrap();
        assert_eq!(bytes, br#"{"alpha":"x","zeta":7}"#.to_vec());
    }
}
```

`src/hash.rs`

```rust
//! Domain-separated, length-prefixed SHA-256 owned by Corroborant.
//!
//! Frame (integers big-endian):
//! `"CORRO-H1"` (8 bytes) || u16 domain length || domain (ASCII) ||
//! u64 payload length || payload.

use std::fmt;

use sha2::{Digest, Sha256};

/// Magic prefix of every framed hash input.
pub const FRAME_MAGIC: &[u8; 8] = b"CORRO-H1";

/// A 32-byte SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest32([u8; 32]);

impl Digest32 {
    /// Wraps raw digest bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hexadecimal form (64 characters).
    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.to_hex())
    }
}

impl fmt::Debug for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest32({self})")
    }
}

/// Lowercase hexadecimal encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Errors for invalid hash domains.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HashDomainError {
    /// The domain is empty or longer than 128 bytes.
    #[error("hash domain must be 1..=128 bytes")]
    Length,
    /// The domain does not match `[a-z][a-z0-9.-]*`.
    #[error("hash domain must match [a-z][a-z0-9.-]*")]
    Charset,
}

/// A validated hash domain such as `corro.evidence.link.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashDomain(&'static str);

impl HashDomain {
    /// Validates a domain string.
    pub fn new(domain: &'static str) -> Result<Self, HashDomainError> {
        let bytes = domain.as_bytes();
        if bytes.is_empty() || bytes.len() > 128 {
            return Err(HashDomainError::Length);
        }
        let first_is_letter = bytes[0].is_ascii_lowercase();
        let rest_is_valid = bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'-');
        if first_is_letter && rest_is_valid {
            Ok(Self(domain))
        } else {
            Err(HashDomainError::Charset)
        }
    }

    /// Builds a registry constant; `domains::ALL` is validated by a unit test.
    pub(crate) const fn trusted(domain: &'static str) -> Self {
        Self(domain)
    }

    /// The domain text.
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// Registry of every hash domain used by Corroborant (one place, R-16).
pub mod domains {
    use super::HashDomain;

    /// Test vectors only.
    pub const TEST: HashDomain = HashDomain::trusted("corro.test.v1");
    /// Boundary identifiers.
    pub const ID_BOUNDARY: HashDomain = HashDomain::trusted("corro.id.boundary.v1");
    /// Principal identifiers.
    pub const ID_PRINCIPAL: HashDomain = HashDomain::trusted("corro.id.principal.v1");
    /// Engagement identifiers.
    pub const ID_ENGAGEMENT: HashDomain = HashDomain::trusted("corro.id.engagement.v1");

    /// Every registered domain.
    pub const ALL: &[HashDomain] = &[TEST, ID_BOUNDARY, ID_PRINCIPAL, ID_ENGAGEMENT];
}

/// Plain SHA-256 of raw bytes (artifact content digests).
pub fn sha256(bytes: &[u8]) -> Digest32 {
    let output = Sha256::digest(bytes);
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&output[..]);
    Digest32(digest)
}

/// SHA-256 over the Corroborant frame for `domain` and `payload`.
pub fn framed_sha256(domain: HashDomain, payload: &[u8]) -> Digest32 {
    let name = domain.as_str().as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(FRAME_MAGIC);
    hasher.update((name.len() as u16).to_be_bytes());
    hasher.update(name);
    hasher.update((payload.len() as u64).to_be_bytes());
    hasher.update(payload);
    let output = hasher.finalize();
    let mut digest = [0_u8; 32];
    digest.copy_from_slice(&output[..]);
    Digest32(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_sha256_matches_the_fips_180_vector() {
        assert_eq!(
            sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn framed_hash_matches_the_golden_vectors() {
        assert_eq!(
            framed_sha256(domains::TEST, br#"{"a":1}"#).to_hex(),
            "76f5a39f2b8f2dca557893a236642b6a0278de6de5a26c88b51bd6f3b02f807a"
        );
        assert_eq!(
            framed_sha256(domains::TEST, b"").to_hex(),
            "d3c14e0472179b081ecb9ef0ecea73191ed166059ca178b23af3cfe180077993"
        );
    }

    #[test]
    fn domains_separate_identical_payloads() {
        assert_ne!(
            framed_sha256(domains::ID_BOUNDARY, b"x"),
            framed_sha256(domains::ID_ENGAGEMENT, b"x")
        );
    }

    #[test]
    fn every_registered_domain_is_valid_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for domain in domains::ALL {
            assert_eq!(HashDomain::new(domain.as_str()), Ok(*domain));
            assert!(seen.insert(domain.as_str()), "duplicate {}", domain.as_str());
        }
    }

    #[test]
    fn invalid_domains_are_rejected() {
        assert_eq!(HashDomain::new(""), Err(HashDomainError::Length));
        assert_eq!(HashDomain::new("Corro.x"), Err(HashDomainError::Charset));
        assert_eq!(HashDomain::new("1corro"), Err(HashDomainError::Charset));
    }

    #[test]
    fn display_carries_the_algorithm_prefix() {
        let digest = Digest32::from_bytes([0_u8; 32]);
        assert_eq!(digest.to_string(), format!("sha256:{}", "0".repeat(64)));
    }
}
```

Vector vàng được tính độc lập với mã Rust: `76f5…807a` = SHA-256 của byte `43 4f 52 52 4f 2d 48 31 00 0d` + `corro.test.v1` + `00 00 00 00 00 00 00 07` + `{"a":1}`.

`src/id.rs`

```rust
//! Deterministic, typed identifiers.
//!
//! An identifier is `<prefix>-<32 lowercase hex>`: the first 128 bits of the
//! framed SHA-256 of the canonical JSON of its natural key (INV-99, INV-105).

use std::fmt;

use serde::Serialize;

use crate::canon::{CanonError, to_canonical_bytes};
use crate::hash::{HashDomain, domains, framed_sha256};

/// Errors raised when deriving or parsing identifiers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The natural key could not be canonicalised.
    #[error("natural key is not canonical JSON: {0}")]
    Canon(#[from] CanonError),
    /// The text is not `<prefix>-<32 lowercase hex>`.
    #[error("malformed identifier {text:?}, expected prefix {prefix:?}")]
    Malformed {
        /// The rejected text.
        text: String,
        /// The expected prefix.
        prefix: &'static str,
    },
}

fn format_id(prefix: &str, domain: HashDomain, canonical: &[u8]) -> String {
    let hex = framed_sha256(domain, canonical).to_hex();
    format!("{prefix}-{}", &hex[..32])
}

fn is_well_formed(prefix: &str, text: &str) -> bool {
    match text.strip_prefix(prefix).and_then(|rest| rest.strip_prefix('-')) {
        Some(hex) => {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

macro_rules! typed_id {
    ($(#[$meta:meta])* $name:ident, $prefix:literal, $domain:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Text prefix of this identifier kind.
            pub const PREFIX: &'static str = $prefix;

            /// Derives the identifier from its natural key.
            pub fn derive<K: Serialize + ?Sized>(natural_key: &K) -> Result<Self, IdError> {
                let canonical = to_canonical_bytes(natural_key)?;
                Ok(Self(format_id($prefix, $domain, &canonical)))
            }

            /// Parses and validates the text form.
            pub fn parse(text: &str) -> Result<Self, IdError> {
                if is_well_formed($prefix, text) {
                    Ok(Self(text.to_owned()))
                } else {
                    Err(IdError::Malformed {
                        text: text.to_owned(),
                        prefix: $prefix,
                    })
                }
            }

            /// The text form.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }
    };
}

typed_id!(
    /// Identifier of an isolation boundary (`bnd-…`).
    BoundaryId,
    "bnd",
    domains::ID_BOUNDARY
);

typed_id!(
    /// Identifier of a principal (`prn-…`).
    PrincipalId,
    "prn",
    domains::ID_PRINCIPAL
);

typed_id!(
    /// Identifier of an engagement (`eng-…`).
    EngagementId,
    "eng",
    domains::ID_ENGAGEMENT
);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn engagement_id_matches_the_golden_vector() {
        let key = json!({
            "boundary": "bnd-00000000000000000000000000000000",
            "slug": "local-quickstart"
        });
        let id = EngagementId::derive(&key).unwrap();
        assert_eq!(id.as_str(), "eng-817aa4dbc2006a8f80e8250252e818e8");
    }

    #[test]
    fn derivation_ignores_member_order() {
        let a = BoundaryId::derive(&json!({"x": 1, "y": 2})).unwrap();
        let b = BoundaryId::derive(&json!({"y": 2, "x": 1})).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn parse_accepts_only_the_canonical_text_form() {
        assert!(BoundaryId::parse("bnd-00000000000000000000000000000000").is_ok());
        assert!(BoundaryId::parse("bnd-0000000000000000000000000000000A").is_err());
        assert!(BoundaryId::parse("eng-00000000000000000000000000000000").is_err());
        assert!(BoundaryId::parse("bnd-000").is_err());
    }
}
```

`src/time.rs`

```rust
//! Canonical UTC timestamps: RFC 3339, `Z` suffix, exactly six fractional digits.
//!
//! Example: `2027-01-04T09:30:00.000000Z`. The text form sorts lexically in
//! chronological order. Range: years 0001 to 9999; no leap seconds.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 86_400;
/// 0001-01-01T00:00:00Z in microseconds since the Unix epoch.
const MIN_MICROS: i64 = -62_135_596_800 * MICROS_PER_SECOND;
/// 9999-12-31T23:59:59.999999Z in microseconds since the Unix epoch.
const MAX_MICROS: i64 = 253_402_300_799 * MICROS_PER_SECOND + 999_999;

/// Errors for timestamps outside the canonical form or range.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    /// The value is outside years 0001..=9999.
    #[error("timestamp outside years 0001..=9999")]
    OutOfRange,
    /// The text is not in the canonical form.
    #[error("timestamp {0:?} is not canonical (YYYY-MM-DDTHH:MM:SS.ffffffZ)")]
    NotCanonical(String),
    /// The system clock is before the Unix epoch or unreadable.
    #[error("system clock unavailable")]
    ClockUnavailable,
}

/// A UTC instant with microsecond precision.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp(i64);

impl UtcTimestamp {
    /// Builds a timestamp from microseconds since the Unix epoch.
    pub fn from_unix_micros(micros: i64) -> Result<Self, TimeError> {
        if (MIN_MICROS..=MAX_MICROS).contains(&micros) {
            Ok(Self(micros))
        } else {
            Err(TimeError::OutOfRange)
        }
    }

    /// Microseconds since the Unix epoch.
    pub const fn unix_micros(self) -> i64 {
        self.0
    }

    /// Adds (or, when negative, subtracts) whole seconds.
    pub fn checked_add_seconds(self, seconds: i64) -> Result<Self, TimeError> {
        let delta = seconds
            .checked_mul(MICROS_PER_SECOND)
            .ok_or(TimeError::OutOfRange)?;
        let micros = self.0.checked_add(delta).ok_or(TimeError::OutOfRange)?;
        Self::from_unix_micros(micros)
    }

    /// Parses the canonical text form only.
    pub fn parse_canonical(text: &str) -> Result<Self, TimeError> {
        parse(text).ok_or_else(|| TimeError::NotCanonical(text.to_owned()))
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.0.div_euclid(MICROS_PER_SECOND);
        let micros = self.0.rem_euclid(MICROS_PER_SECOND);
        let days = seconds.div_euclid(SECONDS_PER_DAY);
        let second_of_day = seconds.rem_euclid(SECONDS_PER_DAY);
        let (year, month, day) = civil_from_days(days);
        let hour = second_of_day / 3_600;
        let minute = (second_of_day % 3_600) / 60;
        let second = second_of_day % 60;
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z"
        )
    }
}

impl fmt::Debug for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UtcTimestamp({self})")
    }
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian calendar.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// (year, month, day) to days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
    }
}

fn digits(bytes: &[u8], start: usize, len: usize) -> Option<i64> {
    let slice = bytes.get(start..start + len)?;
    let mut value = 0_i64;
    for &byte in slice {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i64::from(byte - b'0');
    }
    Some(value)
}

fn parse(text: &str) -> Option<UtcTimestamp> {
    let b = text.as_bytes();
    if b.len() != 27 {
        return None;
    }
    let separators = [
        (4, b'-'),
        (7, b'-'),
        (10, b'T'),
        (13, b':'),
        (16, b':'),
        (19, b'.'),
        (26, b'Z'),
    ];
    if separators.iter().any(|&(index, expected)| b[index] != expected) {
        return None;
    }
    let year = digits(b, 0, 4)?;
    let month = digits(b, 5, 2)?;
    let day = digits(b, 8, 2)?;
    let hour = digits(b, 11, 2)?;
    let minute = digits(b, 14, 2)?;
    let second = digits(b, 17, 2)?;
    let micros = digits(b, 20, 6)?;
    let valid = (1..=9_999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !valid {
        return None;
    }
    let seconds = days_from_civil(year, month, day) * SECONDS_PER_DAY
        + hour * 3_600
        + minute * 60
        + second;
    UtcTimestamp::from_unix_micros(seconds * MICROS_PER_SECOND + micros).ok()
}

/// Source of the current time; injected so the kernel stays deterministic in tests.
pub trait Clock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Result<UtcTimestamp, TimeError>;
}

/// Clock backed by the operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Result<UtcTimestamp, TimeError> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| TimeError::ClockUnavailable)?;
        let micros = i64::try_from(elapsed.as_micros()).map_err(|_| TimeError::OutOfRange)?;
        UtcTimestamp::from_unix_micros(micros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(micros: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_micros(micros).unwrap()
    }

    #[test]
    fn formats_known_instants() {
        assert_eq!(ts(0).to_string(), "1970-01-01T00:00:00.000000Z");
        assert_eq!(ts(951_782_400_000_000).to_string(), "2000-02-29T00:00:00.000000Z");
        assert_eq!(ts(-1).to_string(), "1969-12-31T23:59:59.999999Z");
        assert_eq!(ts(MIN_MICROS).to_string(), "0001-01-01T00:00:00.000000Z");
        assert_eq!(ts(MAX_MICROS).to_string(), "9999-12-31T23:59:59.999999Z");
    }

    #[test]
    fn parse_round_trips_the_canonical_form() {
        for micros in [0, 1, -1, 951_782_400_123_456, MIN_MICROS, MAX_MICROS] {
            let text = ts(micros).to_string();
            assert_eq!(UtcTimestamp::parse_canonical(&text), Ok(ts(micros)));
        }
    }

    #[test]
    fn parse_rejects_non_canonical_text() {
        for text in [
            "2027-01-04T09:30:00Z",
            "2027-01-04T09:30:00.000000+00:00",
            "2027-02-29T00:00:00.000000Z",
            "2027-01-04t09:30:00.000000Z",
            "2027-01-04T24:00:00.000000Z",
            "2027-01-04T23:59:60.000000Z",
        ] {
            assert!(UtcTimestamp::parse_canonical(text).is_err(), "{text}");
        }
    }

    #[test]
    fn range_is_enforced() {
        assert_eq!(
            UtcTimestamp::from_unix_micros(MAX_MICROS + 1),
            Err(TimeError::OutOfRange)
        );
        assert_eq!(
            UtcTimestamp::from_unix_micros(MIN_MICROS - 1),
            Err(TimeError::OutOfRange)
        );
    }
}
```

`src/ecosystem.rs`

```rust
//! Package ecosystems supported in P0, with their Package-URL types.

/// A package ecosystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    /// Rust crates (crates.io).
    Cargo,
    /// npm packages.
    Npm,
    /// Go modules.
    Go,
    /// Python packages (PyPI).
    PyPi,
}

impl Ecosystem {
    /// Every supported ecosystem.
    pub const ALL: [Self; 4] = [Self::Cargo, Self::Npm, Self::Go, Self::PyPi];

    /// The Package-URL type (`pkg:<type>/…`).
    pub const fn purl_type(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Npm => "npm",
            Self::Go => "golang",
            Self::PyPi => "pypi",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purl_types_are_unique() {
        let mut types: Vec<&str> = Ecosystem::ALL.iter().map(|e| e.purl_type()).collect();
        types.sort_unstable();
        types.dedup();
        assert_eq!(types.len(), Ecosystem::ALL.len());
    }
}
```

`src/engagement.rs`

```rust
//! Engagement lifecycle states. The transition rules live in `corro-kernel` (INV-4).

/// Lifecycle state of an engagement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EngagementStatus {
    /// Being prepared; may execute.
    Draft,
    /// Authorised work in progress; may execute.
    Active,
    /// Work finished; may not execute.
    Completed,
    /// Terminal; may not execute.
    Archived,
}

impl EngagementStatus {
    /// Every status, in lifecycle order.
    pub const ALL: [Self; 4] = [Self::Draft, Self::Active, Self::Completed, Self::Archived];

    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Archived => "archived",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_stable() {
        let names: Vec<&str> = EngagementStatus::ALL.iter().map(|s| s.as_str()).collect();
        assert_eq!(names, ["draft", "active", "completed", "archived"]);
    }
}
```

#### `crates/corro-kernel`

`src/lib.rs`

```rust
//! Corroborant governance kernel: the single ordered gate and its admission token.
//!
//! P0 scaffold: synchronous gate over in-memory inputs. Milestone M3 moves the
//! audit port onto `corro-store` and adds authorisation, acceptable use,
//! evidence and audit services.

pub mod action;
pub mod engagement;
pub mod gate;
pub mod permit;
pub mod refusal;
pub mod roe;
pub mod scope;
pub mod window;

pub use action::{Action, ScaAnalyze};
pub use gate::{ExecutionGate, GateAudit, SandboxProbe};
pub use permit::Permit;
pub use refusal::{GateStep, Refusal, RefusalReason};
```

`src/action.rs`

```rust
//! The closed set of gated actions. Only this crate can define actions.

mod sealed {
    /// Prevents implementations of [`super::Action`] outside the kernel.
    pub trait Sealed {}
}

/// A gated action. Its tool family is the prefix of [`Action::NAME`] before the first `.` (INV-7).
pub trait Action: sealed::Sealed + Send + Sync + 'static {
    /// Stable action name, for example `sca.analyze`.
    const NAME: &'static str;
}

/// Software-composition analysis of an acquired target (the only P0 action).
#[derive(Debug)]
pub enum ScaAnalyze {}

impl sealed::Sealed for ScaAnalyze {}

impl Action for ScaAnalyze {
    const NAME: &'static str = "sca.analyze";
}

/// The tool family of an action name: its prefix before the first `.`.
pub fn tool_family_of(action_name: &str) -> &str {
    action_name.split('.').next().unwrap_or(action_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_family_is_the_stable_prefix() {
        assert_eq!(tool_family_of(ScaAnalyze::NAME), "sca");
        assert_eq!(tool_family_of("recon.dns.passive"), "recon");
    }
}
```

`src/refusal.rs`

```rust
//! Refusals carry a stable, machine-readable reason (INV-9, INV-96).

use std::fmt;

/// The ordered steps of the execution gate (INV-9, INV-10, INV-12, INV-13).
/// Declaration order is evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GateStep {
    /// 1. Engagement lifecycle allows execution.
    Lifecycle,
    /// 2. The authorisation window contains the decision time.
    Window,
    /// 3. The target is in scope (skipped for artifact-backed requests).
    Scope,
    /// 4a. Rules of engagement permit the tool family.
    ToolFamily,
    /// 4b. No blackout is active.
    Blackout,
    /// 5. The sandbox and its resource limits can be established.
    Sandbox,
    /// 6. The allow decision is durably audited.
    Audit,
}

impl GateStep {
    /// Every step in evaluation order.
    pub const ORDER: [Self; 7] = [
        Self::Lifecycle,
        Self::Window,
        Self::Scope,
        Self::ToolFamily,
        Self::Blackout,
        Self::Sandbox,
        Self::Audit,
    ];
}

/// Why an action was refused. Codes are a stable public contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RefusalReason {
    /// The engagement is completed or archived.
    EngagementNotExecutable,
    /// The window has not started.
    WindowNotStarted,
    /// The window has ended.
    WindowEnded,
    /// A deny entry matched (a malformed deny entry matches everything).
    ScopeDenied,
    /// No allow entry matched.
    ScopeNotAllowed,
    /// The tool family is not permitted by the rules of engagement.
    ToolFamilyNotPermitted,
    /// A blackout is active.
    BlackoutActive,
    /// The sandbox cannot be established.
    SandboxUnavailable,
    /// Resource limits cannot be enforced.
    ResourceLimitsUnavailable,
    /// The allow decision could not be audited.
    AuditUnavailable,
}

impl RefusalReason {
    /// Every reason, for documentation and uniqueness tests.
    pub const ALL: [Self; 10] = [
        Self::EngagementNotExecutable,
        Self::WindowNotStarted,
        Self::WindowEnded,
        Self::ScopeDenied,
        Self::ScopeNotAllowed,
        Self::ToolFamilyNotPermitted,
        Self::BlackoutActive,
        Self::SandboxUnavailable,
        Self::ResourceLimitsUnavailable,
        Self::AuditUnavailable,
    ];

    /// Stable kebab-case code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::EngagementNotExecutable => "engagement-not-executable",
            Self::WindowNotStarted => "window-not-started",
            Self::WindowEnded => "window-ended",
            Self::ScopeDenied => "scope-denied",
            Self::ScopeNotAllowed => "scope-not-allowed",
            Self::ToolFamilyNotPermitted => "tool-family-not-permitted",
            Self::BlackoutActive => "blackout-active",
            Self::SandboxUnavailable => "sandbox-unavailable",
            Self::ResourceLimitsUnavailable => "resource-limits-unavailable",
            Self::AuditUnavailable => "audit-unavailable",
        }
    }

    /// The gate step that produces this reason.
    pub const fn step(self) -> GateStep {
        match self {
            Self::EngagementNotExecutable => GateStep::Lifecycle,
            Self::WindowNotStarted | Self::WindowEnded => GateStep::Window,
            Self::ScopeDenied | Self::ScopeNotAllowed => GateStep::Scope,
            Self::ToolFamilyNotPermitted => GateStep::ToolFamily,
            Self::BlackoutActive => GateStep::Blackout,
            Self::SandboxUnavailable | Self::ResourceLimitsUnavailable => GateStep::Sandbox,
            Self::AuditUnavailable => GateStep::Audit,
        }
    }
}

/// A refusal: an error value, never mistakable for permission (INV-96).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    reason: RefusalReason,
}

impl Refusal {
    /// Wraps a reason.
    pub const fn new(reason: RefusalReason) -> Self {
        Self { reason }
    }

    /// The reason.
    pub const fn reason(&self) -> RefusalReason {
        self.reason
    }

    /// The gate step that refused.
    pub const fn step(&self) -> GateStep {
        self.reason.step()
    }

    /// The stable code.
    pub const fn code(&self) -> &'static str {
        self.reason.code()
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused: {}", self.code())
    }
}

impl std::error::Error for Refusal {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn refusal_codes_are_unique_kebab_case() {
        let mut seen = BTreeSet::new();
        for reason in RefusalReason::ALL {
            let code = reason.code();
            assert!(seen.insert(code), "duplicate code {code}");
            assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'), "{code}");
        }
    }

    #[test]
    fn declaration_order_is_evaluation_order() {
        let mut sorted = GateStep::ORDER;
        sorted.sort();
        assert_eq!(sorted, GateStep::ORDER);
        for reason in RefusalReason::ALL {
            assert!(GateStep::ORDER.contains(&reason.step()));
        }
    }
}
```

`src/engagement.rs`

```rust
//! Engagement lifecycle rules (INV-4).

use corro_model::EngagementStatus;

/// Only draft and active engagements may execute tools (INV-4).
pub const fn can_execute(status: EngagementStatus) -> bool {
    matches!(status, EngagementStatus::Draft | EngagementStatus::Active)
}

/// Result of a requested status change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// The status changes.
    Changed {
        /// Previous status.
        from: EngagementStatus,
        /// New status.
        to: EngagementStatus,
    },
    /// The engagement already has that status; nothing changes and nothing is audited.
    Unchanged,
}

/// A status change outside the lifecycle graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("engagement cannot move from {from:?} to {to:?}")]
pub struct TransitionError {
    /// Current status.
    pub from: EngagementStatus,
    /// Requested status.
    pub to: EngagementStatus,
}

/// draft -> active -> completed -> archived, with direct moves to archived; archived is terminal.
pub fn transition(
    from: EngagementStatus,
    to: EngagementStatus,
) -> Result<Transition, TransitionError> {
    use EngagementStatus::{Active, Archived, Completed, Draft};
    if from == to {
        return Ok(Transition::Unchanged);
    }
    let allowed = matches!(
        (from, to),
        (Draft, Active) | (Active, Completed) | (Draft | Active | Completed, Archived)
    );
    if allowed {
        Ok(Transition::Changed { from, to })
    } else {
        Err(TransitionError { from, to })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_graph_matches_inv_4() {
        use EngagementStatus::{Active, Archived, Completed, Draft};
        let allowed = [
            (Draft, Active),
            (Active, Completed),
            (Draft, Archived),
            (Active, Archived),
            (Completed, Archived),
        ];
        for from in EngagementStatus::ALL {
            for to in EngagementStatus::ALL {
                let result = transition(from, to);
                if from == to {
                    assert_eq!(result, Ok(Transition::Unchanged));
                } else if allowed.contains(&(from, to)) {
                    assert_eq!(result, Ok(Transition::Changed { from, to }));
                } else {
                    assert_eq!(result, Err(TransitionError { from, to }));
                }
            }
        }
        assert!(can_execute(Draft) && can_execute(Active));
        assert!(!can_execute(Completed) && !can_execute(Archived));
    }
}
```

`src/window.rs`

```rust
//! The single authorisation-window rule shared by every gate (INV-6, R-1).

use corro_model::UtcTimestamp;

use crate::refusal::RefusalReason;

/// Largest skew tolerance a deployment may configure, in seconds.
pub const MAX_SKEW_SECONDS: u32 = 300;

/// Clock-skew tolerance applied at bounded window edges and blackout edges; default 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct SkewTolerance(u32);

/// Invalid skew configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SkewError {
    /// Above [`MAX_SKEW_SECONDS`].
    #[error("skew of {seconds}s exceeds the 300s cap")]
    AboveCap {
        /// The rejected value.
        seconds: u32,
    },
}

impl SkewTolerance {
    /// Validates a tolerance in seconds.
    pub fn new(seconds: u32) -> Result<Self, SkewError> {
        if seconds > MAX_SKEW_SECONDS {
            Err(SkewError::AboveCap { seconds })
        } else {
            Ok(Self(seconds))
        }
    }

    /// The tolerance in seconds.
    pub const fn seconds(self) -> u32 {
        self.0
    }
}

/// One edge of an authorisation window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowBound {
    /// A fixed instant.
    At(UtcTimestamp),
    /// Deliberately open; the policy must say `"open"` explicitly.
    Open,
}

/// Start (inclusive) and end (exclusive) of authorised execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationWindow {
    /// First authorised instant.
    pub start: WindowBound,
    /// First instant no longer authorised.
    pub end: WindowBound,
}

impl AuthorizationWindow {
    /// The one window rule: `start - skew <= now < end + skew`.
    pub fn check(&self, now: UtcTimestamp, skew: SkewTolerance) -> Result<(), RefusalReason> {
        let skew_seconds = i64::from(skew.seconds());
        if let WindowBound::At(start) = self.start {
            let earliest = start.checked_add_seconds(-skew_seconds).unwrap_or(start);
            if now < earliest {
                return Err(RefusalReason::WindowNotStarted);
            }
        }
        if let WindowBound::At(end) = self.end {
            let latest = end.checked_add_seconds(skew_seconds).unwrap_or(end);
            if now >= latest {
                return Err(RefusalReason::WindowEnded);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use corro_testkit::at_seconds as ts;

    use super::*;

    #[test]
    fn skew_widens_bounded_edges_and_open_edges_stay_open() {
        let skew = SkewTolerance::new(30).unwrap();
        let open_end = AuthorizationWindow {
            start: WindowBound::At(ts(1_000)),
            end: WindowBound::Open,
        };
        assert_eq!(open_end.check(ts(969), skew), Err(RefusalReason::WindowNotStarted));
        assert_eq!(open_end.check(ts(970), skew), Ok(()));
        assert_eq!(open_end.check(ts(9_999_999), skew), Ok(()));

        let open_start = AuthorizationWindow {
            start: WindowBound::Open,
            end: WindowBound::At(ts(1_000)),
        };
        let none = SkewTolerance::default();
        assert_eq!(open_start.check(ts(999), none), Ok(()));
        assert_eq!(open_start.check(ts(1_000), none), Err(RefusalReason::WindowEnded));
        assert_eq!(open_start.check(ts(1_029), skew), Ok(()));
        assert_eq!(open_start.check(ts(1_030), skew), Err(RefusalReason::WindowEnded));
    }

    #[test]
    fn skew_above_the_cap_is_rejected() {
        assert_eq!(
            SkewTolerance::new(301),
            Err(SkewError::AboveCap { seconds: 301 })
        );
        assert_eq!(SkewTolerance::new(300).map(SkewTolerance::seconds), Ok(300));
    }
}
```

`src/roe.rs`

```rust
//! Rules of engagement: permitted tool families and blackouts (INV-7).

use std::collections::BTreeSet;

use corro_model::UtcTimestamp;

use crate::window::SkewTolerance;

/// A period during which nothing runs; start inclusive, end exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blackout {
    /// First instant of the blackout.
    pub start: UtcTimestamp,
    /// First instant after the blackout.
    pub end: UtcTimestamp,
}

impl Blackout {
    /// Whether `now` falls in the blackout widened by `skew` at both edges,
    /// so a tolerance never shrinks a prohibition.
    pub fn is_active(&self, now: UtcTimestamp, skew: SkewTolerance) -> bool {
        let skew_seconds = i64::from(skew.seconds());
        let start = self.start.checked_add_seconds(-skew_seconds).unwrap_or(self.start);
        let end = self.end.checked_add_seconds(skew_seconds).unwrap_or(self.end);
        start <= now && now < end
    }
}

/// Invalid rules of engagement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoeError {
    /// INV-7 requires a non-empty set of tool families.
    #[error("rules of engagement must permit at least one tool family")]
    NoToolFamily,
}

/// Permitted tool families (non-empty) and blackouts. Blackouts only forbid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesOfEngagement {
    tool_families: BTreeSet<String>,
    blackouts: Vec<Blackout>,
}

impl RulesOfEngagement {
    /// Validates and builds the rules.
    pub fn new(tool_families: BTreeSet<String>, blackouts: Vec<Blackout>) -> Result<Self, RoeError> {
        if tool_families.is_empty() {
            return Err(RoeError::NoToolFamily);
        }
        Ok(Self {
            tool_families,
            blackouts,
        })
    }

    /// Whether the tool family is permitted.
    pub fn permits_family(&self, family: &str) -> bool {
        self.tool_families.contains(family)
    }

    /// Whether any blackout is active at `now`.
    pub fn active_blackout(&self, now: UtcTimestamp, skew: SkewTolerance) -> bool {
        self.blackouts.iter().any(|blackout| blackout.is_active(now, skew))
    }
}

#[cfg(test)]
mod tests {
    use corro_testkit::at_seconds as ts;

    use super::*;

    #[test]
    fn rules_need_at_least_one_tool_family() {
        assert_eq!(
            RulesOfEngagement::new(BTreeSet::new(), Vec::new()),
            Err(RoeError::NoToolFamily)
        );
    }

    #[test]
    fn blackouts_forbid_and_widen_by_skew() {
        let families: BTreeSet<String> = ["sca".to_owned()].into_iter().collect();
        let blackout = Blackout {
            start: ts(100),
            end: ts(200),
        };
        let roe = RulesOfEngagement::new(families, vec![blackout]).unwrap();
        let none = SkewTolerance::default();
        assert!(roe.permits_family("sca"));
        assert!(!roe.permits_family("recon"));
        assert!(!roe.active_blackout(ts(99), none));
        assert!(roe.active_blackout(ts(100), none));
        assert!(!roe.active_blackout(ts(200), none));
        assert!(roe.active_blackout(ts(95), SkewTolerance::new(5).unwrap()));
    }
}
```

`src/scope.rs`

```rust
//! Scope matching: deny wins; a malformed deny entry denies everything; a
//! malformed allow entry grants nothing (INV-2). Pure: no name resolution or
//! other I/O (INV-3). Milestone M3 adds the matchers for all eight target kinds.

/// A target an action wants to touch (scaffold subset; M3 adds the other kinds).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// A repository, by normalised location.
    Repository(String),
    /// A domain name, lowercase ASCII.
    Domain(String),
}

/// One scope entry as written in the engagement policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeEntry {
    /// A well-formed entry matching exactly one target.
    Exact(Target),
    /// An entry that failed to parse; kept so INV-2 applies to it.
    Malformed(String),
}

/// In-scope and out-of-scope entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    /// In-scope entries.
    pub allow: Vec<ScopeEntry>,
    /// Out-of-scope entries; they always win.
    pub deny: Vec<ScopeEntry>,
}

/// The outcome of matching one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeDecision {
    /// Allowed by the allow entry at this index.
    Allowed {
        /// Index into [`Scope::allow`].
        allow_index: usize,
    },
    /// Denied by the deny entry at this index.
    Denied {
        /// Index into [`Scope::deny`].
        deny_index: usize,
    },
    /// No allow entry matched.
    NotAllowed,
}

impl Scope {
    /// Decides `target`; deny entries are checked first, so deny always wins.
    pub fn decide(&self, target: &Target) -> ScopeDecision {
        for (deny_index, entry) in self.deny.iter().enumerate() {
            let matches = match entry {
                ScopeEntry::Exact(denied) => denied == target,
                ScopeEntry::Malformed(_) => true,
            };
            if matches {
                return ScopeDecision::Denied { deny_index };
            }
        }
        for (allow_index, entry) in self.allow.iter().enumerate() {
            if matches!(entry, ScopeEntry::Exact(allowed) if allowed == target) {
                return ScopeDecision::Allowed { allow_index };
            }
        }
        ScopeDecision::NotAllowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(path: &str) -> Target {
        Target::Repository(path.to_owned())
    }

    #[test]
    fn deny_wins_over_allow() {
        let scope = Scope {
            allow: vec![ScopeEntry::Exact(repo("/work/app"))],
            deny: vec![ScopeEntry::Exact(repo("/work/app"))],
        };
        assert_eq!(
            scope.decide(&repo("/work/app")),
            ScopeDecision::Denied { deny_index: 0 }
        );
    }

    #[test]
    fn malformed_allow_grants_nothing_and_malformed_deny_denies_all() {
        let allow_only = Scope {
            allow: vec![ScopeEntry::Malformed("*.".to_owned())],
            deny: Vec::new(),
        };
        assert_eq!(allow_only.decide(&repo("/work/app")), ScopeDecision::NotAllowed);

        let with_bad_deny = Scope {
            allow: vec![ScopeEntry::Exact(repo("/work/app"))],
            deny: vec![ScopeEntry::Malformed("[::1".to_owned())],
        };
        assert_eq!(
            with_bad_deny.decide(&Target::Domain("example.com".to_owned())),
            ScopeDecision::Denied { deny_index: 0 }
        );
    }
}
```

`src/permit.rs`

```rust
//! The admission token. Only the gate can construct it (INV-96).

use std::marker::PhantomData;

use corro_model::{EngagementId, UtcTimestamp};

use crate::action::Action;
use crate::scope::Target;

/// Proof that action `A` passed every gate step, including the audit of the allow.
///
/// Fields are private, the constructor is crate-private, and there is no
/// `Clone`, `Copy`, `Default` or `Deserialize`. A runner takes the permit by
/// value, so one permit authorises one run.
///
/// The public accessors compile:
///
/// ```
/// use corro_kernel::{Permit, ScaAnalyze};
/// fn engagement_of(permit: &Permit<ScaAnalyze>) -> &corro_model::EngagementId {
///     permit.engagement()
/// }
/// fn target_of(permit: &Permit<ScaAnalyze>) -> &corro_kernel::scope::Target {
///     permit.target()
/// }
/// ```
///
/// A struct literal outside the kernel does not compile:
///
/// ```compile_fail
/// use corro_kernel::{Permit, ScaAnalyze};
/// fn forge(
///     engagement: corro_model::EngagementId,
///     target: corro_kernel::scope::Target,
///     admitted_at: corro_model::UtcTimestamp,
/// ) -> Permit<ScaAnalyze> {
///     Permit { engagement, target, admitted_at, audit_seq: 0, _action: std::marker::PhantomData }
/// }
/// ```
///
/// The constructor is not reachable outside the kernel:
///
/// ```compile_fail
/// use corro_kernel::{Permit, ScaAnalyze};
/// fn forge(
///     engagement: corro_model::EngagementId,
///     target: corro_kernel::scope::Target,
///     admitted_at: corro_model::UtcTimestamp,
/// ) -> Permit<ScaAnalyze> {
///     Permit::new(engagement, target, admitted_at, 0)
/// }
/// ```
///
/// A permit cannot be duplicated:
///
/// ```compile_fail
/// use corro_kernel::{Permit, ScaAnalyze};
/// fn duplicate(permit: &Permit<ScaAnalyze>) -> Permit<ScaAnalyze> {
///     permit.clone()
/// }
/// ```
#[must_use = "a permit authorises exactly one run; pass it to the runner"]
#[derive(Debug)]
pub struct Permit<A: Action> {
    engagement: EngagementId,
    target: Target,
    admitted_at: UtcTimestamp,
    audit_seq: u64,
    _action: PhantomData<fn() -> A>,
}

impl<A: Action> Permit<A> {
    /// Only `gate.rs` calls this (arch-lint from M3).
    pub(crate) fn new(
        engagement: EngagementId,
        target: Target,
        admitted_at: UtcTimestamp,
        audit_seq: u64,
    ) -> Self {
        Self {
            engagement,
            target,
            admitted_at,
            audit_seq,
            _action: PhantomData,
        }
    }

    /// Engagement under which the action was admitted.
    pub fn engagement(&self) -> &EngagementId {
        &self.engagement
    }

    /// The admitted target.
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Decision time.
    pub fn admitted_at(&self) -> UtcTimestamp {
        self.admitted_at
    }

    /// Sequence number of the audit record of the allow.
    pub fn audit_seq(&self) -> u64 {
        self.audit_seq
    }

    /// The admitted action's name.
    pub fn action_name(&self) -> &'static str {
        A::NAME
    }
}
```

`src/gate.rs`

```rust
//! The single ordered execution gate (INV-9) that mints [`Permit`]s.

use corro_model::{EngagementId, EngagementStatus, UtcTimestamp};

use crate::action::{Action, tool_family_of};
use crate::engagement::can_execute;
use crate::permit::Permit;
use crate::refusal::{Refusal, RefusalReason};
use crate::roe::RulesOfEngagement;
use crate::scope::{Scope, ScopeDecision, Target};
use crate::window::{AuthorizationWindow, SkewTolerance};

/// What the gate knows about the engagement at decision time.
#[derive(Debug, Clone)]
pub struct EngagementSnapshot {
    /// Engagement identifier.
    pub id: EngagementId,
    /// Lifecycle status.
    pub status: EngagementStatus,
    /// Authorisation window.
    pub window: AuthorizationWindow,
    /// Scope.
    pub scope: Scope,
    /// Rules of engagement.
    pub roe: RulesOfEngagement,
}

/// How a request names what it touches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetBinding {
    /// A live target; the scope step applies.
    Live(Target),
    /// An uploaded artifact; the scope step is skipped, every other step applies.
    Artifact(Target),
}

impl TargetBinding {
    /// The bound target.
    pub fn target(&self) -> &Target {
        match self {
            Self::Live(target) | Self::Artifact(target) => target,
        }
    }
}

/// Whether the sandbox and its resource limits can be established (INV-12, INV-13).
pub trait SandboxProbe {
    /// The refusal reason when the sandbox cannot be established.
    fn probe(&self) -> Result<(), RefusalReason>;
}

/// One gate decision, as written to the audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateDecision {
    /// Engagement.
    pub engagement: EngagementId,
    /// Action name.
    pub action: &'static str,
    /// Decision time.
    pub decided_at: UtcTimestamp,
    /// `None` for an allow.
    pub refusal: Option<RefusalReason>,
}

/// The audit backend could not commit the record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("audit record could not be committed: {0}")]
pub struct AuditFailure(pub String);

/// The gate's audit port (INV-10).
pub trait GateAudit {
    /// Durably records an allow and returns its audit sequence number; failure refuses the action.
    fn record_allow(&mut self, decision: &GateDecision) -> Result<u64, AuditFailure>;
    /// Records a refusal; the gate ignores failures (best-effort).
    fn record_refusal(&mut self, decision: &GateDecision) -> Result<(), AuditFailure>;
}

/// The execution gate.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionGate {
    skew: SkewTolerance,
}

impl ExecutionGate {
    /// A gate applying the deployment's single skew tolerance.
    pub const fn new(skew: SkewTolerance) -> Self {
        Self { skew }
    }

    /// Runs the steps in `GateStep::ORDER` and stops at the first refusal.
    pub fn admit<A: Action>(
        &self,
        engagement: &EngagementSnapshot,
        binding: &TargetBinding,
        now: UtcTimestamp,
        sandbox: &dyn SandboxProbe,
        audit: &mut dyn GateAudit,
    ) -> Result<Permit<A>, Refusal> {
        let decision = |refusal: Option<RefusalReason>| GateDecision {
            engagement: engagement.id.clone(),
            action: A::NAME,
            decided_at: now,
            refusal,
        };
        if let Err(reason) = self.check::<A>(engagement, binding, now, sandbox) {
            // INV-10: the refusal is returned whether or not its audit write succeeds.
            let _best_effort = audit.record_refusal(&decision(Some(reason)));
            return Err(Refusal::new(reason));
        }
        match audit.record_allow(&decision(None)) {
            Ok(audit_seq) => Ok(Permit::new(
                engagement.id.clone(),
                binding.target().clone(),
                now,
                audit_seq,
            )),
            Err(_) => Err(Refusal::new(RefusalReason::AuditUnavailable)),
        }
    }

    fn check<A: Action>(
        &self,
        engagement: &EngagementSnapshot,
        binding: &TargetBinding,
        now: UtcTimestamp,
        sandbox: &dyn SandboxProbe,
    ) -> Result<(), RefusalReason> {
        // 1. Lifecycle.
        if !can_execute(engagement.status) {
            return Err(RefusalReason::EngagementNotExecutable);
        }
        // 2. Window.
        engagement.window.check(now, self.skew)?;
        // 3. Scope (artifact-backed requests skip this step only).
        if let TargetBinding::Live(target) = binding {
            match engagement.scope.decide(target) {
                ScopeDecision::Allowed { .. } => {}
                ScopeDecision::Denied { .. } => return Err(RefusalReason::ScopeDenied),
                ScopeDecision::NotAllowed => return Err(RefusalReason::ScopeNotAllowed),
            }
        }
        // 4. Rules of engagement: tool family, then blackout.
        if !engagement.roe.permits_family(tool_family_of(A::NAME)) {
            return Err(RefusalReason::ToolFamilyNotPermitted);
        }
        if engagement.roe.active_blackout(now, self.skew) {
            return Err(RefusalReason::BlackoutActive);
        }
        // 5. Sandbox and resource limits.
        sandbox.probe()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use corro_testkit::at_seconds as ts;

    use super::*;
    use crate::action::ScaAnalyze;
    use crate::roe::Blackout;
    use crate::scope::ScopeEntry;
    use crate::window::WindowBound;

    struct Sandbox(Result<(), RefusalReason>);

    impl SandboxProbe for Sandbox {
        fn probe(&self) -> Result<(), RefusalReason> {
            self.0
        }
    }

    #[derive(Default)]
    struct RecordingAudit {
        fail_allow: bool,
        fail_refusal: bool,
        allowed: Vec<GateDecision>,
        refused: Vec<GateDecision>,
    }

    impl GateAudit for RecordingAudit {
        fn record_allow(&mut self, decision: &GateDecision) -> Result<u64, AuditFailure> {
            if self.fail_allow {
                return Err(AuditFailure("disk full".to_owned()));
            }
            self.allowed.push(decision.clone());
            Ok(self.allowed.len() as u64)
        }

        fn record_refusal(&mut self, decision: &GateDecision) -> Result<(), AuditFailure> {
            if self.fail_refusal {
                return Err(AuditFailure("disk full".to_owned()));
            }
            self.refused.push(decision.clone());
            Ok(())
        }
    }

    fn repo() -> Target {
        Target::Repository("/work/app".to_owned())
    }

    fn snapshot(status: EngagementStatus) -> EngagementSnapshot {
        let families: BTreeSet<String> = ["sca".to_owned()].into_iter().collect();
        let blackout = Blackout {
            start: ts(150),
            end: ts(160),
        };
        EngagementSnapshot {
            id: EngagementId::parse("eng-00000000000000000000000000000000").unwrap(),
            status,
            window: AuthorizationWindow {
                start: WindowBound::At(ts(100)),
                end: WindowBound::At(ts(200)),
            },
            scope: Scope {
                allow: vec![ScopeEntry::Exact(repo())],
                deny: Vec::new(),
            },
            roe: RulesOfEngagement::new(families, vec![blackout]).unwrap(),
        }
    }

    fn admit(
        snapshot: &EngagementSnapshot,
        binding: &TargetBinding,
        now: i64,
        sandbox: Result<(), RefusalReason>,
        audit: &mut RecordingAudit,
    ) -> Result<Permit<ScaAnalyze>, Refusal> {
        ExecutionGate::new(SkewTolerance::default()).admit::<ScaAnalyze>(
            snapshot,
            binding,
            ts(now),
            &Sandbox(sandbox),
            audit,
        )
    }

    #[test]
    fn an_admitted_action_carries_its_audit_sequence() {
        let mut audit = RecordingAudit::default();
        let live = TargetBinding::Live(repo());
        let permit = admit(&snapshot(EngagementStatus::Active), &live, 120, Ok(()), &mut audit).unwrap();
        assert_eq!(permit.audit_seq(), 1);
        assert_eq!(permit.action_name(), "sca.analyze");
        assert_eq!(permit.target(), &repo());
        assert_eq!(audit.allowed.len(), 1);
    }

    #[test]
    fn the_first_failing_step_in_order_decides_the_reason() {
        let mut audit = RecordingAudit::default();
        let live = TargetBinding::Live(repo());
        let other = TargetBinding::Live(Target::Repository("/elsewhere".to_owned()));
        let sandbox_down = Err(RefusalReason::SandboxUnavailable);
        let cases = [
            (EngagementStatus::Archived, &other, 500, sandbox_down, "engagement-not-executable"),
            (EngagementStatus::Active, &other, 500, Ok(()), "window-ended"),
            (EngagementStatus::Active, &other, 50, Ok(()), "window-not-started"),
            (EngagementStatus::Active, &other, 120, Ok(()), "scope-not-allowed"),
            (EngagementStatus::Draft, &live, 155, Ok(()), "blackout-active"),
            (EngagementStatus::Active, &live, 120, sandbox_down, "sandbox-unavailable"),
        ];
        for (status, binding, now, sandbox, expected) in cases {
            let refusal = admit(&snapshot(status), binding, now, sandbox, &mut audit).unwrap_err();
            assert_eq!(refusal.code(), expected);
        }
        assert_eq!(audit.refused.len(), 6);
        assert!(audit.allowed.is_empty());
    }

    #[test]
    fn an_allow_that_cannot_be_audited_is_refused() {
        let mut audit = RecordingAudit {
            fail_allow: true,
            ..RecordingAudit::default()
        };
        let live = TargetBinding::Live(repo());
        let refusal = admit(&snapshot(EngagementStatus::Active), &live, 120, Ok(()), &mut audit).unwrap_err();
        assert_eq!(refusal.reason(), RefusalReason::AuditUnavailable);
    }

    #[test]
    fn a_refusal_is_returned_even_when_its_audit_fails() {
        let mut audit = RecordingAudit {
            fail_refusal: true,
            ..RecordingAudit::default()
        };
        let live = TargetBinding::Live(repo());
        let refusal = admit(&snapshot(EngagementStatus::Completed), &live, 120, Ok(()), &mut audit).unwrap_err();
        assert_eq!(refusal.reason(), RefusalReason::EngagementNotExecutable);
    }

    #[test]
    fn artifact_backed_requests_skip_only_the_scope_step() {
        let mut audit = RecordingAudit::default();
        let artifact = TargetBinding::Artifact(Target::Repository("/uploads/build.tar".to_owned()));
        assert!(admit(&snapshot(EngagementStatus::Active), &artifact, 120, Ok(()), &mut audit).is_ok());
        let refusal = admit(&snapshot(EngagementStatus::Active), &artifact, 155, Ok(()), &mut audit).unwrap_err();
        assert_eq!(refusal.code(), "blackout-active");
    }

    #[test]
    fn a_malformed_deny_entry_denies_everything() {
        let mut snap = snapshot(EngagementStatus::Active);
        snap.scope.deny.push(ScopeEntry::Malformed("[::1".to_owned()));
        let mut audit = RecordingAudit::default();
        let live = TargetBinding::Live(repo());
        let refusal = admit(&snap, &live, 120, Ok(()), &mut audit).unwrap_err();
        assert_eq!(refusal.code(), "scope-denied");
    }
}
```

#### `crates/corro-testkit`

`src/lib.rs`

```rust
//! Shared test helpers: timestamps and a settable clock. Only ever a dev-dependency.

use std::sync::atomic::{AtomicI64, Ordering};

use corro_model::{Clock, TimeError, UtcTimestamp};

/// The timestamp `seconds` after the Unix epoch. Panics outside the supported range (tests only).
pub fn at_seconds(seconds: i64) -> UtcTimestamp {
    match seconds.checked_mul(1_000_000).map(UtcTimestamp::from_unix_micros) {
        Some(Ok(timestamp)) => timestamp,
        _ => panic!("test timestamp {seconds}s is out of range"),
    }
}

/// A clock that returns a settable instant.
#[derive(Debug)]
pub struct FixedClock {
    micros: AtomicI64,
}

impl FixedClock {
    /// A clock stopped at `seconds` after the Unix epoch.
    pub fn at_seconds(seconds: i64) -> Self {
        Self {
            micros: AtomicI64::new(at_seconds(seconds).unix_micros()),
        }
    }

    /// Moves the clock forward (or backward when negative).
    pub fn advance_seconds(&self, seconds: i64) {
        self.micros.fetch_add(seconds * 1_000_000, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Result<UtcTimestamp, TimeError> {
        UtcTimestamp::from_unix_micros(self.micros.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_advances_only_when_told() {
        let clock = FixedClock::at_seconds(10);
        assert_eq!(clock.now(), Ok(at_seconds(10)));
        clock.advance_seconds(5);
        assert_eq!(clock.now(), Ok(at_seconds(15)));
    }
}
```

#### `crates/corro-plugin-sdk`

`wit/sca.wit`

```wit
package corroborant:sca@0.1.0;

/// Types exchanged between the host and an SCA analyzer.
interface types {
    /// One input file; `path` is relative to the scan root and uses `/`.
    record input-file {
        path: string,
        bytes: list<u8>,
    }

    /// Package ecosystems understood by the P0 analyzer.
    enum ecosystem {
        cargo,
        npm,
        go,
        pypi,
    }

    /// A component declared by a lockfile.
    record component {
        ecosystem: ecosystem,
        name: string,
        version: option<string>,
        checksum: option<string>,
        source-path: string,
    }

    /// A dependency edge between two components, by index into `components`.
    record edge {
        parent: u32,
        child: u32,
    }

    /// Why part of the input was not analysed.
    enum gap-reason {
        parse-error,
        unsupported-format,
        missing-lockfile,
        unpinned-version,
        resource-limit,
    }

    /// A coverage gap.
    record coverage-gap {
        path: string,
        reason: gap-reason,
        detail: string,
    }

    /// Analyzer result.
    record analyze-output {
        components: list<component>,
        edges: list<edge>,
        gaps: list<coverage-gap>,
        withheld-checksums: list<string>,
    }
}

/// An SCA analyzer: pure computation over the files the host provides.
world sca-analyzer {
    use types.{input-file, analyze-output};
    export analyze: func(files: list<input-file>) -> result<analyze-output, string>;
}
```

`src/lib.rs`

```rust
//! Plugin contract for Corroborant analyzers.
//!
//! The authoritative contract is the WIT package in `wit/sca.wit`. This crate
//! exposes its version and plain Rust mirrors of its types, so analyzer logic
//! can be tested natively and compiled to a WebAssembly component (M5).

/// Version of the `corroborant:sca` WIT package.
pub const SCA_CONTRACT_VERSION: &str = "0.1.0";

/// The WIT source of the SCA analyzer contract.
pub const SCA_WIT: &str = include_str!("../wit/sca.wit");

/// Package ecosystems understood by the P0 analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    /// Rust crates.
    Cargo,
    /// npm packages.
    Npm,
    /// Go modules.
    Go,
    /// Python packages.
    PyPi,
}

/// One input file handed to an analyzer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputFile {
    /// Path relative to the scan root, `/`-separated.
    pub path: String,
    /// File content.
    pub bytes: Vec<u8>,
}

/// Why part of the input was not analysed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GapReason {
    /// The file could not be parsed.
    ParseError,
    /// The file format or version is not supported.
    UnsupportedFormat,
    /// A manifest has no lockfile beside it.
    MissingLockfile,
    /// A requirement does not pin an exact version.
    UnpinnedVersion,
    /// A resource limit was reached.
    ResourceLimit,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wit_package_version_matches_the_constant() {
        let header = format!("package corroborant:sca@{SCA_CONTRACT_VERSION};");
        assert!(SCA_WIT.lines().any(|line| line.trim() == header));
    }
}
```

#### `crates/corro-engine-sca`

`src/lib.rs`

```rust
//! First-party SCA analyzer: lockfile and manifest parsers (INV-14).
//!
//! Pure computation over `corro_plugin_sdk::InputFile` values. Compiled
//! natively for tests and, from milestone M5, to a `wasm32-wasip2` component
//! that only the plugin host runs.

pub mod detect;
```

`src/detect.rs`

```rust
//! Recognises the manifest and lockfile names the P0 analyzer reads.

use corro_plugin_sdk::Ecosystem;

/// What a recognised file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ManifestKind {
    /// `Cargo.lock`.
    CargoLock,
    /// `Cargo.toml`.
    CargoManifest,
    /// `package-lock.json` or `npm-shrinkwrap.json`.
    NpmLock,
    /// `package.json`.
    NpmManifest,
    /// `go.mod`.
    GoMod,
    /// `go.sum`.
    GoSum,
    /// `poetry.lock`.
    PoetryLock,
    /// `uv.lock`.
    UvLock,
    /// `requirements*.txt`.
    Requirements,
    /// `pyproject.toml`.
    PyProject,
}

impl ManifestKind {
    /// The ecosystem this file belongs to.
    pub const fn ecosystem(self) -> Ecosystem {
        match self {
            Self::CargoLock | Self::CargoManifest => Ecosystem::Cargo,
            Self::NpmLock | Self::NpmManifest => Ecosystem::Npm,
            Self::GoMod | Self::GoSum => Ecosystem::Go,
            Self::PoetryLock | Self::UvLock | Self::Requirements | Self::PyProject => {
                Ecosystem::PyPi
            }
        }
    }
}

/// Classifies a `/`-separated relative path by its file name.
pub fn classify(path: &str) -> Option<ManifestKind> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let kind = match name {
        "Cargo.lock" => ManifestKind::CargoLock,
        "Cargo.toml" => ManifestKind::CargoManifest,
        "package-lock.json" | "npm-shrinkwrap.json" => ManifestKind::NpmLock,
        "package.json" => ManifestKind::NpmManifest,
        "go.mod" => ManifestKind::GoMod,
        "go.sum" => ManifestKind::GoSum,
        "poetry.lock" => ManifestKind::PoetryLock,
        "uv.lock" => ManifestKind::UvLock,
        "pyproject.toml" => ManifestKind::PyProject,
        other if other.starts_with("requirements") && other.ends_with(".txt") => {
            ManifestKind::Requirements
        }
        _ => return None,
    };
    Some(kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_p0_file_names() {
        assert_eq!(classify("Cargo.lock"), Some(ManifestKind::CargoLock));
        assert_eq!(classify("web/package-lock.json"), Some(ManifestKind::NpmLock));
        assert_eq!(classify("svc/go.sum"), Some(ManifestKind::GoSum));
        assert_eq!(classify("requirements-dev.txt"), Some(ManifestKind::Requirements));
        assert_eq!(classify("README.md"), None);
        assert_eq!(classify("Cargo.lock.bak"), None);
    }

    #[test]
    fn kinds_map_to_their_ecosystem() {
        assert_eq!(ManifestKind::UvLock.ecosystem(), Ecosystem::PyPi);
        assert_eq!(ManifestKind::GoMod.ecosystem(), Ecosystem::Go);
        assert_eq!(ManifestKind::NpmManifest.ecosystem(), Ecosystem::Npm);
    }
}
```

#### `crates/corro-store`

`src/lib.rs`

```rust
//! One storage abstraction for local and server backends (R-13).
//!
//! Every mutation goes through [`Store::commit`], which applies a
//! [`UnitOfWork`] and appends its audit entry as the last statement of the same
//! transaction (INV-52). M2 adds the full P0 write set, reads and `WorkQueue`.
//! `Future` comes from the Rust 2024 prelude.

use corro_model::{BoundaryId, Digest32, EngagementId, EngagementStatus, PrincipalId, UtcTimestamp};

/// Outcome recorded in an audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The action was allowed and committed.
    Allowed,
    /// The action was refused.
    Refused,
    /// A fact was recorded; no decision was involved.
    Recorded,
}

/// An audit entry to append; the store assigns its sequence and chain hash (INV-51).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDraft {
    /// The acting principal.
    pub actor: PrincipalId,
    /// Stable action name, for example `engagement.activate`.
    pub action: String,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Stable refusal code, when refused.
    pub reason: Option<&'static str>,
    /// Decision time.
    pub at: UtcTimestamp,
}

/// One state change inside a unit of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Write {
    /// Stores a content-addressed blob (idempotent by digest).
    PutBlob {
        /// SHA-256 of `bytes`.
        sha256: Digest32,
        /// Content.
        bytes: Vec<u8>,
    },
    /// Sets an engagement's status if its version still matches (optimistic concurrency).
    SetEngagementStatus {
        /// Engagement.
        engagement: EngagementId,
        /// Version the caller read.
        expected_version: u64,
        /// New status.
        status: EngagementStatus,
    },
}

/// A statement in commit order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// A domain write.
    Write(Write),
    /// The audit append that closes the transaction.
    AppendAudit(AuditDraft),
}

/// Ordered writes applied atomically by [`Store::commit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitOfWork {
    writes: Vec<Write>,
}

impl UnitOfWork {
    /// An empty unit of work.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a write; writes apply in insertion order.
    pub fn push(&mut self, write: Write) -> &mut Self {
        self.writes.push(write);
        self
    }

    /// The writes in application order.
    pub fn writes(&self) -> &[Write] {
        &self.writes
    }

    /// The statements a backend executes: every write, then the audit append (INV-52).
    pub fn into_statements(self, audit: AuditDraft) -> Vec<Statement> {
        let mut statements: Vec<Statement> = self.writes.into_iter().map(Statement::Write).collect();
        statements.push(Statement::AppendAudit(audit));
        statements
    }
}

/// Storage errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// Optimistic-concurrency conflict.
    #[error("version conflict on {entity}: expected {expected}, found {found}")]
    Conflict {
        /// Entity description.
        entity: String,
        /// Version the caller read.
        expected: u64,
        /// Version found.
        found: u64,
    },
    /// A terminal write carried a stale fencing token.
    #[error("stale fencing token")]
    Fenced,
    /// The entity does not exist in this boundary.
    #[error("not found: {0}")]
    NotFound(String),
    /// The backend is unavailable.
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    /// Stored data failed an integrity check.
    #[error("integrity violation: {0}")]
    Integrity(String),
}

/// Receipt of a committed unit of work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReceipt {
    /// Sequence number of the audit link appended by the commit.
    pub audit_seq: u64,
    /// Hash of that audit link.
    pub audit_hash: Digest32,
}

/// The storage contract shared by every backend.
pub trait Store: Send + Sync {
    /// Applies `work`, then appends `audit` last, atomically (INV-52).
    fn commit(
        &self,
        boundary: &BoundaryId,
        work: UnitOfWork,
        audit: AuditDraft,
    ) -> impl Future<Output = Result<CommitReceipt, StoreError>> + Send;

    /// Appends an audit entry on its own; used for refusals, where audit is best-effort (INV-10).
    fn append_audit(
        &self,
        boundary: &BoundaryId,
        audit: AuditDraft,
    ) -> impl Future<Output = Result<CommitReceipt, StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit() -> AuditDraft {
        AuditDraft {
            actor: PrincipalId::parse("prn-00000000000000000000000000000000").unwrap(),
            action: "engagement.activate".to_owned(),
            outcome: AuditOutcome::Allowed,
            reason: None,
            at: UtcTimestamp::from_unix_micros(0).unwrap(),
        }
    }

    #[test]
    fn audit_is_the_last_statement_of_a_unit_of_work() {
        let mut work = UnitOfWork::new();
        work.push(Write::PutBlob {
            sha256: corro_model::sha256(b"blob"),
            bytes: b"blob".to_vec(),
        });
        let statements = work.into_statements(audit());
        assert_eq!(statements.len(), 2);
        assert!(matches!(statements.last(), Some(Statement::AppendAudit(_))));
    }

    #[test]
    fn an_empty_unit_of_work_still_appends_its_audit() {
        let statements = UnitOfWork::new().into_statements(audit());
        assert_eq!(statements, vec![Statement::AppendAudit(audit())]);
    }
}
```

#### `crates/corro-store-sqlite`

`src/lib.rs`

```rust
//! SQLite backend of the local store (WAL, single file). Milestone M2 adds the
//! `sqlx` implementation of `corro_store::Store`.

/// Connection settings applied to every SQLite connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteSettings {
    /// Busy timeout in milliseconds.
    pub busy_timeout_ms: u32,
}

impl Default for SqliteSettings {
    fn default() -> Self {
        Self {
            busy_timeout_ms: 5_000,
        }
    }
}

impl SqliteSettings {
    /// PRAGMA statements, in the order they are applied.
    pub fn pragmas(&self) -> Vec<String> {
        vec![
            "PRAGMA journal_mode = WAL".to_owned(),
            "PRAGMA synchronous = FULL".to_owned(),
            "PRAGMA foreign_keys = ON".to_owned(),
            format!("PRAGMA busy_timeout = {}", self.busy_timeout_ms),
            "PRAGMA trusted_schema = OFF".to_owned(),
        ]
    }
}

/// One embedded migration. Forward-only; never edited once released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    /// 1-based version.
    pub version: u32,
    /// Short name.
    pub name: &'static str,
    /// SQL text.
    pub sql: &'static str,
}

/// Embedded migrations; M2 adds `0001_p0.sql`.
pub const MIGRATIONS: &[Migration] = &[];

/// Migration list errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MigrationError {
    /// Versions must be 1, 2, 3, … without gaps.
    #[error("migration out of sequence: expected version {expected}, found {found}")]
    OutOfSequence {
        /// Expected version.
        expected: u32,
        /// Version found.
        found: u32,
    },
}

/// Checks that versions start at 1 and increase by one.
pub fn check_migration_sequence(migrations: &[Migration]) -> Result<(), MigrationError> {
    let mut expected = 1_u32;
    for migration in migrations {
        if migration.version != expected {
            return Err(MigrationError::OutOfSequence {
                expected,
                found: migration.version,
            });
        }
        expected += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_is_the_first_pragma() {
        let pragmas = SqliteSettings::default().pragmas();
        assert_eq!(pragmas.first().map(String::as_str), Some("PRAGMA journal_mode = WAL"));
        assert!(pragmas.contains(&"PRAGMA busy_timeout = 5000".to_owned()));
    }

    #[test]
    fn migration_versions_must_be_contiguous() {
        assert_eq!(check_migration_sequence(MIGRATIONS), Ok(()));
        let gap = [
            Migration { version: 1, name: "a", sql: "" },
            Migration { version: 3, name: "b", sql: "" },
        ];
        assert_eq!(
            check_migration_sequence(&gap),
            Err(MigrationError::OutOfSequence { expected: 2, found: 3 })
        );
    }
}
```

#### `crates/corro-store-conformance`

`src/lib.rs`

```rust
//! Behavioural contract shared by every `corro_store::Store` backend (R-13).
//!
//! M2 implements each case as `async fn case(store: &impl Store)`; every
//! backend's tests call `run_all`. The case names are the contract.

/// Conformance cases, in execution order.
pub const CASES: &[&str] = &[
    "audit-is-last",
    "failed-write-rolls-back-audit",
    "audit-failure-rolls-back-writes",
    "optimistic-conflict",
    "evidence-single-successor",
    "seal-idempotent",
    "job-claim-lease-fencing",
    "stale-fencing-token-rejected",
    "boundary-isolation",
    "deterministic-read-order",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_names_are_unique_kebab_case() {
        let mut names = CASES.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CASES.len());
        assert!(
            CASES
                .iter()
                .all(|name| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        );
    }
}
```

#### `crates/corro-config`

`src/lib.rs`

```rust
//! Typed, validated deployment configuration with named profiles (R-12).
//! Every error here is fatal at start-up (`corro` exit code 2).

use corro_kernel::window::{SkewError, SkewTolerance};

/// Named profiles shipped with Corroborant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinProfile {
    /// Interactive defaults.
    Default,
    /// CI gate: fail at `high`, strict coverage, SARIF output.
    CiStrict,
}

impl BuiltinProfile {
    /// Every built-in profile.
    pub const ALL: [Self; 2] = [Self::Default, Self::CiStrict];

    /// The profile name used on the command line.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::CiStrict => "ci-strict",
        }
    }

    /// Looks a profile up by name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|profile| profile.name() == name)
    }
}

/// Configuration errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// `gate.skew_seconds` is out of range.
    #[error("gate.skew_seconds: {0}")]
    Skew(#[from] SkewError),
}

/// Gate settings shared by every execution path (one window rule, INV-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateSettings {
    /// Clock-skew tolerance.
    pub skew: SkewTolerance,
}

impl GateSettings {
    /// Validates raw settings.
    pub fn from_raw(skew_seconds: u32) -> Result<Self, ConfigError> {
        Ok(Self {
            skew: SkewTolerance::new(skew_seconds)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_profiles_round_trip_by_name() {
        for profile in BuiltinProfile::ALL {
            assert_eq!(BuiltinProfile::from_name(profile.name()), Some(profile));
        }
        assert_eq!(BuiltinProfile::from_name("ci-lenient"), None);
    }

    #[test]
    fn skew_above_the_cap_is_a_fatal_config_error() {
        assert!(GateSettings::from_raw(300).is_ok());
        assert_eq!(
            GateSettings::from_raw(301),
            Err(ConfigError::Skew(SkewError::AboveCap { seconds: 301 }))
        );
    }
}
```

#### `crates/corro-plugin-host`

`src/lib.rs`

```rust
//! Plugin host: loads signed analyzer components and runs them in the
//! WebAssembly sandbox. M5 adds Wasmtime; the scaffold holds the limits and
//! the probe contract the gate depends on (INV-12, INV-13).

use corro_kernel::gate::SandboxProbe;
use corro_kernel::refusal::RefusalReason;

/// Resource limits applied to every analyzer run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Wasmtime fuel units.
    pub fuel: u64,
    /// Linear-memory ceiling in bytes.
    pub memory_bytes: u64,
    /// Wall-clock deadline in milliseconds (epoch interruption).
    pub wall_clock_ms: u64,
    /// Largest analyzer output in bytes; beyond it the result is incomplete.
    pub output_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            fuel: 100_000_000_000,
            memory_bytes: 1 << 30,
            wall_clock_ms: 300_000,
            output_bytes: 64 << 20,
        }
    }
}

/// Probe for the WebAssembly sandbox; M5 also builds the engine and a probe component.
#[derive(Debug, Clone, Copy)]
pub struct WasmSandboxProbe {
    limits: ResourceLimits,
}

impl WasmSandboxProbe {
    /// A probe for the given limits.
    pub const fn new(limits: ResourceLimits) -> Self {
        Self { limits }
    }
}

impl SandboxProbe for WasmSandboxProbe {
    fn probe(&self) -> Result<(), RefusalReason> {
        let limits = self.limits;
        let any_zero = limits.fuel == 0
            || limits.memory_bytes == 0
            || limits.wall_clock_ms == 0
            || limits.output_bytes == 0;
        if any_zero {
            // A zero limit cannot be enforced as a bound; refuse instead (INV-13).
            return Err(RefusalReason::ResourceLimitsUnavailable);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_are_enforceable() {
        assert_eq!(WasmSandboxProbe::new(ResourceLimits::default()).probe(), Ok(()));
    }

    #[test]
    fn a_zero_limit_refuses() {
        let limits = ResourceLimits {
            fuel: 0,
            ..ResourceLimits::default()
        };
        assert_eq!(
            WasmSandboxProbe::new(limits).probe(),
            Err(RefusalReason::ResourceLimitsUnavailable)
        );
    }
}
```

#### `crates/corro-advisory`

`src/lib.rs`

```rust
//! Advisory catalogue (OSV, KEV, EPSS), version comparison and matching.
//! Milestone M6 adds import, sync and matching.

use corro_model::Ecosystem;

/// The OSV ecosystem name for a P0 ecosystem.
pub const fn osv_ecosystem(ecosystem: Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Cargo => "crates.io",
        Ecosystem::Npm => "npm",
        Ecosystem::Go => "Go",
        Ecosystem::PyPi => "PyPI",
    }
}

/// The P0 ecosystem for an OSV ecosystem name; `None` for unsupported ecosystems.
pub fn from_osv_ecosystem(name: &str) -> Option<Ecosystem> {
    Ecosystem::ALL
        .into_iter()
        .find(|ecosystem| osv_ecosystem(*ecosystem) == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osv_names_round_trip() {
        for ecosystem in Ecosystem::ALL {
            assert_eq!(from_osv_ecosystem(osv_ecosystem(ecosystem)), Some(ecosystem));
        }
        assert_eq!(from_osv_ecosystem("Maven"), None);
    }
}
```

#### `crates/corro-export`

`src/lib.rs`

```rust
//! Output formats: CycloneDX, SPDX, SARIF and canonical JSON. Writers land in M7.

/// Output formats supported in P0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Format {
    /// CycloneDX 1.7 JSON.
    CycloneDx17,
    /// CycloneDX 1.6 JSON.
    CycloneDx16,
    /// SPDX 2.3 JSON.
    Spdx23,
    /// SARIF 2.1.0.
    Sarif210,
    /// Canonical JSON (RFC 8785 profile `corro-jcs-1`).
    Json,
}

impl Format {
    /// Every format.
    pub const ALL: [Self; 5] = [
        Self::CycloneDx17,
        Self::CycloneDx16,
        Self::Spdx23,
        Self::Sarif210,
        Self::Json,
    ];

    /// The specification version written into documents of this format.
    pub const fn spec_version(self) -> &'static str {
        match self {
            Self::CycloneDx17 => "1.7",
            Self::CycloneDx16 => "1.6",
            Self::Spdx23 => "SPDX-2.3",
            Self::Sarif210 => "2.1.0",
            Self::Json => "corro-jcs-1",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_versions_are_distinct() {
        let mut versions: Vec<&str> = Format::ALL.iter().map(|f| f.spec_version()).collect();
        versions.sort_unstable();
        versions.dedup();
        assert_eq!(versions.len(), Format::ALL.len());
    }
}
```

#### `crates/corro-pipeline`

`src/lib.rs`

```rust
//! The single scan execution path (R-14). Milestone M7 implements the stages.

/// Pipeline stages, in execution order (§2.7 of the P0 plan).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// Authorisation, acceptable use and the execution gate.
    Admit,
    /// Sandboxed, size-bounded acquisition of the target.
    Acquire,
    /// Manifest and lockfile detection.
    Detect,
    /// Analyzer run inside the plugin host.
    Analyze,
    /// SBOM generation.
    Sbom,
    /// Advisory matching.
    Match,
    /// Risk ordering.
    Prioritise,
    /// Finding derivation.
    Derive,
    /// Evidence sealing and provenance.
    Seal,
}

impl Stage {
    /// Every stage in execution order.
    pub const ORDER: [Self; 9] = [
        Self::Admit,
        Self::Acquire,
        Self::Detect,
        Self::Analyze,
        Self::Sbom,
        Self::Match,
        Self::Prioritise,
        Self::Derive,
        Self::Seal,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaration_order_is_execution_order() {
        let mut sorted = Stage::ORDER;
        sorted.sort();
        assert_eq!(sorted, Stage::ORDER);
        assert_eq!(Stage::ORDER.first(), Some(&Stage::Admit));
    }
}
```

#### `crates/corro`

`src/lib.rs`

```rust
//! Library half of the `corro` binary: the command tree and the exit-code contract.

pub mod cli;
pub mod exit;
```

`src/main.rs`

```rust
//! `corro`: the Corroborant command line.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;

use clap::Parser;
use corro::cli::{Cli, run};
use corro::exit::Exit;

fn main() -> ExitCode {
    // clap exits with code 2 on usage errors and 0 for --help/--version.
    let cli = Cli::parse();
    // A panic is an unexpected runtime error (exit 1), never a pass.
    let exit = catch_unwind(AssertUnwindSafe(|| run(cli))).unwrap_or(Exit::Runtime);
    ExitCode::from(exit)
}
```

`src/exit.rs`

```rust
//! Stable exit codes: a CI contract (INV-94). Values never change once released.

use std::process::ExitCode;

/// Process exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Finished; nothing at or above the threshold (and coverage complete under `--strict-coverage`).
    Success = 0,
    /// Unexpected runtime error.
    Runtime = 1,
    /// Invalid arguments or configuration.
    Usage = 2,
    /// Coverage incomplete under `--strict-coverage`; never a pass.
    IncompleteCoverage = 3,
    /// Findings at or above the threshold.
    FindingsOverThreshold = 4,
    /// Governance refused the action (gate, authorisation or acceptable use).
    Refused = 5,
    /// An evidence or audit chain is not intact.
    CustodyNotIntact = 6,
}

impl Exit {
    /// Every code, in numeric order.
    pub const ALL: [Self; 7] = [
        Self::Success,
        Self::Runtime,
        Self::Usage,
        Self::IncompleteCoverage,
        Self::FindingsOverThreshold,
        Self::Refused,
        Self::CustodyNotIntact,
    ];

    /// The numeric code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The stable name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Runtime => "runtime-error",
            Self::Usage => "usage-error",
            Self::IncompleteCoverage => "incomplete-coverage",
            Self::FindingsOverThreshold => "findings-over-threshold",
            Self::Refused => "refused",
            Self::CustodyNotIntact => "custody-not-intact",
        }
    }

    /// Outcome of a completed gate run: findings over the threshold first,
    /// then incomplete coverage when `strict_coverage` is set.
    pub const fn gate_outcome(
        over_threshold: bool,
        coverage_complete: bool,
        strict_coverage: bool,
    ) -> Self {
        if over_threshold {
            Self::FindingsOverThreshold
        } else if strict_coverage && !coverage_complete {
            Self::IncompleteCoverage
        } else {
            Self::Success
        }
    }
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_the_published_contract() {
        let table: Vec<(u8, &str)> = Exit::ALL.iter().map(|e| (e.code(), e.name())).collect();
        assert_eq!(
            table,
            vec![
                (0, "success"),
                (1, "runtime-error"),
                (2, "usage-error"),
                (3, "incomplete-coverage"),
                (4, "findings-over-threshold"),
                (5, "refused"),
                (6, "custody-not-intact"),
            ]
        );
    }

    #[test]
    fn incomplete_coverage_is_never_a_pass_under_strict_coverage() {
        assert_eq!(Exit::gate_outcome(false, false, true), Exit::IncompleteCoverage);
        assert_eq!(Exit::gate_outcome(false, true, true), Exit::Success);
        assert_eq!(Exit::gate_outcome(false, false, false), Exit::Success);
        assert_eq!(Exit::gate_outcome(true, false, true), Exit::FindingsOverThreshold);
    }
}
```

`src/cli.rs`

```rust
//! The `corro` command tree for P0 (§2.8 of the P0 plan). Handlers arrive in M7.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::exit::Exit;

/// Corroborant: governed, local-first security assessment.
#[derive(Debug, Parser)]
#[command(name = "corro", version, about)]
pub struct Cli {
    /// Configuration file; defaults to the per-user configuration directory.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Named profile, for example `ci-strict`.
    #[arg(long, global = true, value_name = "NAME")]
    pub profile: Option<String>,
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create the configuration, the operator key and the local store.
    Init(InitArgs),
    /// Show or accept the acceptable-use policy.
    #[command(subcommand)]
    Aup(AupCommand),
    /// Create engagements and move them through their lifecycle.
    #[command(subcommand)]
    Engagement(EngagementCommand),
    /// Dry-run scope decisions without resolving names.
    #[command(subcommand)]
    Scope(ScopeCommand),
    /// Run the software-composition pipeline on a directory.
    Scan(ScanArgs),
    /// Export software bills of materials.
    #[command(subcommand)]
    Sbom(SbomCommand),
    /// List findings in risk order.
    #[command(subcommand)]
    Findings(FindingsCommand),
    /// Gates with stable exit codes.
    #[command(subcommand)]
    Gate(GateCommand),
    /// Import, synchronise and inspect the advisory catalogue.
    #[command(subcommand)]
    Vuln(VulnCommand),
    /// Verify and anchor evidence chains.
    #[command(subcommand)]
    Evidence(EvidenceCommand),
    /// Verify the audit chain.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Inspect and run retention.
    #[command(subcommand)]
    Retention(RetentionCommand),
    /// Validate the configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Print the stable exit-code table.
    ExitCodes,
}

/// Arguments of `corro init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Do not prompt; requires `--accept-aup`.
    #[arg(long)]
    pub non_interactive: bool,
    /// Accept this exact acceptable-use policy version.
    #[arg(long, value_name = "VERSION")]
    pub accept_aup: Option<String>,
    /// Data directory for the store, keys and plugin cache.
    #[arg(long, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,
}

/// `corro aup …`
#[derive(Debug, Subcommand)]
pub enum AupCommand {
    /// Print the policy in force and its version.
    Show,
    /// Accept a version for the current operator.
    Accept {
        /// The exact version being accepted.
        version: String,
    },
}

/// `corro engagement …`
#[derive(Debug, Subcommand)]
pub enum EngagementCommand {
    /// Create an engagement from a policy file or the local quickstart.
    New(EngagementNewArgs),
    /// Move a draft engagement to active.
    Activate {
        /// Engagement identifier.
        id: String,
    },
    /// Move an active engagement to completed.
    Complete {
        /// Engagement identifier.
        id: String,
    },
    /// Archive an engagement (terminal).
    Archive {
        /// Engagement identifier.
        id: String,
    },
    /// Make an engagement the current one.
    Use {
        /// Engagement identifier.
        id: String,
    },
    /// Show an engagement.
    Show {
        /// Engagement identifier (default: the current engagement).
        id: Option<String>,
        /// Also print the engagement policy.
        #[arg(long)]
        policy: bool,
    },
    /// List engagements.
    List,
}

/// Arguments of `corro engagement new`.
#[derive(Debug, Args)]
pub struct EngagementNewArgs {
    /// Engagement policy file (TOML, schema `corro.engagement/v1`).
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,
    /// Create and activate a local engagement scoped to `--target`.
    #[arg(long)]
    pub local_quickstart: bool,
    /// Directory the quickstart engagement covers (default: the current directory).
    #[arg(long, value_name = "PATH")]
    pub target: Option<PathBuf>,
}

/// `corro scope …`
#[derive(Debug, Subcommand)]
pub enum ScopeCommand {
    /// Show whether a target would be allowed or denied, and why.
    Test {
        /// The target, for example `./app`, `example.com` or `https://example.com/api`.
        target: String,
        /// Target kind; inferred when omitted.
        #[arg(long, value_enum)]
        kind: Option<TargetKind>,
        /// Engagement to test against (default: the current engagement).
        #[arg(long)]
        engagement: Option<String>,
    },
}

/// Scope target kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TargetKind {
    /// Domain name.
    Domain,
    /// IP address.
    Ip,
    /// CIDR range.
    Cidr,
    /// URL.
    Url,
    /// Repository (local path or HTTPS URL).
    Repository,
    /// Container image reference.
    Image,
    /// Cloud account.
    CloudAccount,
    /// Opaque process identifier.
    Process,
}

/// Arguments of `corro scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Directory to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Engagement (default: the current engagement).
    #[arg(long)]
    pub engagement: Option<String>,
    /// Exit 3 when coverage is incomplete.
    #[arg(long)]
    pub strict_coverage: bool,
}

/// `corro sbom …`
#[derive(Debug, Subcommand)]
pub enum SbomCommand {
    /// Export the SBOM of a scan run.
    Export {
        /// Scan run (default: the latest run of the current engagement).
        #[arg(long)]
        run: Option<String>,
        /// Output format (default: cyclonedx).
        #[arg(long, value_enum)]
        format: Option<SbomFormat>,
        /// Output file (default: standard output).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

/// SBOM formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SbomFormat {
    /// CycloneDX 1.7 JSON.
    Cyclonedx,
    /// CycloneDX 1.6 JSON.
    #[value(name = "cyclonedx-1.6")]
    Cyclonedx16,
    /// SPDX 2.3 JSON.
    Spdx,
}

/// `corro findings …`
#[derive(Debug, Subcommand)]
pub enum FindingsCommand {
    /// List the findings of a scan run, in risk order.
    List {
        /// Scan run (default: the latest run of the current engagement).
        #[arg(long)]
        run: Option<String>,
        /// Output format (default: table on a terminal, json otherwise).
        #[arg(long, value_enum)]
        format: Option<ReportFormat>,
        /// Output file (default: standard output).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

/// Finding output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// Human-readable table.
    Table,
    /// Canonical JSON.
    Json,
    /// SARIF 2.1.0.
    Sarif,
}

/// `corro gate …`
#[derive(Debug, Subcommand)]
pub enum GateCommand {
    /// Scan, then gate on findings and coverage for CI.
    Ci(GateCiArgs),
}

/// Arguments of `corro gate ci`.
#[derive(Debug, Args)]
pub struct GateCiArgs {
    /// Directory to scan.
    #[arg(default_value = ".")]
    pub path: PathBuf,
    /// Engagement (default: the current engagement).
    #[arg(long)]
    pub engagement: Option<String>,
    /// Fail when a finding is at or above this severity.
    #[arg(long, value_enum)]
    pub fail_at: Option<Threshold>,
    /// Exit 3 when coverage is incomplete.
    #[arg(long)]
    pub strict_coverage: bool,
    /// Output format.
    #[arg(long, value_enum)]
    pub format: Option<ReportFormat>,
    /// Output file (default: standard output).
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,
}

/// Gate thresholds (the R-2 severity bands).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum Threshold {
    /// Critical only.
    Critical,
    /// High and above.
    High,
    /// Medium and above.
    Medium,
    /// Low and above.
    Low,
}

/// `corro vuln …`
#[derive(Debug, Subcommand)]
pub enum VulnCommand {
    /// Import advisory data from a local file or directory (offline).
    Import {
        /// Source kind.
        #[arg(long, value_enum)]
        source: SourceKind,
        /// File or directory.
        path: PathBuf,
    },
    /// Download and import from the configured sources.
    Sync {
        /// Sources to synchronise (default: all configured).
        #[arg(long, value_enum)]
        source: Vec<SourceKind>,
    },
    /// Show catalogue coverage per ecosystem and source.
    Status,
}

/// Advisory source kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SourceKind {
    /// OSV advisories.
    Osv,
    /// Known-exploited vulnerabilities catalogue.
    Kev,
    /// Exploit prediction scores.
    Epss,
}

/// `corro evidence …`
#[derive(Debug, Subcommand)]
pub enum EvidenceCommand {
    /// Verify an evidence chain (incremental from the last checkpoint unless `--full`).
    Verify {
        /// Engagement (default: the current engagement).
        engagement: Option<String>,
        /// Re-hash the whole chain.
        #[arg(long)]
        full: bool,
        /// Check that this exported anchor's head is still in the chain.
        #[arg(long, value_name = "FILE")]
        anchor: Option<PathBuf>,
    },
    /// Export a signed head anchor to keep outside this machine.
    Anchor {
        /// Engagement (default: the current engagement).
        engagement: Option<String>,
        /// Output file.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
}

/// `corro audit …`
#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Verify the boundary's audit chain.
    Verify {
        /// Re-hash the whole chain.
        #[arg(long)]
        full: bool,
    },
}

/// `corro retention …`
#[derive(Debug, Subcommand)]
pub enum RetentionCommand {
    /// Show retention classes, floors and due purges.
    Status,
    /// Run due purge jobs now.
    Run,
    /// Load a signed policy that shortens retention below a floor.
    LoadPolicy {
        /// Signed policy file.
        file: PathBuf,
    },
}

/// `corro config …`
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Validate the configuration and exit 0 or 2.
    Check,
}

/// Runs a parsed command. Every handler except `exit-codes` arrives in M7.
pub fn run(cli: Cli) -> Exit {
    match cli.command {
        Command::ExitCodes => {
            for exit in Exit::ALL {
                println!("{}\t{}", exit.code(), exit.name());
            }
            Exit::Success
        }
        _ => {
            eprintln!("error: this command is not available in this build yet");
            Exit::Runtime
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn command_tree_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_onboarding_and_ci_commands_parse() {
        let commands: [&[&str]; 5] = [
            &["corro", "init"],
            &["corro", "engagement", "new", "--local-quickstart"],
            &["corro", "scan", "./"],
            &["corro", "scope", "test", "./", "--kind", "repository"],
            &[
                "corro", "gate", "ci", "./", "--fail-at", "high", "--strict-coverage",
                "--format", "sarif", "--out", "results.sarif",
            ],
        ];
        for argv in commands {
            assert!(Cli::try_parse_from(argv).is_ok(), "{argv:?}");
        }
    }

    #[test]
    fn usage_errors_exit_with_code_2() {
        let error = Cli::try_parse_from(["corro", "--no-such-flag"]).unwrap_err();
        assert_eq!(error.exit_code(), i32::from(Exit::Usage.code()));
    }
}
```

#### `crates/corro-server` và `crates/corro-agent`

`crates/corro-server/src/main.rs`

```rust
//! `corro-server`: the optional team server. It arrives in phase P1; this
//! binary only reserves the name and the R-19 budget slot.

use std::process::ExitCode;

const NOTICE: &str = "corro-server is not part of this release; the team server arrives in phase P1.";

fn main() -> ExitCode {
    eprintln!("{NOTICE}");
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_names_the_phase() {
        assert!(NOTICE.contains("P1"));
    }
}
```

`crates/corro-agent/src/main.rs`: giống hệt, thay `corro-server` bằng `corro-agent`, "the team server" bằng "the runtime agent", `P1` bằng `P4` (cả trong test).

#### `xtask`

`xtask/Cargo.toml`

```toml
[package]
name = "xtask"
description = "Repository maintenance tasks: architecture lint and, later, plugin builds."
version = "0.0.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true
authors.workspace = true
publish = false

[dependencies]
toml.workspace = true

[lints]
workspace = true
```

`xtask/src/lib.rs`

```rust
//! Repository maintenance tasks. Not part of the product.

pub mod layering;
```

`xtask/src/main.rs`

```rust
//! `cargo xtask <task>`.

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    match task.as_str() {
        "layering" => layering(),
        _ => {
            eprintln!("usage: cargo xtask layering");
            ExitCode::from(2)
        }
    }
}

fn layering() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let workspace = match xtask::layering::load(&root) {
        Ok(workspace) => workspace,
        Err(violation) => {
            eprintln!("error: {violation}");
            return ExitCode::from(1);
        }
    };
    let violations = xtask::layering::check(&workspace);
    for violation in &violations {
        eprintln!("error: {violation}");
    }
    if violations.is_empty() {
        println!(
            "layering: {} crates checked, no violations",
            workspace.crates.len()
        );
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
```

`xtask/src/layering.rs`

```rust
//! Architecture lint: internal dependency layering, licence labels and the
//! product-binary budget (R-19). The policy lives in `arch/layering.toml`;
//! this module is its only interpreter.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

/// A crate manifest found in the workspace.
#[derive(Debug, Clone)]
pub struct CrateManifest {
    /// Directory relative to the workspace root, `/`-separated.
    pub dir: String,
    /// The parsed `Cargo.toml`.
    pub manifest: toml::Table,
    /// Number of binary targets.
    pub binaries: usize,
}

/// Everything the lint reads.
#[derive(Debug, Clone)]
pub struct Workspace {
    /// The root `Cargo.toml`.
    pub root_manifest: toml::Table,
    /// `arch/layering.toml`.
    pub policy: toml::Table,
    /// Member crates, sorted by directory.
    pub crates: Vec<CrateManifest>,
}

/// One rule violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A file could not be read or parsed.
    Unreadable {
        /// Path.
        path: String,
        /// Error text.
        detail: String,
    },
    /// A member manifest has no `package.name`.
    MissingName {
        /// Directory.
        dir: String,
    },
    /// A crate is missing from the policy.
    UnlistedCrate {
        /// Crate name.
        name: String,
    },
    /// An internal dependency the policy does not allow.
    ForbiddenEdge {
        /// Depending crate.
        from: String,
        /// Dependency.
        to: String,
        /// Manifest section.
        section: String,
    },
    /// An external dependency the policy forbids.
    ForbiddenExternal {
        /// Depending crate.
        from: String,
        /// Dependency.
        dependency: String,
    },
    /// The crate's licence label differs from the policy.
    WrongLicence {
        /// Crate name.
        name: String,
        /// Required label.
        expected: String,
        /// Label found.
        found: String,
    },
    /// A cycle among normal and build dependencies.
    Cycle {
        /// The crates on the cycle.
        path: Vec<String>,
    },
    /// Too many product binaries.
    BinaryBudget {
        /// Binaries found.
        found: usize,
        /// Budget.
        budget: usize,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { path, detail } => write!(f, "cannot read {path}: {detail}"),
            Self::MissingName { dir } => write!(f, "{dir}/Cargo.toml has no package.name"),
            Self::UnlistedCrate { name } => {
                write!(f, "crate {name} is not listed in arch/layering.toml")
            }
            Self::ForbiddenEdge { from, to, section } => {
                write!(f, "{from} may not depend on {to} ({section})")
            }
            Self::ForbiddenExternal { from, dependency } => {
                write!(f, "{from} may not depend on external crate {dependency}")
            }
            Self::WrongLicence {
                name,
                expected,
                found,
            } => write!(f, "{name} has licence {found:?}, expected {expected:?}"),
            Self::Cycle { path } => write!(f, "dependency cycle: {}", path.join(" -> ")),
            Self::BinaryBudget { found, budget } => {
                write!(f, "{found} product binaries exceed the budget of {budget}")
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
struct CratePolicy {
    licence: String,
    deps: BTreeSet<String>,
    dev: BTreeSet<String>,
    forbid: BTreeSet<String>,
    product: bool,
}

/// Reads the workspace rooted at `root`.
pub fn load(root: &Path) -> Result<Workspace, Violation> {
    let root_manifest = read_toml(&root.join("Cargo.toml"))?;
    let policy = read_toml(&root.join("arch").join("layering.toml"))?;
    let mut crates = Vec::new();
    for member in members(&root_manifest) {
        for dir in expand_member(root, &member)? {
            let path = root.join(&dir);
            let manifest = read_toml(&path.join("Cargo.toml"))?;
            let binaries = count_binaries(&path, &manifest);
            crates.push(CrateManifest {
                dir,
                manifest,
                binaries,
            });
        }
    }
    crates.sort_by(|a, b| a.dir.cmp(&b.dir));
    Ok(Workspace {
        root_manifest,
        policy,
        crates,
    })
}

/// Checks every rule and returns all violations, sorted by their text.
pub fn check(workspace: &Workspace) -> Vec<Violation> {
    let policies = crate_policies(&workspace.policy);
    let workspace_licence = workspace
        .root_manifest
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("license"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned);
    let mut violations = Vec::new();
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut product_binaries = 0;

    for krate in &workspace.crates {
        let Some(name) = package_str(&krate.manifest, "name") else {
            violations.push(Violation::MissingName {
                dir: krate.dir.clone(),
            });
            continue;
        };
        let Some(rules) = policies.get(&name) else {
            violations.push(Violation::UnlistedCrate { name });
            continue;
        };
        if rules.product {
            product_binaries += krate.binaries;
        }
        let found = licence(&krate.manifest, workspace_licence.as_deref());
        if found.as_deref() != Some(rules.licence.as_str()) {
            violations.push(Violation::WrongLicence {
                name: name.clone(),
                expected: rules.licence.clone(),
                found: found.unwrap_or_default(),
            });
        }
        for section in ["dependencies", "build-dependencies", "dev-dependencies"] {
            let is_dev = section == "dev-dependencies";
            for dependency in dependency_names(&krate.manifest, section) {
                if is_internal(&dependency) {
                    let allowed = rules.deps.contains(&dependency)
                        || (is_dev && rules.dev.contains(&dependency));
                    if !allowed {
                        violations.push(Violation::ForbiddenEdge {
                            from: name.clone(),
                            to: dependency.clone(),
                            section: section.to_owned(),
                        });
                    }
                    if !is_dev {
                        graph.entry(name.clone()).or_default().insert(dependency);
                    }
                } else if !is_dev && rules.forbid.contains(&dependency) {
                    violations.push(Violation::ForbiddenExternal {
                        from: name.clone(),
                        dependency,
                    });
                }
            }
        }
    }
    if let Some(path) = find_cycle(&graph) {
        violations.push(Violation::Cycle { path });
    }
    let budget = workspace
        .policy
        .get("budget")
        .and_then(|b| b.get("product_binaries"))
        .and_then(toml::Value::as_integer)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    if product_binaries > budget {
        violations.push(Violation::BinaryBudget {
            found: product_binaries,
            budget,
        });
    }
    violations.sort_by_key(ToString::to_string);
    violations
}

fn read_toml(path: &Path) -> Result<toml::Table, Violation> {
    let unreadable = |detail: String| Violation::Unreadable {
        path: path.display().to_string(),
        detail,
    };
    let text = fs::read_to_string(path).map_err(|e| unreadable(e.to_string()))?;
    text.parse::<toml::Table>()
        .map_err(|e| unreadable(e.to_string()))
}

fn members(root_manifest: &toml::Table) -> Vec<String> {
    root_manifest
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn expand_member(root: &Path, member: &str) -> Result<Vec<String>, Violation> {
    let Some(parent) = member.strip_suffix("/*") else {
        return Ok(vec![member.to_owned()]);
    };
    let dir = root.join(parent);
    let unreadable = |detail: String| Violation::Unreadable {
        path: dir.display().to_string(),
        detail,
    };
    let entries = fs::read_dir(&dir).map_err(|e| unreadable(e.to_string()))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| unreadable(e.to_string()))?;
        if entry.path().join("Cargo.toml").is_file() {
            found.push(format!("{parent}/{}", entry.file_name().to_string_lossy()));
        }
    }
    found.sort();
    Ok(found)
}

fn count_binaries(dir: &Path, manifest: &toml::Table) -> usize {
    let declared = manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .map_or(0, Vec::len);
    if declared > 0 {
        declared
    } else {
        usize::from(dir.join("src").join("main.rs").is_file())
    }
}

fn crate_policies(policy: &toml::Table) -> BTreeMap<String, CratePolicy> {
    let mut out = BTreeMap::new();
    let Some(crates) = policy.get("crate").and_then(toml::Value::as_table) else {
        return out;
    };
    for (name, rules) in crates {
        let list = |key: &str| -> BTreeSet<String> {
            rules
                .get(key)
                .and_then(toml::Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        let entry = CratePolicy {
            licence: rules
                .get("licence")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            deps: list("deps"),
            dev: list("dev"),
            forbid: list("forbid"),
            product: rules
                .get("product")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false),
        };
        out.insert(name.clone(), entry);
    }
    out
}

fn package_str(manifest: &toml::Table, key: &str) -> Option<String> {
    manifest
        .get("package")?
        .get(key)?
        .as_str()
        .map(str::to_owned)
}

fn licence(manifest: &toml::Table, workspace_licence: Option<&str>) -> Option<String> {
    match manifest.get("package")?.get("license")? {
        toml::Value::String(text) => Some(text.clone()),
        toml::Value::Table(table)
            if table.get("workspace").and_then(toml::Value::as_bool) == Some(true) =>
        {
            workspace_licence.map(str::to_owned)
        }
        _ => None,
    }
}

fn dependency_names(manifest: &toml::Table, section: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    collect_names(manifest.get(section), &mut names);
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            collect_names(target.get(section), &mut names);
        }
    }
    names
}

fn collect_names(table: Option<&toml::Value>, names: &mut BTreeSet<String>) {
    let Some(table) = table.and_then(toml::Value::as_table) else {
        return;
    };
    for (key, value) in table {
        let name = value
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(key.as_str());
        names.insert(name.to_owned());
    }
}

fn is_internal(name: &str) -> bool {
    name == "corro" || name.starts_with("corro-")
}

fn find_cycle(graph: &BTreeMap<String, BTreeSet<String>>) -> Option<Vec<String>> {
    fn visit(
        node: &str,
        graph: &BTreeMap<String, BTreeSet<String>>,
        stack: &mut Vec<String>,
        done: &mut BTreeSet<String>,
    ) -> Option<Vec<String>> {
        if let Some(start) = stack.iter().position(|n| n == node) {
            let mut cycle = stack[start..].to_vec();
            cycle.push(node.to_owned());
            return Some(cycle);
        }
        if done.contains(node) {
            return None;
        }
        stack.push(node.to_owned());
        if let Some(children) = graph.get(node) {
            for child in children {
                if let Some(cycle) = visit(child, graph, stack, done) {
                    return Some(cycle);
                }
            }
        }
        stack.pop();
        done.insert(node.to_owned());
        None
    }

    let mut done = BTreeSet::new();
    for node in graph.keys() {
        let mut stack = Vec::new();
        if let Some(cycle) = visit(node, graph, &mut stack, &mut done) {
            return Some(cycle);
        }
    }
    None
}
```

`xtask/tests/layering.rs` (test layering của commit đầu)

```rust
use std::path::{Path, PathBuf};

use xtask::layering::{CrateManifest, Violation, Workspace, check, load};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn table(text: &str) -> toml::Table {
    match text.parse() {
        Ok(table) => table,
        Err(error) => panic!("invalid test TOML: {error}"),
    }
}

const POLICY: &str = r#"
[budget]
product_binaries = 4

[crate.corro-model]
licence = "Apache-2.0"
deps = []

[crate.corro-kernel]
licence = "Apache-2.0"
deps = ["corro-model"]
forbid = ["reqwest"]
"#;

fn synthetic(crates: &[(&str, &str)]) -> Workspace {
    Workspace {
        root_manifest: table(
            "[workspace]\nmembers = [\"crates/*\"]\n[workspace.package]\nlicense = \"Apache-2.0\"\n",
        ),
        policy: table(POLICY),
        crates: crates
            .iter()
            .map(|(dir, manifest)| CrateManifest {
                dir: (*dir).to_owned(),
                manifest: table(manifest),
                binaries: 0,
            })
            .collect(),
    }
}

#[test]
fn the_workspace_respects_the_layering_policy() {
    let workspace = load(&workspace_root()).unwrap();
    assert!(workspace.crates.len() >= 17, "found {} crates", workspace.crates.len());
    let violations = check(&workspace);
    let report: Vec<String> = violations.iter().map(ToString::to_string).collect();
    assert!(violations.is_empty(), "{}", report.join("\n"));
}

#[test]
fn an_edge_outside_the_policy_and_the_resulting_cycle_are_reported() {
    let workspace = synthetic(&[
        (
            "crates/corro-model",
            "[package]\nname = \"corro-model\"\nlicense.workspace = true\n[dependencies]\ncorro-kernel = { path = \"../corro-kernel\" }\n",
        ),
        (
            "crates/corro-kernel",
            "[package]\nname = \"corro-kernel\"\nlicense.workspace = true\n[dependencies]\ncorro-model = { path = \"../corro-model\" }\n",
        ),
    ]);
    let violations = check(&workspace);
    assert!(violations.contains(&Violation::ForbiddenEdge {
        from: "corro-model".into(),
        to: "corro-kernel".into(),
        section: "dependencies".into(),
    }));
    assert!(violations.iter().any(|v| matches!(v, Violation::Cycle { .. })));
}

#[test]
fn forbidden_external_crates_and_wrong_licences_are_reported() {
    let workspace = synthetic(&[(
        "crates/corro-kernel",
        "[package]\nname = \"corro-kernel\"\nlicense = \"MIT\"\n[dependencies]\nreqwest = \"0.13\"\n",
    )]);
    let violations = check(&workspace);
    assert!(violations.contains(&Violation::ForbiddenExternal {
        from: "corro-kernel".into(),
        dependency: "reqwest".into(),
    }));
    assert!(violations.contains(&Violation::WrongLicence {
        name: "corro-kernel".into(),
        expected: "Apache-2.0".into(),
        found: "MIT".into(),
    }));
}

#[test]
fn unlisted_crates_are_reported() {
    let workspace = synthetic(&[(
        "crates/corro-extra",
        "[package]\nname = \"corro-extra\"\nlicense.workspace = true\n",
    )]);
    assert_eq!(
        check(&workspace),
        vec![Violation::UnlistedCrate {
            name: "corro-extra".into()
        }]
    );
}
```

### 9.5 Licence, NOTICE và tài liệu cộng đồng

**`LICENSE`** — nguyên văn Apache License 2.0 lấy từ `https://www.apache.org/licenses/LICENSE-2.0.txt`, không sửa một byte: 11 358 byte, line ending LF, SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`. Kiểm: `sha256sum LICENSE` (Linux/macOS) hoặc `(Get-FileHash LICENSE -Algorithm SHA256).Hash.ToLower()` (Windows) phải ra đúng giá trị này.

**`LICENSE-MIT`** (áp cho các crate `MIT OR Apache-2.0`)

```text
MIT License

Copyright (c) The Corroborant Authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

**`NOTICE`**

```text
Corroborant
Copyright The Corroborant Authors

This product is licensed under the Apache License, Version 2.0 (see LICENSE).
The crates corro-plugin-sdk and corro-engine-sca, and future SDK and plugin
crates, are licensed under the MIT License or the Apache License, Version 2.0,
at your option (see LICENSE-MIT and LICENSE).

"Corroborant" is a trademark of The Corroborant Authors; see TRADEMARKS.md.
The licences above do not grant trademark rights.
```

**`README.md`**

````markdown
# Corroborant

Governed, local-first security assessment. Every result is meant to be proven, not only detected:
each claim rests on sealed, reproducible evidence inside an authorised scope and time window.

> Status: phase P0 under construction (governance kernel and local software-composition analysis).
> Nothing here is ready for production use yet.

[Tiếng Việt](README.vi.md)

## What P0 delivers

- `corro init`, `corro engagement new --local-quickstart`, `corro scan ./`: SBOM, risk-ordered findings and an honest coverage report, with no server and no network requirement beyond the advisory download.
- One ordered execution gate (lifecycle, window, scope, rules of engagement, sandbox, audit) whose permit type cannot be forged.
- A tamper-evident evidence chain per engagement and an audit chain per isolation boundary.
- Stable CI exit codes: `0` success, `1` runtime error, `2` usage error, `3` incomplete coverage, `4` findings over threshold, `5` refused, `6` custody not intact.

## Build from source

Requires the Rust toolchain pinned in `rust-toolchain.toml` (rustup installs it automatically).

```sh
cargo build --workspace --locked
cargo test --workspace --locked
cargo xtask layering
```

## Documentation

- Design: [`docs/design/`](docs/design/)
- Decisions: [`docs/decisions/`](docs/decisions/)

## Licence

The core, the server and the binaries are licensed under [Apache-2.0](LICENSE).
SDK and plugin crates are licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE), at your option.
Contributions are accepted under the Developer Certificate of Origin; see [CONTRIBUTING.md](CONTRIBUTING.md).
The name is covered by the [trademark policy](TRADEMARKS.md). Security reports: [SECURITY.md](SECURITY.md).
````

**`README.vi.md`**

````markdown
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

- Thiết kế: [`docs/design/`](docs/design/)
- Quyết định: [`docs/decisions/`](docs/decisions/)

## Giấy phép

Lõi, server và các binary dùng [Apache-2.0](LICENSE). Crate SDK và plugin dùng [MIT](LICENSE-MIT) hoặc [Apache-2.0](LICENSE), tùy chọn.
Đóng góp theo Developer Certificate of Origin, xem [CONTRIBUTING.md](CONTRIBUTING.md).
Tên sản phẩm theo [chính sách thương hiệu](TRADEMARKS.md). Báo cáo lỗ hổng: [SECURITY.md](SECURITY.md).
````

**`CONTRIBUTING.md`**

````markdown
# Contributing to Corroborant

Thank you for helping. This file explains how changes are built, tested and accepted.

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by:` trailer with your real name and e-mail, certifying the DCO below.
Use `git commit -s`. CI rejects pull requests with unsigned commits. We do not use a CLA.

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

## Licensing of contributions

Contributions to core, server and binary crates are licensed under Apache-2.0. Contributions to SDK and plugin
crates (`corro-plugin-sdk`, `corro-engine-*`) are licensed under MIT OR Apache-2.0.

## Before you open a pull request

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo xtask layering
```

- Name the business rules (`INV-*`, `R-*`) your change touches and add the test kind the traceability appendix
  in `docs/design/` lists for them (unit, property, conformance, golden, tamper-injection, ...).
- Changes under `crates/corro-kernel/` need reviews from two maintainers.
- New internal dependencies must be allowed in `arch/layering.toml`; the layering test fails otherwise.
- Never commit secrets, real target data or customer data, including in test fixtures.
- Documentation must match behaviour. Generated references (exit codes, refusal codes) are checked by tests.

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
````

**`SECURITY.md`**

```markdown
# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through the repository's private vulnerability reporting
("Report a vulnerability" on the Security tab). Do not open a public issue.
If you need to encrypt details, ask in the private report for the maintainers' current age or OpenPGP key.

Please include the affected version or commit, the impact, and steps to reproduce.

## What to expect

- Acknowledgement within 3 working days.
- An initial assessment within 10 working days.
- Coordinated disclosure: we agree a disclosure date with you, normally within 90 days of the report.
- Each fixed vulnerability gets an advisory and a VEX statement for the affected releases.

## Scope

The `corro`, `corro-server` and `corro-agent` binaries, all crates in this repository, release artifacts
and their signatures. Third-party services and advisory feeds are out of scope.

## Supported versions

Before 1.0, only the latest minor release receives security fixes.
```

**`TRADEMARKS.md`**

```markdown
# Trademark policy

"Corroborant" and the Corroborant logo are trademarks of The Corroborant Authors. The source code licences
(Apache-2.0, MIT) do not grant any right to use these marks.

## Allowed without asking

- Referring to the project by name in articles, talks, documentation and package listings.
- Distributing unmodified official releases under the name "Corroborant".
- Stating that your product "works with Corroborant" or "is built on Corroborant", if the statement is accurate
  and does not suggest endorsement.

## Requires written permission

- Distributing a modified version under the name "Corroborant" or a confusingly similar name.
- Offering a hosted or managed service whose name or marketing suggests it is an official Corroborant service.
- Using the marks in a company, product or domain name.

## Modified versions

If you distribute a modified version, use a different name and state clearly that it is based on Corroborant
and is not the official release.

Questions and permission requests: open an issue labelled `trademark` or contact the maintainers.
```

**`CODE_OF_CONDUCT.md`**

```markdown
# Code of conduct

This project adopts the Contributor Covenant, version 2.1:
https://www.contributor-covenant.org/version/2/1/code_of_conduct/

## Reporting

Report unacceptable behaviour privately to the maintainers through the contact listed in the repository
profile. Reports are handled confidentially by maintainers who are not involved in the incident.

## Scope

All project spaces: the repository, issues, pull requests, discussions, chat channels and events.
```

**`docs/decisions/README.md`**

```markdown
# Decision notes

Short records of decisions that are not obvious from the code. One file per decision set, numbered,
never rewritten; a later note supersedes an earlier one explicitly.

- [0001 — P0 foundations](0001-p0-foundations.md)
```

**`docs/decisions/0001-p0-foundations.md`**

```markdown
# 0001 — P0 foundations

Status: accepted for P0.

1. Canonical JSON is profile `corro-jcs-1`: RFC 8785 restricted to integers within ±(2^53−1); member names
   sort by UTF-16 code units; product schemas use ASCII keys only. Decimals are fixed-point integers
   (CVSS in tenths, EPSS in parts per 100 000, confidence in basis points).
2. Structured hashes use the frame `"CORRO-H1" || u16 len(domain) || domain || u64 len(payload) || payload`
   under SHA-256; every domain is registered in `corro_model::hash::domains`. Artifact content digests are
   plain SHA-256; BLAKE3 keys the internal blob store.
3. Timestamps are RFC 3339 UTC with exactly six fractional digits and a `Z` suffix; durations are ISO 8601
   restricted to days, hours, minutes and seconds.
4. Identifiers are `<prefix>-<32 hex>`: the first 128 bits of the framed hash of the natural key.
5. Exit codes 0–4 are as designed; 5 (`refused`) and 6 (`custody-not-intact`) are added. Findings over the
   threshold (4) take precedence over incomplete coverage (3).
6. The P0 analyzer sandbox is a Wasmtime component without filesystem, network, environment or real clocks.
   P0 spawns no processes.
7. Scope: a URL target is also matched, through its host, by domain, IP and CIDR entries. Skew widens bounded
   window edges and blackout edges alike, so tolerance never shrinks a prohibition.
8. Risk-order policy v1: four tiers (KEV and reachable or exposed; KEV; EPSS ≥ 0.10; CVSS band), tie-breaks
   reachability → criticality → exposure → CVSS score → dedup key; unknown reachability, criticality and
   exposure and missing CVSS never demote. A KEV or EPSS catalogue that was never imported counts as
   "not listed" and is stated in the explanation (pending owner confirmation).
9. Without `--strict-coverage`, partial coverage does not change the exit code but is always reported.
```

### 9.6 Lệnh kiểm tra cục bộ và kết quả mong đợi

Chạy từ thư mục gốc repo theo đúng thứ tự (mỗi lệnh phụ thuộc lệnh trước):

| # | Lệnh | Kết quả mong đợi |
| --- | --- | --- |
| 1 | `rustup show active-toolchain` | `1.101.0-<host>` (rustup cài từ `rust-toolchain.toml` nếu thiếu; nếu không tự cài thì chạy `rustup toolchain install`) |
| 2 | `cargo generate-lockfile` | Tạo `Cargo.lock` (cần mạng một lần); commit file này |
| 3 | `cargo fmt --all` rồi `cargo fmt --all --check` | Lệnh thứ hai không in gì, exit 0 |
| 4 | `cargo build --workspace --locked` | Biên dịch 17 package, không warning |
| 5 | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Exit 0 |
| 6 | `cargo test --workspace --locked` | Mọi test pass, gồm: model (canon 6, hash 6, id 3, time 4, ecosystem 1, engagement 1), kernel (action 1, refusal 2, engagement 1, window 2, roe 2, scope 2, gate 6, doctest permit: 1 pass + 3 `compile_fail`), mỗi crate còn lại ≥ 1 test, xtask layering 4 test |
| 7 | `cargo xtask layering` | `layering: 17 crates checked, no violations`, exit 0 |
| 8 | `cargo run -q -p corro -- exit-codes` | 7 dòng `0\tsuccess` … `6\tcustody-not-intact`, exit 0 |
| 9 | `cargo run -q -p corro -- --no-such-flag` | Thông báo lỗi của clap, exit 2 |
| 10 | `cargo run -q -p corro -- scan .` | `error: this command is not available in this build yet`, exit 1 |
| 11 | `cargo run -q -p corro-server` | Thông báo phase P1, exit 2 |
| 12 | `cargo +1.98.0 check --workspace --all-targets --locked` (sau `rustup toolchain install 1.98.0 --profile minimal`) | Exit 0 |
| 13 | `cargo install --locked cargo-deny --version 0.22.3` rồi `cargo deny --locked check` | `advisories ok, bans ok, licenses ok, sources ok` |
| 14 | `cargo install --locked cargo-audit --version 0.23.0` rồi `cargo audit --deny warnings` | Không có advisory |
| 15 | Kiểm `LICENSE` (§9.5) | SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| 16 | `git ls-files --eol` (sau khi agent tạo repo chạy `git add`) | Mọi file text `i/lf` |

Nếu bước 13 báo một licence hợp lệ chưa có trong danh sách cho phép (do dependency bắc cầu mới), chỉ thêm khi licence đó permissive và nằm trong nhóm §5.3; mọi licence copyleft là lỗi cần thay dependency.

---

## 10. Tóm tắt

**Outline.** (1) Phạm vi P0: trong/ngoài phạm vi, năng lực C*, quy tắc đầy đủ / một phần / theo phase. (2) Kiến trúc: 16 crate + xtask, phân tầng ở `arch/layering.toml`, API kernel (`Permit<A>`, `Authorization<A>`, gate 7 bước, scope 8 kiểu target, một window rule), `Store`/`WorkQueue` + SQLite, canonical encoding, evidence/audit chain, ranh giới plugin WASM, pipeline 9 bước, risk order v1, cây lệnh CLI, format và exit code 0–6. (3) Mô hình dữ liệu: 28 bảng, ID tất định, migration forward-only. (4) Milestone M0–M9 với task, nghiệm thu, test, cỡ. (5) Phụ thuộc, licence, toolchain. (6) CI và phát hành. (7) Exit criteria và demo. (8) Rủi ro và câu hỏi cho chủ sở hữu. (9) Đặc tả scaffold.

**Crate.** `corro-model`, `corro-plugin-sdk` (MIT OR Apache-2.0), `corro-engine-sca` (MIT OR Apache-2.0), `corro-store`, `corro-store-sqlite`, `corro-store-conformance`, `corro-kernel`, `corro-config`, `corro-plugin-host`, `corro-advisory`, `corro-export`, `corro-pipeline`, `corro` (bin + lib), `corro-server` (stub), `corro-agent` (stub), `corro-testkit`, cộng `xtask`. Toolchain 1.101.0, MSRV 1.98, edition 2024.

**Milestone và ước lượng.** M0 scaffold 7 nk; M1 canonical & model 20 nk; M2 store + SQLite + conformance 35 nk; M3 governance kernel 50 nk; M4 evidence custody 25 nk; M5 plugin host + WASM + engine SCA 45 nk; M6 advisory + matching + risk order 40 nk; M7 pipeline + export + CLI 50 nk; M8 retention 15 nk; M9 hardening & phát hành 30 nk. Tổng ≈ 315 nk, ≈ 380 nk kèm dự phòng (~16 tuần với 5 kỹ sư). Critical path M0 → M1 → M2 → M3 → M4 → M7 → M9; M5, M6, M8 chạy song song.

**Câu hỏi cho chủ sở hữu.** Q1: ai giữ khóa ed25519 phát hành (ký plugin bundle, policy mặc định), giữ ở đâu, xoay thế nào. Q2: xác nhận cách đọc của risk-order v1 khi catalogue KEV/EPSS chưa từng được import (coi như "không có", ghi rõ trong `rank_explanation`).

**Nội dung scaffold.** Cây thư mục §9.1; `Cargo.toml` gốc (workspace, lint chung, profile dev/release/dist), `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, `.cargo/config.toml`, `.gitattributes` (LF), `.gitignore`, `deny.toml`, `arch/layering.toml`; Cargo.toml và mã cho 16 crate, trong đó slice thật là canonical JSON RFC 8785 (vector UTF-16 của RFC), khung SHA-256 với vector vàng, ID tất định, timestamp RFC 3339, và `Permit`/`ExecutionGate` có thứ tự với test fault-injection và doctest `compile_fail`; mỗi crate ít nhất một test pass; layering test (`xtask/tests/layering.rs`, 4 test); workflow CI (fmt, clippy, test trên 3 OS, layering, MSRV, cargo-deny, cargo-audit, DCO); `LICENSE` (Apache-2.0 nguyên văn, có SHA-256), `LICENSE-MIT`, `NOTICE`, `README.md`, `README.vi.md`, `CONTRIBUTING.md` (kèm DCO 1.1), `SECURITY.md`, `TRADEMARKS.md`, `CODE_OF_CONDUCT.md`, `docs/decisions/`, `docs/design/` (bản sao ba tài liệu thiết kế); 16 lệnh kiểm tra cục bộ kèm kết quả mong đợi (§9.6).








