# Đề xuất sản phẩm & kiến trúc: Corroborant

> Nền tảng đánh giá an ninh có quản trị (governed security-assessment platform), local-first, mã nguồn mở, viết bằng Rust.
> Mục tiêu cốt lõi: **mọi kết quả đều chứng minh được, không chỉ được phát hiện**. Mọi tuyên bố hướng tới khách hàng đều phải có bằng chứng đã được niêm phong (sealed), tái lập được (reproducible), và nằm trong ranh giới hợp pháp đã được cấp phép.

Tài liệu này là bản đề xuất độc lập. Nó quyết định toàn bộ các câu hỏi mở, khóa (lock) công nghệ nền tảng, và ánh xạ mọi quy tắc nghiệp vụ cốt lõi (các bất biến `INV-*` và yêu cầu `R-*`) tới thành phần/cơ chế thực thi chúng.

Phụ lục:
- [proposal-appendix-traceability.md](./proposal-appendix-traceability.md) — ma trận truy vết đầy đủ `INV-1..INV-105` và `R-1..R-20`.

---

## Mục lục

1. Tầm nhìn, định vị, nguyên tắc thiết kế
2. Người dùng & cách dùng (user journeys, CLI, IDE, CI, server/web, policy-as-code, output & exit codes, onboarding)
3. Các product module (gom nhóm 25 năng lực C1–C25)
4. Kiến trúc (kèm sơ đồ Mermaid)
5. Ma trận truy vết (tóm tắt + liên kết phụ lục)
6. Thiết kế nhóm tấn công (offensive)
7. Lựa chọn công nghệ (crate Rust, chuẩn mở, giấy phép)
8. Chiến lược mã nguồn mở
9. Lộ trình (roadmap)
10. Rủi ro, giảm thiểu & quyết định cần chủ sở hữu
11. Quyết định cho các câu hỏi mở (tổng hợp)
12. Tóm tắt

---

## 1. Tầm nhìn, định vị & nguyên tắc thiết kế

### 1.1 Tầm nhìn

Trong một cuộc đánh giá an ninh điển hình, nhiều công cụ rời rạc (quét phụ thuộc, phân tích tĩnh, dò secret và IaC, quét web động, kiểm tra tư thế cloud, cảm biến runtime, bộ công cụ tấn công) được ghép thủ công, rồi đội ngũ phải thuyết phục một bên thứ ba — khách hàng, kiểm toán viên, cơ quan quản lý — rằng kết quả đáng tin. Hai thứ thường thiếu: **một ranh giới cưỡng chế duy nhất** đảm bảo không công cụ nào chạy ngoài phạm vi được cấp phép hợp pháp, và **một chuỗi lưu ký (chain of custody) chống giả mạo** khiến mọi tuyên bố đều chứng minh được về sau.

Corroborant đặt mọi giai đoạn của một cuộc đánh giá — phân tích tĩnh, thành phần phần mềm, kiểm thử tấn công, phát hiện & phản ứng runtime, tư thế cloud — dưới **một bộ quy tắc được cưỡng chế và ghi vết đầy đủ**, với nguyên tắc: **nói ít hơn khi biết ít hơn**, không bao giờ phóng đại độ chắc chắn.

### 1.2 Định vị

- **Local-first:** lõi chạy trọn vẹn trên máy trạm (CLI, tích hợp IDE) và trong pipeline CI, **không cần server, không cần mạng ra ngoài** trừ đúng những gì một lần quét cần (`INV-93`, `INV-94`).
- **Optional server cho đội nhóm:** thêm trạng thái chia sẻ, cô lập đa bên (multi-tenant), đội agent runtime, job theo lịch, cộng tác, và neo thời gian tin cậy (RFC 3161). Server **không** mở ra một đường thực thi mạnh hơn hay khác biệt so với local (`INV-93`).
- **Mã nguồn mở, giấy phép permissive** (đã chốt 2026-12-30: lõi và server **Apache-2.0**, crate SDK/plugin **MIT OR Apache-2.0**; xem §7.4). Mọi tính năng đều mở, không có mô hình open-core.
- **Không có dịch vụ hosted ở giai đoạn này** (đã chốt 2026-12-30): tập trung vào local-first và server tự host (self-hosted). Thiết kế multi-tenant với cô lập theo hàng (RLS) giữ khả năng mở bản hosted về sau; quyết định được xem lại sau phase P2 (§9).
- **Rust** làm ngôn ngữ nền tảng để đạt đồng thời: an toàn bộ nhớ, hiệu năng, binary tĩnh dễ phân phối, và khả năng sandbox/plugin bằng WebAssembly.

Khác biệt cốt lõi so với một "bộ sưu tập scanner": một **governance kernel** (nhân quản trị) đứng giữa *mọi* hành động và *mọi* bằng chứng. Sản phẩm không phải monolith quét-rồi-báo; nó là **một nhân quản trị nhỏ, được kiểm toán kỹ, bao quanh bởi các engine có thể thay thế** chạy trong sandbox.

### 1.3 Nguyên tắc thiết kế (design tenets)

1. **Một chokepoint có thứ tự, không có đường vòng.** Mọi quyết định thực thi, cấp phép tấn công, và phân quyền đi qua đúng một hàm quyết định có thứ tự cố định (`INV-9`, `INV-73`, `INV-89`, `INV-96`). Quyền thực thi (permit) được mang trong **một kiểu dữ liệu không thể khởi tạo nếu chưa qua kiểm tra** (type-state) — lập trình viên không thể "quên kiểm tra".
2. **Fail closed (hỏng thì từ chối).** Khi luật của chính hệ thống mơ hồ, luôn nghiêng về từ chối (`INV-2`), và dừng thực thi nếu sandbox/limit không dựng được (`INV-12`, `INV-13`).
3. **Provability > detection.** Mọi kết quả làm-thay-đổi-trạng-thái hoặc hướng-khách-hàng đều tựa trên bằng chứng đã niêm phong và provenance đã ghi (`INV-97`, `INV-98`).
4. **Coverage disclosure (công bố độ phủ).** Không bao giờ tuyên bố "clean / safe / not-affected / fixed" nếu thiếu độ phủ đầy đủ, có thể so sánh; luôn công bố phần thiếu kèm lý do (`INV-100`, `INV-15`, `INV-24`, `INV-57`, `INV-60`).
5. **AI đề xuất, con người bảo chứng.** Mọi tuyên bố từ AI/engine chỉ là *proposal* cho tới khi được một bên **khác biệt** xác minh độc lập; sinh báo cáo không bao giờ gọi AI model (`INV-42`, `INV-43`, `INV-53`, `INV-101`).
6. **Determinism & danh tính ổn định.** Kết quả được so sánh/băm/khử trùng lặp/hiển thị cho khách hàng là tất định, không phụ thuộc host, nền tảng, locale, thứ tự chạy; mọi mã hóa canonical lấy từ chuẩn portable, do sản phẩm sở hữu, không thừa kế mặc định của runtime (`INV-99`, `R-16`).
7. **Một mô hình duy nhất cho mỗi khái niệm.** Một mô hình quản trị (`R-1`), một từ vựng rủi ro (`R-2`), một đồ thị trạng thái finding (`R-3`), một abstraction lưu trữ (`R-13`), một đường thực thi scan (`R-14`). Không nhân bản lược đồ cạnh tranh.
8. **Bề mặt nhỏ, kiểm toán được.** Số binary, route, loại job, migration được giữ nhỏ cho một đội nhỏ vận hành và kiểm toán (`R-19`); công cụ migrate/backfill một lần được loại bỏ sau khi dùng (`R-20`).
9. **Mọi việc bất đồng bộ đều idempotent.** Danh tính tất định, idempotency key, ghi kết thúc có fencing, và remote-write journal khiến retry/redelivery không bao giờ nhân đôi hay làm hỏng trạng thái (`INV-105`, `INV-50`, `INV-87`).
10. **An toàn mặc định, đặc quyền tối thiểu.** Thực thi công cụ chỉ bằng argument-vector, có sandbox (`INV-11`–`INV-13`); secret và giá trị target riêng tư không bao giờ vào log/bằng chứng/báo cáo ở dạng rõ (`INV-31`, `INV-70`, `INV-104`).

---

## 2. Người dùng & cách dùng

### 2.1 Vai trò (tóm tắt quyền hạn)

| Vai trò | Được tin cậy làm gì |
| --- | --- |
| Administrator | Toàn quyền vận hành trong ranh giới cô lập của mình; cấu hình & tích hợp |
| Analyst / Operator | Tạo & chạy đánh giá, vận hành công cụ, triage finding |
| Reviewer | Xem/triage **và** độc quyền review, verify, approve, sign-off |
| Viewer | Chỉ đọc kết quả đã được "clear for sharing" |
| Integration Manager | Cấu hình kênh thông báo, CI hook, tracker, SIEM export; **không** có quyền đánh giá |
| Deployment Operator | Chỉ bootstrap & khôi phục khẩn (break-glass); không phải actor đánh giá |
| Machine actor (AI/engine/automation) | **Chỉ đề xuất (suggest-only).** Không bao giờ review/verify/approve/sign-off/hành động trên bề mặt hướng người |

Tách biệt nhiệm vụ (`INV-1`): quyền verify/approve/sign-off **không bao giờ** thuộc machine actor, và người sign-off luôn là **con người khác** với người đề xuất.

### 2.2 Hành trình người dùng theo vai trò

#### 2.2.1 Analyst — từ cấp phép tới deliverable

1. **Khởi tạo engagement (C1).** Analyst khai báo scope (in/out), window (bắt đầu/kết thúc, mỗi cái có thể open deliberately), RoE (lớp công cụ được phép, blackout), và — nếu có tấn công — offensive RoE đầy đủ (liên hệ khách hàng, liên hệ khẩn, mức rủi ro tối đa, attestation đã rà soát tài sản loại trừ). Nếu offensive RoE không đầy đủ → năng lực tấn công bị từ chối (`INV-8`).
2. **Dry-run scope.** `corro scope test <target>` cho biết một target sẽ được **allow/deny** và **vì sao** (không phân giải DNS — `INV-3`), để kiểm tra ranh giới trước khi chạy gì.
3. **Chạy pipeline phân tích (C3–C7).** `corro scan` chạy đúng pipeline như server (`INV-93`) trong sandbox. Kết quả: SBOM, inventory, vuln match, finding tĩnh/secret/IaC, với **coverage disclosure** rõ ràng.
4. **Triage (C8).** Finding đã khử trùng lặp, ưu tiên theo impact/reachability/known-exploited/class. Analyst comment, assign, re-test; machine actor chỉ đề xuất.
5. **Tấn công nếu được phép (C16).** Cần cài gói tấn công riêng đã ký (không có trong bản cài mặc định). Lập kế hoạch kỹ thuật từ technique allowlist; mặc định chạy **target-free rehearsal** (diễn tập), gán nhãn rõ là mô phỏng. Hành động thật cần approval theo risk và đúng mức clearance của target (lab / production của tổ chức / bên thứ ba hoặc cloud — §6.3). Hành động production chỉ chạy qua team server; ở local nó chỉ đạt trạng thái `proposed`.
6. **Đóng gói deliverable (C12, C13).** Báo cáo render tất định từ dữ liệu đã lưu, chỉ gồm finding **publishable** và **chỉ sau khi verify chuỗi bằng chứng** (`INV-54`).

#### 2.2.2 Reviewer — bảo chứng độc lập

1. Nhận hàng đợi các **proposal** (claim do AI/engine đề xuất, phát hiện exploitation, verdict reachability).
2. Verify độc lập; **không bao giờ** verify claim do chính mình đề xuất (`INV-43`).
3. Approve hành động rủi ro cao: medium cần 1 approval, high cần **hai con người khác biệt** (`INV-67`).
4. Sign-off & mở cổng publish (`INV-39`, `INV-88`). Reviewer là cổng cuối cùng trước khi dữ liệu rời ranh giới tin cậy.

#### 2.2.3 Administrator — quản trị ranh giới

Quản lý user/role/boundary/policy và sức khỏe deployment; cấu hình profile chính sách (policy-as-code), xoay khóa ký, giám sát readiness (schema + backfill state).

#### 2.2.4 Integration Manager — kết nối ra ngoài

Cấu hình kênh thông báo (email, chat, signed webhook), CI hook, tracker, document destination, SIEM export, advisory feed — **không chạm dữ liệu đánh giá**.

#### 2.2.5 Deployment Operator — bootstrap & break-glass

Chỉ các hành động platform-only: thiết lập ban đầu, khôi phục khẩn. Không phải actor đánh giá (`INV-89` tách bạch bootstrap).

#### 2.2.6 Viewer — tiêu thụ kết quả

Chỉ đọc report/dashboard đã qua cổng publishability, yên tâm chúng dựa trên bằng chứng đã verify.

#### 2.2.7 Machine actor — tăng tốc bằng đề xuất

AI assistant/engine đề xuất claim và draft action; một con người hoặc verifier độc lập xác nhận. Giao tiếp qua **Model Context Protocol (MCP)**, executor-free, ghim vào đúng một engagement (`R-17`).

### 2.3 Thiết kế CLI

**Một binary đa lệnh** (`corro`), subcommand theo danh từ-động từ, cấu hình typed có profile (`R-12`). Binary chính là `corro`.

```text
corro init                      # tạo cấu hình + khóa cục bộ, khởi tạo store local (onboarding vài phút)
corro engagement new            # tạo engagement (scope/window/RoE) từ file policy hoặc prompt
corro engagement activate <id>  # draft -> active
corro scope test <target>       # dry-run: allow/deny + lý do máy-đọc-được (không DNS)
corro scan <path|artifact>      # chạy pipeline SCA + SAST + secret + IaC trong sandbox
corro sbom export --format cyclonedx|spdx
corro findings list --format sarif|json|table
corro findings triage <id> --to confirmed --evidence <ref>
corro vuln sync                 # đồng bộ advisory catalogue (nếu bật)
corro reach analyze             # phân tích reachability (đề xuất verdict)
corro project analyze           # phân tích chất lượng theo repo (độc lập engagement)
corro offensive plan|run        # cần gói tấn công riêng đã ký + offensive RoE đầy đủ; mặc định rehearsal; production ở local chỉ tới 'proposed'
corro gate ci                   # cổng CI: exit code ổn định
corro report render --template <name>
corro evidence verify <engagement>   # xác minh chuỗi bằng chứng
corro push --server <url>       # đồng bộ event log đã ký lên server (khi đội nhóm dùng)
```

Ví dụ cổng CI:

```bash
# Thất bại build nếu có finding >= high HOẶC độ phủ không đầy đủ
corro gate ci ./ \
  --fail-at high \
  --strict-coverage \
  --format sarif --out results.sarif
```

Nguyên tắc CLI: không dùng shell trung gian (`INV-11`); tùy chọn là bề mặt typed nhỏ, có profile (`--profile ci-strict`), không hàng trăm cờ rời rạc (`R-12`).

### 2.4 Output formats & exit codes

Output máy-đọc-được chuẩn: **SARIF** (finding tĩnh/SCA cho IDE/CI), **CycloneDX** & **SPDX** (SBOM), **OpenVEX** (VEX), JSON nội bộ canonical (RFC 8785 JCS). Output helper vượt ngưỡng kích thước bị coi là kết quả **incomplete** (`INV-94`).

Exit code là **hợp đồng CI ổn định** (`INV-94`), phân biệt rõ "incomplete" với "clean pass":

| Code | Ý nghĩa |
| --- | --- |
| `0` | Thành công: độ phủ đầy đủ, không vượt ngưỡng |
| `2` | Lỗi sử dụng (usage: tham số/cấu hình sai) |
| `3` | **Incomplete coverage** (khi `--strict-coverage`): KHÔNG phải xanh |
| `4` | Có finding vượt ngưỡng |
| `1` | Lỗi runtime không mong đợi (dự phòng) |

`3` và `4` tách biệt để pipeline không nhầm "quét thiếu" thành "sạch".

### 2.5 Dùng trong IDE

Một **language-server-style extension** nói chuyện với lõi cục bộ qua một local socket, phát **SARIF diagnostics** inline (phân tích tĩnh/secret/IaC/SCA theo diff), code action "suppress with reason" (giữ-và-gắn-cờ — `INV-32`), và hiển thị trạng thái coverage disclosure ngay trên editor. IDE chạy **cùng pipeline** như CLI/CI (`INV-93`); không có engine riêng cho IDE.

### 2.6 Dùng trong CI

`corro gate ci` là bề mặt chính: cùng pipeline, cùng governance như server (`INV-93`), xuất SARIF (upload lên nền tảng source-hosting), exit code ổn định. Chế độ artifact-backed (quét artifact đã upload thay vì target sống) bỏ bước scope nhưng giữ mọi kiểm tra khác (`INV-9` edge case). Không có đường in-process fallback thứ hai (`R-14`).

### 2.7 Team server & web UI

- **Server (optional):** thêm trạng thái chia sẻ, multi-tenant (RLS), fleet agent, job theo lịch, approval routing giữa nhiều người, neo RFC 3161, collaboration. Tier dispatch/query và tier worker scale ngang.
- **Web UI:** dashboard theo boundary, hàng đợi review/approval, trình xem finding & bằng chứng, trình soạn engagement/RoE, trạng thái sync & rollout fleet, trang sign-off/campaign. UI **chỉ đọc từ dữ liệu đã lưu**; sinh báo cáo không gọi AI model (`INV-53`).

### 2.8 Configuration & policy-as-code

Cấu hình là bề mặt **typed, validated, có profile đặt tên** (`R-12`), không phải hàng trăm biến môi trường. Hai lớp:

1. **Deployment config** (`[tên].toml`): mode (local/server), backend lưu trữ, vault, sandbox, khóa ký, skew window, confidence bar theo claim kind (chỉ được nâng, §11 #3), retention theo loại dữ liệu (chỉ được kéo dài nếu không có retention policy tường minh, §11 #12).
2. **Policy-as-code** (khai báo, kiểm version, ký & versioned):
   - *Engagement policy* (scope/window/RoE/offensive-RoE) dạng khai báo, có thể commit cùng repo.
   - *Authorization policy* bằng **Cedar** (`cedar-policy`) cho quyết định phân quyền có thứ tự (`INV-89`).
   - *Gate policy* (ngưỡng finding, strict-coverage) cho CI.

Policy được compile sang kiểu đã kiểm, đánh giá trong Rust; nội dung rule/detection được **ký và versioned** (NFR Extensibility).

### 2.9 Onboarding trong vài phút

```bash
corro init                 # sinh cấu hình + cặp khóa cục bộ, store local (SQLite)
corro engagement new --local-quickstart   # engagement local, boundary đơn
corro scan ./               # có SBOM + finding + coverage disclosure ngay
```

Không server, không mạng bắt buộc. Khi đội nhóm sẵn sàng: `corro push --server <url>` di trú event log đã ký vào một boundary mới trên server (xem §4.6).

---

## 3. Product modules (gom nhóm 25 năng lực)

25 năng lực C1–C25 được gom vào **8 product module**. Governance Core là nhân; các module khác là engine/feature bao quanh nó. Mỗi module phơi bày qua các contract versioned ổn định để plug-in mà không chạm nhân (NFR Extensibility).

| Module | Năng lực | Feature hướng người dùng |
| --- | --- | --- |
| **A. Governance Core** (nhân) | C1, C2, C10, C11, C23, C24 + cross-cutting | Engagement/scope/window/RoE; execution gate + sandbox; evidence custody (hash-chain, seal, anchor); audit trail; identity/authz/acceptable-use; data governance (legal hold/export/erasure) |
| **B. Composition & Dependency Intelligence** | C3, C4, C5 | SBOM (CycloneDX/SPDX), inventory, vuln match từ catalogue sở hữu, continuous monitoring, reachability & proof với verdict độc lập |
| **C. Code Assurance** | C6, C7 | SAST/secret/IaC first-party (precision-first), project & lịch sử chất lượng độc lập engagement, quality gate trung thực độ phủ |
| **D. Findings, Delivery & Lifecycle** | C8, C9, C12, C13, C14, C15 | Triage có đồ thị trạng thái rõ, AI assistance có giới hạn (propose→verify→confirm), report/export tất định, re-test campaign (snapshot/so sánh/sign-off), provenance scan-run, SLA governance |
| **E. Offensive Operations** | C16 | Recon/dynamic/exploitation chain/adversary emulation dưới technique allowlist, approval theo risk, clearance ba mức theo loại target, rehearsal mặc định, kill switch + reversal; phân phối thành gói riêng đã ký |
| **F. Runtime Defense & Fleet** | C17, C18, C19, C20 | Fleet agent (enrol→mTLS, rollout có canary), detection→incident event-sourced, governed response (reversible), cloud posture read-only |
| **G. Integrations & Delivery Channels** | C21, C22 | Notification exactly-once (email/chat/webhook ký), ticketing & document publishing qua remote-write journal bền |
| **H. Interfaces** | C25 + IDE/Server/Web | CLI/CI gate, IDE extension, server đội nhóm, web UI |

### Module A — Governance Core (nhân quản trị)

Nhân nhỏ, được kiểm toán kỹ, là **nơi duy nhất** chứa chokepoint phân quyền và custody bằng chứng. Feature:

- **Engagement & scope (C1):** scope target kinds — domain (wildcard khớp sub-domain không khớp apex), IP, CIDR (allow cần containment + cùng address family; deny khớp overlap), URL (scheme+host+effective port+path-prefix, segment-aligned; bỏ query/fragment), repository, container image, cloud account, process. Deny thắng allow; allow lỗi cấp 0, deny lỗi khớp tất cả (`INV-2`). Không phân giải tên khi khớp (`INV-3`). Vòng đời draft→active→completed→archived (`INV-4`). Re-test cần cấp phép mới (`INV-5`).
- **Execution gate + sandbox (C2):** một gate có thứ tự cố định (lifecycle→window→scope→RoE) (`INV-9`); allow phải audit được mới cho qua, deny best-effort (`INV-10`); argument-vector, không shell (`INV-11`); fail-closed khi sandbox/limit không dựng được (`INV-12`, `INV-13`).
- **Evidence custody (C10):** chuỗi hash append-only một-successor theo engagement (`INV-46`); verify khi đọc; report từ chối chạy khi chuỗi không còn nguyên vẹn + báo động không-tắt-được (`INV-47`, `INV-86`); phát hiện cắt đuôi (`INV-48`); chỉ ký & neo chuỗi nguyên vẹn (`INV-49`); seal idempotent, content-addressed (`INV-50`).
- **Audit trail (C11):** append-only, hash-chain **theo boundary** (không nút cổ chai toàn cục — `R-10`), mọi hành động quy được actor (`INV-51`); audit là statement cuối trong transaction (`INV-52`).
- **Identity/authz/acceptable-use (C23):** một hàm quyết định có thứ tự (`INV-89`); credential lưu dạng hash, xoay = thu hồi (`INV-90`); acceptable-use theo từng responsible party & boundary (`INV-91`, `R-6`).
- **Data governance (C24):** legal hold chặn erasure & fail-closed; erasure chỉ xóa projection dữ liệu cá nhân, không đụng chuỗi bằng chứng/audit (`INV-92`). Retention mặc định theo loại dữ liệu (đã chốt, §11 #12): deployment được kéo dài; rút ngắn dưới mức sàn cần retention policy tường minh và ghi một audit entry.

### Module B — Composition & Dependency Intelligence

- **SCA & SBOM (C3):** parser sở hữu, SBOM nhiều format chuẩn, match với advisory store sở hữu (`INV-14`); không "clean" nếu thiếu độ phủ (`INV-15`); khử trùng lặp ổn định theo natural key (`INV-16`); checksum bất đồng bị bỏ (`INV-17`). Bước prioritise dùng **risk-ordering policy có version** (đã chốt, §11 #1); mỗi mục được xếp hạng kèm lời giải thích vì sao nó đứng ở vị trí đó.
- **Vulnerability intelligence (C4):** hợp (union) affected packages qua mọi nguồn/tài liệu (`INV-18`); retraction bảo thủ (`INV-19`); winner tất định có disclosure (`INV-20`); chỉ nguồn sống mới ghi (`INV-21`); partial sync trung thực (`INV-22`); revision đơn điệu (`INV-23`); advisory hit tách khỏi finding workflow.
- **Reachability & proofs (C5):** không verdict phủ định nếu thiếu bằng chứng đầy đủ (`INV-24`); không mint khi không hoàn tất (`INV-25`); tighten-only (`INV-26`); tự rút verdict khi mất bằng chứng (`INV-27`); giới hạn theo ecosystem (`INV-28`); "mention" chặn verdict phủ định cho đúng một package (`INV-29`). Verdict do verifier độc lập niêm phong.

### Module C — Code Assurance

- **First-party scanning (C6):** rule tất định, precision-first (giá trị động coi là unknown) (`INV-30`); secret không bao giờ lộ dạng rõ, chỉ giữ fingerprint, không gửi cho AI (`INV-31`); suppression là giữ-và-gắn-cờ, chỉ miễn cổng build-fail (`INV-32`). Bao phủ SAST, secret, IaC (container/orchestration/templating/cloud template); output scanner bên thứ ba nhập theo format chuẩn đi qua cùng governance.
- **Projects & quality history (C7):** project là danh tính chất lượng lâu dài, **độc lập engagement** (`INV-33`, `R-8`); source binding git credential-free (`INV-34`); quality gate báo *incomplete* chứ không *pass* nếu bằng chứng thiếu (`INV-35`); text nguồn hạn chế ở lại server (`INV-36`).

### Module D — Findings, Delivery & Lifecycle

- **Findings & triage (C8):** danh tính ổn định theo (engagement, dedup key) + optimistic concurrency (`INV-37`); đồ thị trạng thái rõ ràng (`INV-38`, `R-3`); confirmation gate để confirm/publish (`INV-39`) — áp cho cả re-test (`INV-40`, `R-4`); mention giới hạn, chỉ con người, commit nguyên tử (`INV-41`). Not-reproduced là trạng thái riêng, không đồng nhất với false-positive (`R-5`).
- **Bounded AI assistance (C9):** propose→verify→confirm (`INV-42`); không tự xác nhận (`INV-43`); proof tất định điểm cao nhưng dưới tuyệt đối (`INV-44`); claim là tập đóng, typed, decode nghiêm ngặt (`INV-45`). Confidence bar đặt theo claim kind (mặc định 0.75 cho claim thường, 0.95 cho claim lớp proof), deployment chỉ được nâng (§11 #3).
- **Reports & exports (C12):** render từ dữ liệu đã lưu qua templating an toàn, sinh báo cáo không gọi AI model (`INV-53`); chỉ finding publishable & đã verify, exhibit chỉ từ link seal trên instance này (`INV-54`).
- **Re-test campaigns (C13):** phân biệt re-test vs re-scan (`INV-55`); snapshot bất biến, hashed (`INV-56`); thiếu độ phủ không bao giờ ngụ ý "fixed" (`INV-57`); sign-off record seal một lần, bị supersede khi reopen (`INV-58`).
- **Scan-run provenance (C14):** manifest producer & run hashed trên biểu diễn canonical (`INV-59`); "complete coverage" định nghĩa hẹp (`INV-60`).
- **SLA governance (C15):** score tất định, bounded, map tier ngưỡng cố định (`INV-61`); override chỉ leo thang (`INV-62`); deadline đã hứa không dời muộn hơn (`INV-63`); accepted risk có người chịu trách nhiệm & tự hết hạn (`INV-64`).

### Module E — Offensive Operations

Toàn bộ nhóm tấn công (recon, dynamic scan, exploitation chain, adversary emulation) dưới governance nghiêm (chi tiết §6): technique allowlist (`INV-65`), risk class cơ học (`INV-66`), approval theo risk với dual-human cho high (`INV-67`), reversibility khai báo (`INV-68`), mức rủi ro tối đa chỉ thu hẹp (`INV-69`), seal bằng chứng approval trước khi cấp (`INV-70`), technique chỉ được clear production sau external counsel review đã ghi nhận (`INV-71`) cộng clearance ba mức theo loại target (§6.3), probe gắn tên in-scope (`INV-72`), gate có thứ tự "từ chối rẻ nhất trước" (`INV-73`), kill switch có resume được quản trị (`R-7`). Năng lực tấn công ship thành **gói riêng đã ký**, không có trong bản cài mặc định, mặc định ở chế độ rehearsal; hành động production chỉ chạy qua team server.

### Module F — Runtime Defense & Fleet

- **Fleet agents & rollouts (C17):** enrol một lần rồi mTLS, có thu hồi (`INV-75`); message ký & canonical (`INV-76`); không bao giờ update toàn fleet vô điều kiện, không downgrade, phải có canary (`INV-77`).
- **Runtime detection & incidents (C18):** detection được niêm phong vào chuỗi bằng chứng (`INV-78`); correlation tất định, replay được (`INV-79`); mọi detection cuối cùng đều được correlate, không bị poison-pill chặn (`INV-80`).
- **Governed response (C19):** mỗi action có reversal bắt buộc, argument-vector (`INV-81`); "applied" ≠ "verified" (`INV-82`); halt qua authority riêng, monotonic & replay-safe (`INV-83`).
- **Cloud posture (C20):** chỉ thao tác read-only allowlisted, cấp phép theo từng operation; credential truyền out-of-band cho helper (`INV-84`).

### Module G — Integrations & Delivery Channels

- **Notifications (C21):** event + outbox trong cùng transaction với state change, idempotent theo idempotency key của sự kiện (`INV-85`); báo động custody-break bắt buộc & không-tắt-được (`INV-86`). Kênh: email, chat, signed webhook; template safe subset có localisation; schema event là hợp đồng công khai versioned.
- **Ticketing & document publishing (C22):** mọi remote write qua remote-write journal bền (queued→sending→confirmed|rejected|unknown); unknown giải quyết bằng tìm marker duy nhất (`INV-87`); publish cần review authority & destination canonical HTTPS không credential (`INV-88`).

### Module H — Interfaces

CLI/CI gate (C25) — cùng pipeline & governance như server (`INV-93`), exit code ổn định (`INV-94`); IDE extension; server đội nhóm; web UI. Chi tiết §2.

---

## 4. Kiến trúc

### 4.0 Tổng quan

Corroborant là **một Cargo workspace** gồm nhiều crate thư viện và một số ít binary. Triết lý: **nhân quản trị thuần Rust, nhỏ và được kiểm toán kỹ**, bao quanh bởi **engine có thể thay thế chạy trong sandbox** (WASM component hoặc tiến trình helper out-of-process). Cùng một lõi (`core`) được link vào ba binary: `corro` (local-first), `corro-server` (optional, đội nhóm), `corro-agent` (runtime, trên host được đánh giá). Giữ số binary ≤ 4 (`R-19`).

Nguyên tắc kiến trúc trọng yếu:

- **Type-state permit (`INV-96`).** Gate trả về một giá trị `Permit<Action>` mà *constructor của nó là private trong crate kernel*. Không code nào ngoài gate tạo được nó; do đó một hành động chưa-có-permit **không thể về mặt kiểu** chạm tới runner. Từ chối là `Err(Refusal)` có lý do máy-đọc-được, không phải một giá trị dễ nhầm thành "cho phép".
- **Một abstraction lưu trữ (`R-13`).** Một trait `Store` + `EventLog`; hai impl (SQLite embedded cho local, PostgreSQL cho server) chia **một behavioural contract** được kiểm bằng **cùng một test suite** (xem §4.4, §4.11).
- **Một đường thực thi scan (`R-14`).** Local, IDE, CI, server đều gọi `pipeline::run` giống hệt; không có fallback in-process thứ hai.

```mermaid
flowchart TB
  subgraph bins["Binaries (<= 4)"]
    CLI["corro (local-first)"]
    SRV["corro-server (optional)"]
    AGT["corro-agent (runtime host)"]
  end
  subgraph core["core (thu vien, link vao ca 3 binary)"]
    K["governance kernel"]
    P["scan pipeline (mot duong duy nhat)"]
    ST["Store + EventLog (mot abstraction)"]
    PH["plugin host (WASM + out-of-process)"]
  end
  subgraph engines["Engines (sandboxed, thay the duoc)"]
    E1["SCA / SBOM"]
    E2["advisory sync"]
    E3["reachability"]
    E4["SAST / secret / IaC"]
    E5["dynamic / recon / exploit / emulation"]
    E6["cloud posture"]
  end
  CLI --> core
  SRV --> core
  AGT --> core
  core --> engines
  P --> PH --> engines
  K -. permits .-> P
  ST --- K
```

### 4.1 Lõi local-first & các engine

`core` chứa:

- **`kernel`** — engagement/scope/window/RoE, execution gate, evidence custody, audit, authz (Cedar), acceptable-use, data governance. Đây là nơi duy nhất của `INV-1..INV-13`, `INV-46..INV-52`, `INV-89..INV-92`, `INV-95..INV-105`.
- **`pipeline`** — điều phối scan-run: acquire target (sandboxed, size-bounded) → detect languages → SBOM → vuln match → prioritise → licence → derive findings; ghi provenance (`INV-59`, `INV-60`). Một đường duy nhất (`R-14`).
- **`store`** — trait `Store`/`EventLog` + migrations forward-only.
- **`plugin-host`** — nạp & chạy engine (xem §4.2).
- **`model`** — kiểu domain, canonical encoding (JCS/SHA-256/RFC3339), từ vựng rủi ro duy nhất (`R-2`).

Engine **không** gọi trực tiếp store hay network; chúng nhận input đã acquire và trả kết quả typed, mọi hiệu ứng ngoài đi qua kernel. Nhờ đó thêm engine **không chạm governance core** (NFR Extensibility).

Trong **local single-user mode**: toàn bộ mô hình boundary được **giữ nguyên nhưng gộp về đúng một boundary** (không phải một mô hình đơn-người-dùng đơn giản hóa) — xem quyết định câu hỏi mở #5 (§11). Kernel, gate, scope/window, kill switch chạy **in-process** y như trên server (`INV-93`).

### 4.2 Mô hình plugin & extension

Hai cơ chế, chọn theo nhu cầu, cùng một contract versioned:

1. **WASM component (ưu tiên cho analyzer thuần-tính-toán).** Dùng **Wasmtime** + **WebAssembly Component Model** với interface mô tả bằng **WIT** (`wit-bindgen`). Analyzer (ví dụ parser manifest, rule SAST, rule reachability) biên dịch sang `wasm32-wasip2`, chạy trong Wasmtime với **fuel/epoch** giới hạn CPU, giới hạn bộ nhớ, và **không có khả năng mạng/FS trừ khi được cấp qua host import tường minh**. Đây là sandbox mặc định vì nó portable (chạy giống nhau trên Linux/macOS/Windows), deterministic, và không cần đặc quyền OS.
2. **Out-of-process helper (cho công cụ cần syscall thật / mạng / tiến trình con).** Dynamic scan, recon, exploit, cloud helper chạy như **tiến trình riêng, argument-vector, không shell** (`INV-11`), trong **OS sandbox** (Landlock + seccomp trên Linux; job object + restricted token trên Windows; sandbox profile trên macOS), với resource limit và egress kiểm soát. Giao tiếp qua một **protocol bounded, well-defined** trên stdio (length-prefixed frames, canonical JSON). Credential truyền **out-of-band** (fd kế thừa/pipe), không qua argv/env (`INV-84`).

Nếu sandbox/limit **không dựng được**, hành động bị **từ chối** (`INV-12`, `INV-13`) — không có đường chạy "trần".

```mermaid
flowchart LR
  subgraph host["plugin host (trong core)"]
    REG["registry: contract versioned, noi dung KY + versioned"]
    WH["Wasmtime runtime (fuel/epoch, mem limit)"]
    OH["out-of-process supervisor"]
  end
  subgraph wasm["WASM components (wasm32-wasip2)"]
    A1["parser / rule SAST / reachability"]
  end
  subgraph oop["Helpers (tien trinh rieng)"]
    B1["dynamic / recon / exploit / cloud"]
  end
  REG --> WH --> A1
  REG --> OH --> B1
  OH -. "Landlock+seccomp / job object / sandbox profile" .-> B1
  OH -. "egress permit ky, ngan han, chinh xac" .-> B1
```

Nội dung detection/rule được **ký và versioned**; registry từ chối content không ký hoặc sai version. Thêm provider (SBOM producer, detection source, tracker, notification channel, advisory feed, analysis helper) chỉ là đăng ký sau một contract ổn định.

Các helper và component tấn công (recon, dynamic, exploit, emulation) nằm trong **một gói riêng đã ký**, không có trong bản cài mặc định. Plugin host chỉ nạp gói khi chữ ký và version hợp lệ; thiếu gói ⇒ lệnh `offensive` trả `Refusal{offensive-package-not-installed}`. Gói chỉ thêm helper và component, không thêm binary chính, nên ngân sách binary (`R-19`) giữ nguyên (§6.3).

### 4.3 Governance kernel (một gate có thứ tự)

Ba chokepoint có thứ tự, **một từ vựng quản trị duy nhất** (`R-1`): execution gate (`INV-9`), offensive gate (`INV-73`, §6), authz decision (`INV-89`). Tất cả trả về type-state permit hoặc `Refusal` có lý do ổn định.

**Execution gate (`INV-9`)** — thứ tự cố định, dừng ở từ chối đầu tiên:

```mermaid
flowchart TB
  REQ["Action{engagement, target, args}"] --> L{"1. lifecycle: draft|active?"}
  L -- khong --> RF["Refusal{reason ổn định}"]
  L -- co --> W{"2. window (+skew 1 rule, §11)"}
  W -- ngoai --> RF
  W -- trong --> SC{"3. scope: deny thang allow (INV-2)"}
  SC -- deny/khong-match --> RF
  SC -- allow --> RE{"4. RoE: tool family -> blackout"}
  RE -- cam --> RF
  RE -- cho phep --> SB{"5. dung sandbox+limit (INV-12/13)"}
  SB -- that bai --> RF
  SB -- ok --> AU{"6. ghi audit cho ALLOW (INV-10)"}
  AU -- fail --> RF2["Authorisation FAILS (INV-10)"]
  AU -- commit --> ADM["Permit<Action> (type khong the tu khoi tao)"]
  ADM --> RUN["sandboxed runner giu lease"]
```

Ghi chú `INV-10`: khi **allow**, bản ghi audit phải commit, nếu không thì authorisation **thất bại** (không chạy). Khi **deny**, trả từ chối bất kể audit ghi được hay không (deny audit best-effort). Artifact-backed scan bỏ bước scope nhưng giữ mọi bước khác; URL target audit với path param redacted.

**AI-claim verification** (`INV-42`, `INV-43`, `INV-101`) cũng do kernel chủ trì: claim (tập đóng typed — `INV-45`) ở trạng thái `proposed`; chuyển `confirmed` chỉ qua verdict đã seal từ verifier **khác biệt** đạt confidence bar, hoặc (kind ungated) chấp nhận tường minh bởi con người. Proposer ≠ verifier được cưỡng chế ở tầng kernel bằng so khớp identity, không phải quy ước.

**Evidence chain & sealing (`INV-46..INV-50`).** Mỗi engagement có chuỗi hash append-only một-successor. Writer đồng thời re-read head và re-chain (optimistic); head read lỗi ⇒ seal fail, không fork. Verify khi đọc/report; chuỗi gãy ⇒ đánh dấu not-intact + append tamper record + **bắn báo động không-tắt-được** (`INV-47`, `INV-86`) + report **từ chối chạy** (`INV-54`). Chỉ chuỗi nguyên vẹn mới được ký & neo RFC 3161 (`INV-49`). Verify **tăng tiến, có checkpoint** (`R-11`): neo head được anchor ngoài phải còn trong chuỗi (phát hiện cắt đuôi — `INV-48`) mà không cần băm lại toàn chuỗi mỗi lần đọc.

### 4.4 Data model & storage

**Một abstraction (`R-13`):** trait `Store` (CRUD aggregate, optimistic concurrency theo version) + `EventLog` (append-only, hash-chain theo boundary) + `WorkQueue`. Hai impl:

- **Local:** **SQLite** (qua `sqlx`), file đơn, không server, WAL mode. Boundary gộp về một.
- **Server:** **PostgreSQL** (qua `sqlx`), multi-tenant với **Row-Level Security (RLS)** cưỡng chế ở tầng datastore (`INV-95`).

Cả hai chia **một behavioural contract** kiểm bằng **cùng test suite** (conformance tests chạy trên cả hai backend — `R-13`). Migration **forward-only, không sửa** (NFR Operability); công cụ backfill một-lần bị gỡ sau khi dùng (`R-20`).

Mỗi hàng mang `boundary_id`; mọi query bị RLS lọc theo `app.boundary_id` set per-request. Boundary chưa set/empty ⇒ **đọc không ra gì** (deny — `INV-95`). Thao tác cross-boundary là tường minh, mỗi lần một boundary.

```mermaid
erDiagram
  BOUNDARY ||--o{ ENGAGEMENT : contains
  BOUNDARY ||--o{ PROJECT : contains
  BOUNDARY ||--o{ AUDIT_LINK : "hash-chain rieng"
  ENGAGEMENT ||--o{ SCAN_RUN : has
  ENGAGEMENT ||--o{ EVIDENCE_LINK : "hash-chain 1-successor"
  ENGAGEMENT ||--o{ FINDING : has
  SCAN_RUN ||--o{ PRODUCER_MANIFEST : "sealed, hashed"
  FINDING ||--o{ RETEST : "append-only"
  FINDING ||--o{ CLAIM : "proposed->confirmed"
  CLAIM ||--|| VERDICT : "sealed, verifier != proposer"
  ENGAGEMENT ||--o{ OFFENSIVE_OP : governed
  OFFENSIVE_OP ||--o{ APPROVAL : "human-only, single-use"
  PROJECT ||--o{ ANALYSIS_SNAPSHOT : immutable
  FINDING ||--o{ SLA_STATE : deterministic
  ENGAGEMENT ||--o{ REMOTE_WRITE_JOURNAL : "durable state machine"
```

Kiểu domain dùng **từ vựng rủi ro duy nhất** (`R-2`): một thang severity/risk/criticality ánh xạ nhất quán cho finding/SLA/asset/incident. Finding có **danh tính ổn định** theo (engagement, dedup key) (`INV-16`, `INV-37`), cập nhật tại chỗ khi re-scan.

**Secret & giá trị target riêng tư** không bao giờ lưu dạng rõ: secret chỉ giữ fingerprint và vị trí (file, dòng, commit) (`INV-31`); target riêng tư bị redact trong audit/evidence (`INV-70`); secret trong vault với placeholder substitution + shared redactor (NFR Security).

**Retention (đã chốt 2026-12-30; bảng mặc định ở §11 #12).** Mỗi hàng và mỗi artifact mang một `retention_class` typed, gán lúc ghi, không suy ra lúc purge. Thực thi nằm ở `kernel::data_governance` (Module A), vì chỉ kernel vừa biết legal hold vừa ghi được audit trong cùng transaction:

- **Mức sàn = giá trị mặc định.** Config validator chấp nhận mọi giá trị dài hơn mặc định. Giá trị ngắn hơn chỉ hợp lệ khi có một **retention policy tường minh** (policy-as-code, ký, có lý do, do một Administrator con người phê duyệt). Thiếu policy ⇒ lỗi cấu hình **fatal** lúc khởi động (`corro` trả exit code `2`, `corro-server` từ chối readiness), log ở mức error. Khi policy rút ngắn được nạp lần đầu hoặc thay đổi, kernel ghi **một audit entry** (actor, class, giá trị cũ/mới, policy hash); audit ghi lỗi ⇒ policy không có hiệu lực (fail-closed, cùng logic `INV-10`).
- **Purge là job idempotent** trong `WorkQueue` (danh tính tất định theo (class, đối tượng, ngày hết hạn)), mỗi lần purge ghi audit. Legal hold chặn purge; hold-checker lỗi ⇒ không xóa, job retry, log warning (`INV-92`).
- **Chuỗi append-only không bị sửa giữa chừng.** Chuỗi bằng chứng hết hạn ở mức **cả chuỗi của một engagement** (để lại tombstone trong audit chain của boundary, ghi head hash cuối). Audit chain hết hạn theo **đoạn đầu**: kernel ký một checkpoint tại điểm cắt (cơ chế checkpoint của `R-11`), nên phần còn lại vẫn verify được và cắt đuôi vẫn bị phát hiện (`INV-48`).
- **Purge nội dung, giữ hash.** Với dữ liệu thu được khi tấn công và với raw output, purge xóa nội dung nhưng giữ content hash trong link đã seal. Report hiển thị exhibit đã purge là "nội dung đã xóa theo retention, hash còn lại" thay vì làm gãy chuỗi.

### 4.5 Sync local ↔ server

**Quyết định: signed event log (không CRDT) cho dữ liệu mang-thẩm-quyền.** Mỗi boundary có event log append-only, mỗi event là domain fact được **ký** (ed25519) và **hash-chain** (gắn với audit — `INV-51`). Sync là **đẩy event đã ký** lên server; server **verify chữ ký + chuỗi**, áp **idempotent** theo deterministic id/idempotency key (`INV-105`), map vào một boundary.

Vì sao **không CRDT cho dữ liệu thẩm quyền:** governance cần **một thứ tự tất định duy nhất** và provenance chứng minh được; merge kiểu CRDT có thể âm thầm sắp xếp lại/hợp nhất các *fact mang thẩm quyền* (approval, verdict, sign-off) — phá `INV-99`/`INV-9`. Thay vào đó:

- **Dữ liệu thẩm quyền** (engagement state, approval, verdict, sign-off, SLA): single-writer theo aggregate + **optimistic concurrency** theo version (`INV-37`, `INV-58`). Xung đột ⇒ phát hiện tường minh, buộc re-read, không auto-merge.
- **Chú thích cộng tác** (comment, assignment): là **append log cộng dồn** (naturally conflict-free), không cần CRDT; mention commit nguyên tử với notification (`INV-41`).
- **Import chuỗi bằng chứng:** chỉ nhận vào engagement **chưa có chuỗi** (`INV-10`/C10); re-verify trước khi nhận; đọc chỉ scope tới link seal trên instance này.

```mermaid
sequenceDiagram
  participant L as "corro (local)"
  participant S as "corro-server"
  participant DB as "Postgres (RLS)"
  L->>L: seal events (ed25519 + hash-chain)
  L->>S: push signed event log (idempotent, idempotency key)
  S->>S: verify chu ky + chuoi + lifecycle
  alt chuoi/ky hop le
    S->>DB: apply vao boundary moi (set app.boundary_id)
    S-->>L: ack {applied, head hash}
  else gay / sai ky / conflict version
    S-->>L: reject {reason on dinh}; khong fork, khong auto-merge
  end
```

### 4.6 Di trú local → server

Khi đội nhóm bắt đầu dùng server: `corro push --server <url>` xuất signed event log + sealed chains của boundary-đơn local; server import vào **một boundary mới** (chuỗi rỗng, `INV-10`), re-verify toàn bộ. Không có "nâng cấp tại chỗ" làm nhòe ranh giới; đây là một import tường minh (quyết định câu hỏi mở #5).

### 4.7 Thực thi job & idempotency

Một **durable job queue** trong store. Trên Postgres dùng `SELECT ... FOR UPDATE` bỏ qua hàng đang bị khóa cho claim song song; trên SQLite một scheduler đơn-tiến-trình. Mọi async/distributed work **idempotent** (`INV-105`):

- **Danh tính job tất định** + **idempotency key** ⇒ redelivery không nhân đôi.
- **Lease + fencing token**: ghi kết-thúc (terminal) chỉ chấp nhận nếu fencing token ≥ token hiện tại (chống "worker zombie" ghi đè).
- **Remote-write journal** (`INV-87`): queued→sending→confirmed|rejected|unknown; unknown giải bằng tìm marker duy nhất.
- **Fair scheduling (`R-9`):** claim **công bằng giữa các boundary** bằng weighted round-robin / lottery theo boundary; thứ tự claim không phụ thuộc định danh boundary. Không boundary nào bỏ đói boundary khác.
- **Leader election cho vòng lặp nền** (scheduler sync, reconciliation): **leader có fencing token** qua Postgres advisory lock + epoch tăng dần (an toàn khi rolling upgrade — NFR Scalability). Không cần thuật toán consensus ngoài.

Production/server ở **enqueue-only posture** (`INV-9` governance): tier tiếp nhận chỉ enqueue, **không bao giờ tự dựng runner công cụ không tin cậy**; worker tier dựng runner trong sandbox.

```mermaid
stateDiagram-v2
  [*] --> queued
  queued --> sending: claim (lease + fencing token)
  sending --> confirmed: terminal write (fencing >= current)
  sending --> rejected: error (retry giu cadence)
  sending --> unknown: ambiguous / lease het han
  unknown --> queued: tim marker = 0 match
  unknown --> confirmed: tim marker = 1 match
  unknown --> unknown: nhieu match (giu unknown)
  rejected --> queued: retry idempotent
```

### 4.8 Sandbox cho analyzer & hành động tấn công

- **Analyzer thuần-tính-toán:** WASM (Wasmtime) — isolation mặc định, portable, deterministic (§4.2).
- **Helper cần OS:** tiến trình riêng với:
  - **Linux:** Landlock (giới hạn FS) + seccomp (lọc syscall, `seccompiler`) + cgroup/rlimit (CPU/mem/thời gian) + network namespace.
  - **Windows:** job object (resource limit) + restricted token + AppContainer-style isolation.
  - **macOS:** sandbox profile + rlimit.
- **Egress mạng:** mặc định **từ chối**; chỉ mở bằng **permit ký, ngắn hạn, chính xác** do một component đặc quyền riêng áp; target được resolve và permit **re-authorise ngay trước khi dùng** (chống rebinding/SSRF — gắn `INV-3`). Nếu không dựng được limit ⇒ worker **không claim/không chạy** job (`INV-13`).

Tất cả tổng hợp lại: **không có đường thực thi công cụ nào bỏ qua sandbox** (`INV-12`).

### 4.9 Multi-tenancy & authorization trên server

- **Cô lập tầng datastore (`INV-95`):** RLS Postgres + `boundary_id` mọi hàng + session var per-request. Unbound/empty ⇒ deny. Điều này sống sót qua bug tầng ứng dụng.
- **Least-privilege DB roles (NFR Security):** role riêng cho *owning schema (migrator)*, *serving traffic (app)*, và *advancing response halt (halt-advancer)*. Từ chối role datastore quá quyền khi khởi động (fail-closed startup).
- **Authz decision (`INV-89`)** bằng **Cedar**: một hàm có thứ tự, mỗi bước chỉ **bỏ bớt** quyền: authenticated → known credential kind → bootstrap chỉ nếu là Deployment Operator → SSO thỏa mãn → membership nếu cần → recovery-credential giới hạn allowlist đóng → platform-only cần bootstrap → cuối cùng role có permission. Credential lưu hash, xoay = thu hồi (`INV-90`); federation chỉ nhận trên khớp issuer+subject chính xác do admin liên kết, claim provider không tạo user/gán role.
- **Request path phi-canonical bị từ chối trước khi authenticate**; tham chiếu engagement sai/thiếu boundary trả not-found trước khi chạm child resource (C23 governance).

```mermaid
flowchart TB
  R["request"] --> C1{"canonical path?"}
  C1 -- khong --> D["reject (truoc auth)"]
  C1 -- co --> A["set app.boundary_id"]
  A --> CEDAR["Cedar authz (INV-89, co thu tu)"]
  CEDAR -- deny --> D2["Refusal on dinh"]
  CEDAR -- allow --> RLS["Postgres RLS loc theo boundary_id"]
  RLS --> H["handler (chi thay du lieu trong boundary)"]
```

### 4.10 APIs

- **Local:** CLI + local socket cho IDE (JSON canonical).
- **Server:** HTTP/JSON (axum) cho web UI & integration; **event schema là hợp đồng công khai versioned** (`INV-85` notifications, C21). Tích hợp ra ngoài qua adapter theo category (xem §7 "Integration targets").
- **Agent↔server:** gRPC trên **mTLS** (`tonic` + `rustls`); message **ký & canonical** (`INV-76`); agent enrol một-lần rồi dùng client cert (`INV-75`); version floor từ chối agent cũ.
- **AI assistant:** **MCP** (Model Context Protocol) phiên bản hiện hành, **executor-free** (chỉ expose resource/propose, không execute hành động hướng người), ghim vào đúng một engagement (`R-17`).

### 4.11 UI

- **CLI** (clap) — bề mặt chính local-first.
- **IDE extension** — SARIF diagnostics qua local socket.
- **Web UI** — SPA đọc HTTP/JSON từ server; render **chỉ từ dữ liệu đã lưu** (`INV-53`); dashboard theo boundary, hàng đợi review/approval, trình xem bằng chứng, soạn engagement/RoE, trạng thái fleet/sync/campaign. Report render phía server qua templating an toàn (không gọi AI model — `INV-53`).

### 4.12 Observability

- **Tracing có cấu trúc** (`tracing` + `tracing-subscriber`), export **OpenTelemetry/OTLP** (`opentelemetry`). Log đi qua **shared redactor** — secret & target riêng tư không bao giờ vào log (`INV-31`, `INV-70`).
- **Metrics** (OTLP/Prometheus): độ sâu hàng đợi, fairness per-boundary, tỉ lệ seal/verify, độ trễ gate, sync lag, rollout canary health.
- **Audit tách biệt khỏi log vận hành:** audit là append-only hash-chain theo boundary (`INV-51`), không phải log tiện ích. Log vận hành có thể mất mà không phá provability; retention mặc định của log vận hành là **30 ngày** (§11 #12).
- **Readiness signal** báo trạng thái schema + backfill (NFR Operability).

### 4.13 Supply-chain security của chính sản phẩm

- **Reproducible builds**; pin toolchain; `Cargo.lock` cố định.
- **SBOM của chính sản phẩm:** sinh CycloneDX bằng `cargo-cyclonedx`; **nhúng SBOM vào binary** bằng `cargo-auditable` để audit về sau.
- **Chính sách phụ thuộc:** `cargo-deny` (licence/advisory/ban) + `cargo-vet` (audit nguồn gốc crate) trong CI.
- **Signed releases + provenance:** ký artifact bằng **Sigstore/cosign** (`sigstore-rs`), phát hành **in-toto attestation** + **SLSA provenance** từ pipeline build; **neo RFC 3161** cho artifact phát hành.
- **Signed detection/rule content** (`INV-77` self-update: verify signed release; key rotation ship khóa mới trong release ký bằng khóa cũ).
- **Security disclosure** & SBOM/VEX công khai cho mỗi release (xem §8).

---

## 5. Ma trận truy vết (tóm tắt)

Mỗi `INV-*` và `R-*` được ánh xạ tới thành phần/cơ chế cưỡng chế và loại kiểm thử chứng minh nó. Bảng đầy đủ nằm ở phụ lục: **[proposal-appendix-traceability.md](./proposal-appendix-traceability.md)**. Dưới đây là tóm lược theo cụm:

| Cụm bất biến | Thành phần cưỡng chế | Loại test chứng minh |
| --- | --- | --- |
| `INV-1`, `INV-43`, `INV-67` (tách biệt nhiệm vụ, verifier≠proposer, dual-human) | kernel authz + offensive approvals | unit (so khớp identity) + property (không tồn tại đường self-confirm) |
| `INV-2`, `INV-3`, `INV-9`, `INV-73`, `INV-89`, `INV-96` (gate có thứ tự, deny-wins, type-state) | governance kernel (execution/offensive/authz gates) | unit (bảng thứ tự) + property (fuzz scope) + type-level (permit không khởi tạo được) |
| `INV-4`..`INV-8` (engagement lifecycle, re-test, window, RoE, offensive opt-in) | `kernel::engagement` | unit + state-machine property test |
| `INV-10`..`INV-13` (audit-on-allow, no-shell, fail-closed sandbox) | gate + sandbox + runner | integration (sandbox thật) + fault-injection |
| `INV-14`..`INV-29` (SCA/advisory/reachability + coverage disclosure) | Module B engines | unit golden-file + property (union/retraction) + coverage-disclosure tests |
| `INV-30`..`INV-36` (code assurance, secret redaction) | Module C engines | unit (deterministic rules) + redaction tests |
| `INV-37`..`INV-45` (findings, triage graph, AI propose/verify) | Module D + kernel | state-machine test + gate-parity test (`R-4`) |
| `INV-46`..`INV-50` (evidence chain, seal, anchor) | `kernel::evidence` | property (chain-intact) + tamper-injection + checkpoint test (`R-11`) |
| `INV-51`..`INV-52` (audit chain per-boundary) | `kernel::audit` | concurrency test (không nút cổ chai — `R-10`) |
| `INV-53`..`INV-64` (report/campaign/provenance/SLA) | Module D | deterministic-render test + snapshot-immutability + SLA golden tests |
| `INV-65`..`INV-73` (offensive governance) | Module E + kernel (gồm bước clearance ba mức, production chỉ qua team server) | unit (risk class cơ học) + approval property + ordered-gate test + clearance-level test |
| `INV-75`..`INV-84` (fleet/detection/response/cloud) | Module F | signed-message test + replay test + reversal/verify test |
| `INV-85`..`INV-88` (notifications, remote-write journal) | Module G | transactional-outbox test + idempotency/duplicate test |
| `INV-89`..`INV-92` (identity/authz/data-governance) | Module A | Cedar policy test + legal-hold fail-closed test |
| `INV-93`..`INV-94` (local=server pipeline, exit codes) | `pipeline` + `corro` | parity test (cùng input → cùng output) + exit-code contract test |
| `INV-95`..`INV-105` (cross-cutting) | toàn hệ | multi-tenant isolation test (RLS) + determinism test + idempotency test |
| `R-1`..`R-20` | kiến trúc & quy ước | kiểm bằng test tương ứng + lint kiến trúc (số binary/route/migration) |

---

## 6. Thiết kế nhóm tấn công (Offensive)

Nhóm tấn công là phần rủi ro-pháp-lý cao nhất; thiết kế của nó nghiêng tối đa về an toàn và provability. Năng lực đầy đủ (recon, dynamic scan, exploitation chain, adversary emulation) được giữ, dưới governance dưới đây.

### 6.1 Luồng cấp phép (ordered, cheapest-refusal-first — `INV-73`)

```mermaid
flowchart TB
  P["propose technique + exact target"] --> R1{"1. trong technique allowlist? (INV-65)"}
  R1 -- khong --> X["Refusal (audit + reason)"]
  R1 -- co --> R2{"2. prohibited class? (INV-66)"}
  R2 -- prohibited --> X
  R2 -- khong --> R3{"3. target khong rong & la ten in-scope (INV-72)"}
  R3 -- bare IP / rong --> X
  R3 -- ok --> R4{"4. offensive RoE day du? (INV-8)"}
  R4 -- thieu --> X
  R4 -- du --> R5{"5. window (1 rule, khong skew rieng tru khi §11 noi) (INV-6)"}
  R5 -- ngoai --> X
  R5 -- trong --> R6{"6. risk cap cho phep? chi thu hep (INV-69)"}
  R6 -- vuot/khong set --> X
  R6 -- ok --> RC{"7. clearance theo asset class du? (§6.3, INV-71)"}
  RC -- thieu --> X
  RC -- "production o local mode" --> PR["dung o 'proposed' (chi team server cap duoc)"]
  RC -- du --> R7{"8. approvals du theo risk? (INV-67)"}
  R7 -- thieu --> X
  R7 -- du --> R8{"9. seal approval evidence TRUOC khi cap (INV-70)"}
  R8 -- seal fail --> X
  R8 -- sealed --> R9["10. audit -> GRANT (Permit)"]
```

Approval **bind vào đúng một technique + một target chính xác**, human-only, khử trùng lặp theo normalised identity, **single-use** (`INV-67`). Low = tự động; medium = 1 approval; high = **hai con người khác biệt**. Risk class suy ra **cơ học** từ disruption & reversibility; class mềm hơn trục của nó là **không hợp lệ** (`INV-66`). Prohibited đặt cố ý, **không có đường approval** (`INV-66`).

Bước 7 kiểm **mức clearance** của target (§6.3). Bước này nằm trước approvals vì nó chỉ đọc các bản ghi đã seal của engagement, rẻ hơn việc gom approval. Ở local mode, mọi hành động trên target production dừng ở trạng thái `proposed` với lý do ổn định `production-requires-team-server`; bản proposal được lưu và có thể đẩy lên server bằng `corro push`. Đây là cưỡng chế trong kernel theo deployment mode typed (local mode không có nguồn quorum hai người), không phải quy ước giao diện.

### 6.2 Mô hình an toàn

- **Reversibility khai báo (`INV-68`):** kỹ thuật làm-đổi-trạng-thái phải khai cleanup steps + verification; read-only thì không khai gì. Cleanup chạy các bước state-changing đã thực thi theo **thứ tự ngược**.
- **Probe an toàn (`INV-72`):** verifier probe gắn tên in-scope, không nhận bare IP (từ chối ở proposal); chỉ probe origin được cấp phép.
- **Không rò rỉ (`INV-70`):** sealed evidence & audit **không giữ giá trị target riêng tư**. Dữ liệu thu được khi tấn công (response, screenshot có thể chứa dữ liệu cá nhân hoặc secret) mang `retention_class = offensive-capture`: giữ **90 ngày sau khi engagement đóng** (chuyển sang `completed`), sau đó nội dung bị purge và chỉ hash còn lại trong chuỗi (§4.4, §11 #12).
- **Dynamic (web) scan:** active scan là lớp approval **xâm nhập nhất**, bind vào **hashed configuration**, single-use, **bị từ chối trong production composition**; helper hỏi parent cấp phép **từng request** qua kênh riêng, chỉ probe origin nơi crawl bắt đầu; mỗi proof được redact rồi seal riêng; verifier **tái dẫn xuất mỗi predicate từ bản ghi đã seal** thay vì replay request. Policy evidence ghi nhận bất định (contradictory/invalid/cannot-be-evaluated) thay vì gộp thành "supported".
- **Exploitation chain lifecycle:** `planned → running → awaiting-verification → (next|succeeded)`, cộng `failed/halted/restored`. Bước không bằng chứng ⇒ **fail** chain. Tiến bước cần verifier **khác biệt** đạt bar.

### 6.3 Lab & simulation mode (mặc định)

**Mặc định: target-free rehearsal (diễn tập không chạm host thật).** Chain chạy như rehearsal trừ khi được nâng rõ ràng. Mọi thực thi mô phỏng/rehearsal **gán nhãn rõ là mô phỏng**, **không bao giờ** trình bày như năng lực thật (`R-18`). Điều này cho phép phát triển/huấn luyện/diễn tập an toàn.

**Production readiness (`INV-71`).** Một technique chỉ được clear production sau **external legal counsel review đã ghi nhận** (sealed). Review này làm **một lần cho mỗi version của technique** ở cấp catalogue, không làm lại cho từng engagement. Technique chưa có review chỉ chạy được ở mức 1 (lab/rehearsal).

**Phân phối (đã chốt 2026-12-30).** Năng lực tấn công ship thành **một gói riêng đã ký**, không nằm trong bản cài mặc định. Sau khi cài, gói vẫn **mặc định ở chế độ rehearsal**; chạy thật cần engagement khai tường minh và đạt đúng mức clearance dưới đây. Hành động trên target production (mức 2 và 3) **chỉ chạy qua team server**, vì phê duyệt kép cần một con người thứ hai có identity riêng trên server. Ở local, các hành động này chỉ đạt trạng thái `proposed` (§6.1, bước 7).

**Ba mức clearance (đã chốt 2026-12-30).** Mỗi tài sản in-scope trong engagement policy khai một `asset_class` typed và được ký cùng RoE. Kernel suy ra mức clearance từ class; tài sản chưa phân loại được coi là mức 3 (fail-closed), và mọi target cloud-hosted là mức 3 kể cả khi tổ chức sở hữu tài khoản. Deployment không thể hạ mức.

| Mức | Target | Điều kiện trước khi cấp permit |
| --- | --- | --- |
| 1 | Lab hoặc rehearsal trên target của chính mình (`asset_class = lab`) | Không cần phê duyệt clearance. Rehearsal không chạm target nên không cần approval nào. Khi chạy thật trên lab, approval theo risk của `INV-67` vẫn áp dụng cho kỹ thuật medium/high vì đó là bất biến cốt lõi. |
| 2 | Tài sản production của tổ chức (`asset_class = owned-production`) | (a) RoE đã ký, có scope và time window; (b) phê duyệt bởi **hai con người khác biệt**, một trong hai là **asset owner** khai trong engagement; machine actor không bao giờ đếm (`INV-1`); (c) **dry run bắt buộc**: một rehearsal của đúng plan (cùng plan hash) đã hoàn tất và được seal trong engagement này; đổi plan ⇒ cần dry run mới; (d) **kill switch** đã arm cho engagement, health check của halt authority thành công không quá 5 phút trước khi cấp; (e) **thông báo cho đội vận hành an ninh (SOC) hoặc on-call** qua outbox của Module G, đã xác nhận giao trước permit đầu tiên. |
| 3 | Target của bên thứ ba hoặc cloud-hosted (`asset_class = third-party-or-cloud`) | Toàn bộ mức 2, cộng: (f) **văn bản cho phép của chủ sở hữu target**, lưu dạng tài liệu sealed (hash) kèm trường có cấu trúc (người cho phép, tổ chức, scope, window); gate kiểm scope của văn bản bao trùm các tài sản và window của văn bản bao trùm window engagement; (g) **legal sign-off** là một bản thể hiện của **mẫu pháp lý mà tổ chức phê duyệt một lần** (template có version, sealed, được counsel duyệt một lần), do một con người có permission `offensive.legal_signoff` (Cedar) ký. Nhờ mẫu này, không cần counsel cho từng engagement. |

Bản ghi clearance (RoE ký, hai approval, kết quả dry run, văn bản cho phép, legal sign-off) đều được seal vào chuỗi bằng chứng của engagement trước khi gate đọc chúng (`INV-70`). Clearance approval khác approval theo risk của `INV-67`: clearance bind vào (engagement, RoE hash, tập tài sản), còn approval theo risk vẫn bind vào một technique + một target, single-use.

Lỗi và lý do trả về (tất cả đều phục hồi được bằng cách bổ sung bản ghi, trả `Refusal` có lý do ổn định, ghi audit theo `INV-10`, log mức info): `clearance-roe-missing`, `clearance-approvals-insufficient`, `clearance-asset-owner-missing`, `clearance-dry-run-missing`, `kill-switch-unhealthy`, `soc-channel-missing`, `soc-notification-pending`, `target-owner-authorisation-missing` hoặc `-not-covering`, `legal-signoff-missing`, `legal-template-revoked`, `production-requires-team-server`. Mẫu pháp lý bị thu hồi ⇒ mọi sign-off dựa trên nó mất hiệu lực cho permit mới; permit đã cấp vẫn chịu kill switch.

### 6.4 Kill switch & reversal (`R-7`)

- **Kill switch** halt offensive work, agent run, và response action trong **deadline ngắn, có biên**, báo partial failure **trung thực**.
- **Governed resume (`R-7`, `INV-83`):** **ai**: Reviewer hoặc Administrator (con người); **bằng chứng**: một resume authorization đã ký tham chiếu halt event id + lý do + xác nhận window/RoE còn hiệu lực; **monotonic & replay-safe**: resume keyed theo (halt-id, resume-epoch) với epoch tăng dần qua một **authority riêng và fence** (`INV-83`) — redeliver cùng resume không chạy hai lần; resume cũ (epoch thấp) bị từ chối. Gỡ halt không bao giờ cần redeploy (`R-7`).
- **Response reversal (`INV-81`, `INV-82`):** mỗi action (cô lập mạng một host/đưa file vào quarantine/kết thúc process) có reversal typed bắt buộc + blast radius/reversibility khớp catalogue bất biến; "applied" ≠ "verified" — verified-succeeded chỉ đạt sau verify độc lập; outcome mơ hồ ⇒ rollback hoặc manual-intervention; mọi lần thử journaled với idempotency key.

---

## 7. Lựa chọn công nghệ

Tất cả là crate Rust mã nguồn mở hoặc chuẩn mở. Cột giấy phép ghi tính tương thích với giấy phép sản phẩm đã chốt (**Apache-2.0** cho lõi và server, §7.4).

### 7.1 Nền tảng & runtime

| Thành phần | Crate / chuẩn | Lý do | Giấy phép & tương thích |
| --- | --- | --- | --- |
| Async runtime | `tokio` | Chuẩn de-facto; scheduler, I/O, timer cho server/agent | MIT — tương thích |
| CLI | `clap` (derive) | Bề mặt typed, subcommand, profile (`R-12`) | MIT OR Apache-2.0 — tương thích |
| HTTP server | `axum` | Trên `tokio`/`hyper`/`tower`, typed extractor | MIT — tương thích |
| gRPC (agent) | `tonic` | gRPC trên `rustls`, hợp mTLS fleet | MIT — tương thích |
| TLS/mTLS | `rustls` (+ `aws-lc-rs` hoặc `ring`) | TLS thuần Rust, hiện đại; mTLS agent (`INV-75`) | Apache-2.0/ISC/MIT — tương thích (ring: giấy phép riêng kiểu ISC/permissive, dùng làm dependency OK) |
| Serialization | `serde` + `serde_json` | Nền tảng; typed decode cho closed claim set (`INV-45`) | MIT OR Apache-2.0 — tương thích |

### 7.2 Governance, crypto, canonical

| Thành phần | Crate / chuẩn | Lý do | Giấy phép & tương thích |
| --- | --- | --- | --- |
| Authz policy | `cedar-policy` | Ngôn ngữ policy có phân tích được, hợp quyết định có thứ tự (`INV-89`) | Apache-2.0 — tương thích |
| Chữ ký | `ed25519-dalek` | Ký event/message/approval (`INV-70`, `INV-76`) | BSD-3-Clause — tương thích |
| Hash (chain/anchor) | `sha2` (SHA-256) | Chuẩn, kiểm toán bên thứ ba, FIPS-friendly cho evidence/audit chain (`INV-46`, `INV-51`) | MIT OR Apache-2.0 — tương thích |
| Hash (content-addr) | `blake3` | Nhanh cho content-addressing artifact lớn (`INV-50`) | Apache-2.0 OR CC0 — tương thích |
| Canonical JSON | **RFC 8785 (JCS)** — canonicaliser **do sản phẩm sở hữu** | Mã hóa portable, tất định; **không** thừa kế map-ordering của runtime (`R-16`, `INV-99`) | chuẩn mở — tương thích |
| Timestamp | **RFC 3339** (UTC, số chữ số phân giây cố định) | Thời gian portable tất định (`INV-99`) | chuẩn mở |
| Duration | **ISO 8601 duration** | Định dạng duration portable (`R-16`) | chuẩn mở |
| Trusted timestamp | **RFC 3161** TSA | Neo head chuỗi bằng chứng (`INV-49`) | chuẩn mở |

Quyết định hashing: **SHA-256** cho evidence/audit chain & anchoring (dễ cho bên thứ ba tái kiểm, phổ cập); **BLAKE3** cho content-addressing nội bộ (tốc độ). Khung băm **length-prefixed + domain-separated**, do sản phẩm sở hữu (`R-16`).

### 7.3 Sandbox, plugin, lưu trữ, định dạng

| Thành phần | Crate / chuẩn | Lý do | Giấy phép & tương thích |
| --- | --- | --- | --- |
| WASM runtime | `wasmtime` + Component Model | Sandbox portable mặc định cho analyzer (fuel/epoch, mem limit) (`INV-12`) | Apache-2.0 WITH LLVM-exception — tương thích |
| WASM bindings | `wit-bindgen` | Contract WIT versioned cho plugin | Apache-2.0 WITH LLVM-exception — tương thích |
| Syscall filter (Linux) | `seccompiler` | Lọc syscall cho helper out-of-process (`INV-12`) | Apache-2.0 — tương thích |
| FS sandbox (Linux) | `landlock` | Giới hạn FS không cần root | Apache-2.0 OR MIT — tương thích |
| Capability FS | `cap-std` | FS theo capability cho acquire target an toàn | Apache-2.0 WITH LLVM-exception / MIT — tương thích |
| Lưu trữ | `sqlx` (SQLite + PostgreSQL) | Một API, hai backend; hợp "một abstraction" (`R-13`); async | MIT OR Apache-2.0 — tương thích |
| Tenancy | **PostgreSQL Row-Level Security** | Cô lập tầng datastore (`INV-95`) | chuẩn (PostgreSQL License) — tương thích |
| SBOM | **CycloneDX** & **SPDX** (`cyclonedx-bom`) | SBOM chuẩn (`INV-14`, C12) | Apache-2.0 — tương thích |
| Finding interchange | **SARIF** | Output cho IDE/CI (`INV-94`) | chuẩn mở (OASIS) |
| VEX | **OpenVEX** | Tuyên bố not-affected có kỷ luật (`INV-24`, C12) | chuẩn mở |
| Advisory | **OSV**, **CSAF/CVE/CVSS**, **KEV** (danh mục known-exploited), **EPSS** (dự báo khả năng bị khai thác) | Feed & scoring chuẩn (C4); KEV, EPSS, CVSS là đầu vào của risk-ordering policy (§11 #1) | chuẩn mở |
| Observability | `tracing`, `opentelemetry` | Trace/metric có cấu trúc, OTLP | MIT / Apache-2.0 — tương thích |
| ATT&CK mapping | **MITRE ATT&CK** | Phân loại technique offensive/detection (C16, C18) | chuẩn mở |

### 7.4 Giấy phép cho sản phẩm (đã chốt 2026-12-30)

| Phần | Giấy phép |
| --- | --- |
| Lõi (`kernel`, `pipeline`, `store`, `plugin-host`, `model`) và các binary `corro`, `corro-server`, `corro-agent` | **Apache-2.0** |
| Crate SDK (WIT contract, client, kiểu chung) và crate plugin (engine, adapter, kể cả các crate trong gói tấn công) | **MIT OR Apache-2.0** |
| Đóng góp | **DCO** (Developer Certificate of Origin) sign-off trên mọi commit, không dùng CLA |
| Tên sản phẩm | **Chính sách thương hiệu (trademark policy) riêng**, tách khỏi giấy phép mã |

Lý do chọn Apache-2.0 cho lõi và server:

- Permissive (đúng định hướng chủ sở hữu) nhưng có **cấp quyền sáng chế (patent grant) tường minh**, quan trọng cho một sản phẩm an ninh có kỹ thuật tấn công.
- Apache-2.0 không cấp quyền dùng tên thương hiệu; chính sách thương hiệu riêng quy định ai được dùng tên `Corroborant` (ví dụ: bản phân phối không sửa đổi được dùng tên; dịch vụ của bên thứ ba không được dùng tên để ngụ ý là dịch vụ chính thức).
- Tương thích rộng với hệ sinh thái crate ở trên.

**Đánh đổi đã ghi nhận.** Apache-2.0 cho phép bên thứ ba host server như một dịch vụ mà không phải công bố thay đổi của họ. **AGPL-3.0 cho server đã được cân nhắc và bị loại** vì nó cản trở việc tổ chức áp dụng (nhiều tổ chức cấm phụ thuộc AGPL trong môi trường nội bộ), trong khi mục tiêu ưu tiên là được dùng rộng rãi. Rủi ro bên thứ ba host được giảm bằng chính sách thương hiệu và mô hình doanh thu từ hỗ trợ/hosting (§8.1).

Mỗi crate mang đúng một nhãn giấy phép theo nhóm ở bảng trên; `cargo-deny` kiểm nhãn của crate trong workspace và chính sách giấy phép của dependency trong CI. Lưu ý một số dependency có giấy phép đặc thù: `ring` (permissive kiểu ISC/OpenSSL, OK làm dependency), `birdcage` nếu dùng (MPL-2.0, copyleft file-level; cô lập trong một crate sandbox tùy chọn, hoặc tránh để giữ permissive thuần).

### 7.5 Integration targets (bảng duy nhất nêu tên nền tảng bên thứ ba)

Tích hợp ra ngoài dùng **category chung** qua adapter versioned. Nếu cần nêu tên cụ thể, chỉ nêu ở đây:

| Category | Vai trò tích hợp | Ví dụ nền tảng (minh họa, qua adapter) |
| --- | --- | --- |
| Source-hosting platform | nhận SARIF, trigger CI, decorate PR | GitHub, GitLab, Bitbucket |
| CI system | chạy `corro gate ci`, tiêu thụ exit code | GitHub Actions, GitLab CI, Jenkins |
| Issue tracker | đẩy finding qua remote-write journal (`INV-87`) | Jira, GitHub Issues, GitLab Issues |
| Chat tool | notification (`INV-85`) | Slack, Microsoft Teams |
| Document / object store | publish report (`INV-88`) | Confluence, S3-compatible store |
| SIEM / export | xuất detection/incident | Splunk, Elastic, OTLP collector |
| Identity provider (SSO/OIDC) | federation (`INV-90`) | OIDC-compliant IdP |
| Advisory feed | sync catalogue (C4) | OSV, CSAF publishers, CVE services, KEV catalogue, EPSS feed |
| Trusted timestamp (TSA) | neo evidence (`INV-49`) | RFC 3161-compliant TSA |

Adapter là plugin qua contract ổn định; thêm adapter **không chạm governance core**.

---

## 8. Chiến lược mã nguồn mở

### 8.1 Governance dự án

- **Giấy phép (đã chốt 2026-12-30):** Apache-2.0 (lõi và server), `MIT OR Apache-2.0` (crate SDK/plugin). Yêu cầu **DCO** (Developer Certificate of Origin) sign-off trên mọi commit. Tên sản phẩm được bảo vệ bằng **chính sách thương hiệu riêng** (`TRADEMARKS.md`) cho tên `Corroborant` (§7.4).
- **Mô hình bền vững (đã chốt 2026-12-30):** **mọi tính năng đều mã nguồn mở**, không có open-core hay bản "enterprise" đóng. Doanh thu nếu có về sau đến từ **hỗ trợ (support)** hoặc **hosting**. **Hiện không có dịch vụ hosted**: dự án tập trung vào local-first và server tự host; thiết kế multi-tenant với RLS giữ khả năng mở bản hosted, và quyết định được xem lại sau phase P2 (§9).
- **Mô hình điều hành:** maintainer core + CODEOWNERS theo module; thay đổi **governance kernel** cần review của ≥2 maintainer core (phản chiếu `INV-1`/`INV-67` ở cấp quy trình). RFC process cho thay đổi contract versioned.
- **Quyết định kiến trúc:** ghi dưới dạng các ghi chú quyết định trong repo (một nguồn sự thật — `R-15`); tài liệu & hành vi phải khớp.

### 8.2 Mô hình đóng góp

- `CONTRIBUTING.md` + good-first-issue; CI bắt buộc: `cargo fmt`, `clippy -D warnings`, test (gồm conformance 2 backend — `R-13`), `cargo-deny`, `cargo-vet`.
- **Architecture lint:** kiểm số binary/route/job-kind/migration nằm trong ngân sách (`R-19`); CI fail nếu vượt. Backfill tooling gắn nhãn hết-hạn, CI nhắc gỡ sau khi dùng (`R-20`).
- Mọi PR chạm nhân phải kèm test property/fuzz cho bất biến liên quan.

### 8.3 Hệ sinh thái plugin

- **Contract versioned** (WIT cho WASM; protocol stdio cho helper); SemVer; deprecation policy rõ.
- **Signed content:** plugin & detection/rule content **ký và versioned**; registry từ chối không-ký (`INV-77`). Gói tấn công là một gói riêng đã ký, phát hành cùng nhịp nhưng không nằm trong bản cài mặc định (§6.3).
- **Plugin registry** community với kiểm tối thiểu (SBOM + chữ ký + chạy trong sandbox mặc định). Plugin không được cấp quyền mạng/FS trừ khi khai báo tường minh và người dùng chấp thuận.

### 8.4 Nhịp phát hành

- **SemVer**; nhánh release; **on-disk contract ổn định xuyên version** (identities, chains, locks, leases, intents) để rolling upgrade (old/new chung một datastore) an toàn (NFR Scalability).
- Nhịp: minor định kỳ (ví dụ 6–8 tuần), patch theo nhu cầu bảo mật; mỗi release kèm **SBOM (CycloneDX) + VEX + SLSA provenance + chữ ký cosign + RFC 3161 timestamp**.
- Mỗi release chạy **benchmark corpus** (tập claim đã gán nhãn theo từng claim kind) và công bố precision đo được cho từng kind. Giá trị confidence bar mặc định chỉ thay đổi dựa trên các phép đo này, và mỗi thay đổi được ghi thành ghi chú quyết định trong repo (`R-15`, §11 #3).

### 8.5 Công bố lỗ hổng (security disclosure)

- `SECURITY.md` với kênh riêng tư; **coordinated disclosure**; phát hành **VEX** cho mỗi advisory ảnh hưởng sản phẩm; embargo window; GPG/age để báo cáo mã hóa.
- Sản phẩm tự "ăn món mình nấu": chạy chính pipeline của nó trên mã nguồn của nó trong CI.

### 8.6 Kế hoạch tài liệu

- **Một nguồn sự thật (`R-15`):** tài liệu sinh từ cùng kiểu/schema với code (contract, exit code, event schema, finding state graph). Không tài liệu nào trong repo được mâu thuẫn với hành vi sản phẩm.
- Tầng tài liệu: Quickstart (onboarding vài phút), Hướng dẫn theo vai trò, Tham chiếu CLI (sinh tự động), Sổ tay governance (giải nghĩa từng bất biến), Hướng dẫn tác giả plugin, Runbook vận hành server, Tài liệu an ninh & supply-chain.

---

## 9. Lộ trình (roadmap)

Năm phase từ bản dùng-được-đầu-tiên tới bộ năng lực đầy đủ. Ước lượng đội ngũ là chỉ dấu, không cam kết.

### Phase 0 — Governance kernel + local SCA (bản dùng được đầu tiên)
- **Scope:** `kernel` (engagement/scope/window/RoE, execution gate type-state, evidence chain, audit, authz Cedar, acceptable-use); `store` SQLite + conformance harness; `pipeline` một-đường; Module B tối thiểu (SCA/SBOM, advisory match cục bộ, coverage disclosure, **risk-ordering policy v1** có version và lời giải thích cho từng mục); `corro` (`init/scan/sbom/findings/gate ci`) với exit code ổn định; canonical encodings pinned (JCS/SHA-256/RFC3339); retention local (`retention_class`, purge job, raw output/log 30 ngày, kiểm mức sàn + audit).
- **Exit criteria:** `corro scan` chạy sandboxed, sinh SBOM + finding + SARIF; gate CI với exit code đúng hợp đồng; evidence chain seal/verify + phát hiện tamper; conformance test chạy xanh; không secret/target rò vào log; reachability unknown không bao giờ làm một mục tụt hạng (golden + property test); rút ngắn retention thiếu policy ⇒ lỗi cấu hình.
- **Đội & thời gian:** ~4–6 kỹ sư, ~4–5 tháng.

### Phase 1 — Findings/triage, AI-assist có giới hạn, reachability, Postgres server
- **Scope:** Module D (findings/triage graph, SLA, report tất định, provenance); Module C (SAST/secret/IaC, projects); Module B reachability + verdict độc lập; AI-assist qua MCP (propose→verify→confirm) với confidence bar theo claim kind (0.75/0.95, chỉ nâng) và benchmark corpus đầu tiên; `store` PostgreSQL + RLS + conformance parity; `corro-server` + web UI đọc-chỉ; sync signed event log + di trú local→server; retention phía server (raw output 90 ngày, finding theo vòng đời project + 2 năm).
- **Exit criteria:** đồ thị trạng thái finding cưỡng chế; re-test parity (`R-4`); confirmation gate chặn publish; multi-tenant RLS isolation test xanh; report render không gọi AI model; MCP executor-free ghim engagement; config hạ confidence bar bị từ chối; precision từng claim kind được đo và công bố.
- **Đội & thời gian:** ~6–8 kỹ sư, ~5–6 tháng.

### Phase 2 — Vulnerability intelligence đầy đủ + re-test campaigns + integrations
- **Scope:** Module B continuous monitoring (union/retraction/partial-sync); Module D re-test campaigns (snapshot/so sánh/sign-off); Module G (notifications outbox + remote-write journal cho ticketing/publishing); exports VEX/SBOM đa format; fair scheduling + leader election có fencing token.
- **Exit criteria:** sync partial trung thực + advisory hit tách finding; campaign "fixed" chỉ khi comparable coverage; remote-write journal không nhân đôi (duplicate test xanh); notification exactly-once.
- **Điểm xem lại sau P2:** chủ sở hữu xem lại quyết định không có dịch vụ hosted (§8.1). Đầu vào: số deployment tự host, nhu cầu hosting/support, và độ chín của cô lập multi-tenant (RLS isolation test).
- **Đội & thời gian:** ~6–8 kỹ sư, ~4–5 tháng.

### Phase 3 — Offensive group (có governance đầy đủ)
- **Scope:** Module E: **gói tấn công riêng đã ký** (không trong bản cài mặc định); technique allowlist + risk class cơ học; ordered offensive gate gồm bước clearance ba mức; approval theo risk (dual-human); rehearsal mặc định + nhãn mô phỏng; dynamic scan helper; exploitation chain + cleanup; kill switch + governed resume; seal approval evidence; mẫu pháp lý phê duyệt một lần; thông báo SOC/on-call; retention dữ liệu tấn công (purge nội dung sau 90 ngày, giữ hash).
- **Exit criteria:** không technique nào chạy ngoài allowlist/risk cap/window; dual-human cho high; rehearsal không bao giờ hiện như thật; kill switch halt trong deadline + resume monotonic; technique chưa có counsel review không được clear production; production ở local chỉ tới `proposed`; mức 2 và 3 bị từ chối khi thiếu bất kỳ điều kiện nào (bảng §6.3).
- **Đội & thời gian:** ~6–9 kỹ sư, ~5–6 tháng (gồm rà soát an toàn/pháp lý).

### Phase 4 — Runtime defense & fleet + cloud posture + data governance hoàn chỉnh
- **Scope:** Module F: `corro-agent` enrol→mTLS, rollout canary (no downgrade); detection→incident event-sourced; governed response (reversal + applied≠verified + halt authority riêng); cloud posture read-only allowlisted; Module A hoàn thiện data governance (legal hold/export/erasure, hết hạn chuỗi bằng chứng/audit sau 7 năm bằng tombstone và checkpoint ký); supply-chain hardening (SLSA/cosign/SBOM/VEX phát hành).
- **Exit criteria:** rollout không bao giờ toàn-fleet vô điều kiện; response reversible + verified; halt qua fence riêng; erasure không đụng evidence/audit; release ký + provenance + SBOM.
- **Đội & thời gian:** ~8–10 kỹ sư, ~6 tháng.

Sau Phase 4: bộ năng lực C1–C25 đầy đủ, local-first + optional server, supply-chain đã hardening.

---

## 10. Rủi ro, giảm thiểu & quyết định cần chủ sở hữu

### 10.1 Rủi ro & giảm thiểu

| Rủi ro | Giảm thiểu |
| --- | --- |
| Kernel phình to, bề mặt khó kiểm toán | Giữ kernel nhỏ; architecture lint ngân sách binary/route/migration (`R-19`); engine ra sandbox |
| Parity local/server lệch âm thầm | Một abstraction + conformance test chạy cả hai backend trong CI (`R-13`) |
| Sandbox khác nhau giữa OS (nhất là Windows/macOS) | WASM là đường mặc định portable; helper OS-native có fail-closed khi không dựng được limit (`INV-12`, `INV-13`) |
| Rủi ro pháp lý của nhóm tấn công | Gói riêng đã ký, không trong bản cài mặc định; rehearsal mặc định; technique allowlist; dual-human; technique cần counsel review một lần trước khi clear production (`INV-71`); clearance ba mức theo loại target, mức 3 cần văn bản của chủ sở hữu target và legal sign-off theo mẫu đã duyệt (§6.3); production chỉ qua team server; nhãn mô phỏng (`R-18`) |
| Bên thứ ba host server dưới Apache-2.0 mà không đóng góp lại | Đánh đổi đã chấp nhận để dễ áp dụng (§7.4); chính sách thương hiệu chặn việc ngụ ý dịch vụ chính thức; doanh thu từ support/hosting |
| Confidence bar hoặc risk order lệch so với thực tế | Bar chỉ đổi theo precision đo trên benchmark corpus mỗi release; risk-ordering policy có version, mỗi mục hiển thị lý do xếp hạng |
| Rút ngắn retention làm mất bằng chứng | Mức sàn = mặc định; rút ngắn cần policy tường minh + audit entry; legal hold chặn purge; chuỗi chỉ hết hạn nguyên chuỗi hoặc qua checkpoint ký (§4.4) |
| Overstated negative (sai "not affected/fixed") | Coverage disclosure cưỡng chế ở nhiều tầng (`INV-100`); verdict phủ định cần bằng chứng đầy đủ (`INV-24`) |
| Rò secret/target qua log/report | Shared redactor + fingerprint-only + out-of-band credential (`INV-31`, `INV-70`, `INV-84`) |
| Supply-chain của chính sản phẩm | cargo-deny/vet, SBOM nhúng, SLSA provenance, signed release (§4.13) |
| Determinism vỡ do default runtime | Canonical encoding do sản phẩm sở hữu, pinned (`R-16`, `INV-99`) |
| Nút cổ chai audit toàn cục | Hash-chain per-boundary, không lock toàn deployment (`R-10`) |
| Starvation giữa tenant | Fair scheduling có trọng số, thứ tự claim không phụ thuộc định danh boundary (`R-9`) |

### 10.2 Quyết định cần chủ sở hữu (owner decisions)

**Đã chốt (2026-12-30):**

1. **Giấy phép.** Lõi và server Apache-2.0; crate SDK/plugin MIT OR Apache-2.0; đóng góp theo DCO; chính sách thương hiệu riêng. AGPL-3.0 cho server đã cân nhắc và bị loại vì lý do áp dụng (§7.4).
2. **Risk-ordering rule.** Bốn tầng tất định (KEV và reachable/exposed → KEV → EPSS band cao → CVSS), tie-break theo reachability → asset criticality → exposure; reachability unknown không bao giờ làm tụt hạng; policy có version, mỗi mục hiển thị lý do (§11 #1).
3. **Confidence bar mặc định.** 0.75 cho claim thường, 0.95 cho claim lớp proof, đặt theo claim kind; deployment chỉ được nâng; mặc định chỉ đổi theo precision đo trên benchmark corpus mỗi release (§11 #3).
4. **Retention mặc định.** Theo từng loại dữ liệu; deployment được kéo dài; rút ngắn dưới mức sàn cần policy tường minh và ghi audit entry (§11 #12, §4.4).
5. **Production clearance cho offensive.** Ba mức: lab/rehearsal; production của tổ chức; bên thứ ba hoặc cloud-hosted (§6.3, §11 #11).
6. **Phân phối năng lực tấn công.** Gói riêng đã ký, không trong bản cài mặc định, mặc định rehearsal; hành động production chỉ qua team server, ở local chỉ tới `proposed` (§6.3).
7. **Bản hosted/managed.** Hiện không có; tập trung local-first và self-hosted; xem lại sau P2; doanh thu nếu có từ support/hosting; mọi tính năng đều mở, không open-core (§8.1).

**Còn mở:**

1. **Tên sản phẩm & thương hiệu** (đã chốt 2026-12-30): `Corroborant`. Binary là `corro` (CLI), `corro-server` và `corro-agent`. Việc còn lại: tra cứu nhãn hiệu, tên miền và tên tổ chức trên nền tảng lưu trữ mã nguồn trước khi công bố; soạn `TRADEMARKS.md`.

---

## 11. Quyết định cho 12 câu hỏi mở

1. **Risk ordering (đã chốt bởi chủ sở hữu 2026-12-30).** **Bốn tầng, tất định.** Một mục rơi vào tầng đầu tiên nó thỏa:
   1. known-exploited (**KEV**) **và** reachable hoặc exposed;
   2. known-exploited (KEV);
   3. band dự báo khai thác (**EPSS**) cao; band là tầng rời rạc, không nhân với severity. Ngưỡng band cao nằm trong policy (policy v1: EPSS ≥ 0.10);
   4. base severity (**CVSS**), chia theo band critical > high > medium > low > none.

   **Trong cùng tầng** (và cùng band CVSS ở tầng 4), tie-break lần lượt theo: bằng chứng reachability → asset criticality (từ vựng `R-2`) → exposure. Để thứ tự là toàn phần, hai khóa cuối là base score CVSS (cao trước) rồi dedup key (thứ tự byte).

   **Reachability unknown được tính như reachable khi xếp hạng; nó không bao giờ làm một mục tụt hạng.** Hệ quả: một mục KEV chỉ xuống tầng 2 khi có verdict not-reachable đã seal với bằng chứng đầy đủ (`INV-24`) **và** exposure đã biết là không exposed. Cùng nguyên tắc "thiếu dữ liệu không làm tụt hạng" áp cho các khóa khác: asset criticality unknown xếp như cao nhất, exposure unknown xếp như exposed, CVSS thiếu xếp như critical. Lời giải thích ghi rõ mọi giá trị "được coi là".

   **Policy có version.** `risk_order_policy` (id + version) được ký như rule content và cài đặt dưới dạng một hàm thuần, tất định trong `model::risk_order`, dùng ở bước prioritise của `pipeline`. Mỗi kết quả xếp hạng lưu version đã dùng; đổi version ⇒ xếp hạng lại và ghi audit; report cũ giữ version của nó. Quy tắc được nêu một lần làm nguồn sự thật (`R-15`).

   **Mỗi mục hiển thị vì sao nó đứng ở vị trí đó:** một `rank_explanation` canonical gồm version policy, tầng và điều kiện đã khớp, giá trị từng khóa tie-break kèm nguồn (revision advisory, id verdict reachability, bản ghi tài sản). Lời giải thích có trong JSON, trong properties của SARIF, trong report và web UI. *Lý do chọn tầng thay vì nhân prediction×severity:* phép nhân tạo thứ tự không đơn điệu, nén khác biệt và khó giải thích; thứ bậc từ điển tất định, đơn điệu và dễ bảo vệ trước khách hàng. SLA score (`INV-61`) giữ nguyên, không phụ thuộc thứ tự này.
2. **Authorisation window/skew.** **Một rule cho mọi path** (`INV-6`): một tolerance skew **typed, cấu hình toàn cục duy nhất**, mặc định `0`, trần nhỏ (ví dụ 300s), áp giống hệt ở execution gate và offensive gate. Offensive **không** có rule riêng; khuyến nghị posture đặt skew `0`. Tránh "hai rule divergent" (`R-1`, anti-requirement `INV-6`).
3. **Confidence bar (đã chốt bởi chủ sở hữu 2026-12-30).** Điểm trong `[0,1]`. Bar **đặt theo claim kind**: mỗi kind trong tập claim đóng (`INV-45`) thuộc lớp *thường* (mặc định `0.75`) hoặc lớp *proof* (mặc định `0.95`). **Deployment chỉ được nâng bar:** config validator chấp nhận giá trị trong `[mặc định của kind, 0.99]`; thấp hơn mặc định hoặc cao hơn `0.99` ⇒ lỗi cấu hình fatal lúc khởi động (`corro` exit `2`), log mức error; mỗi lần đổi bar ghi audit. Proof tất định nhận điểm cố định `0.99`, cao nhưng **dưới** tuyệt đối (`INV-44`), nên luôn đạt mọi bar hợp lệ; giá trị này thay cho `0.95` trước đây vì bar lớp proof giờ là `0.95` và có thể được nâng. Mỗi verdict lưu bar đã áp; nâng bar không hồi tố claim đã confirm. **Mỗi release đo precision trên benchmark corpus** cho từng kind, và mặc định chỉ thay đổi dựa trên các phép đo đó (§8.4). Bar nằm trong governance kernel.
4. **Local vs server authority.** Cùng kernel chạy in-process ở local (`INV-93`). Những gì **không** cần người-thứ-hai (scan, SBOM, reachability proposal, draft) chạy đủ ở local. Những gì cần **verifier/approver con người khác biệt** (confirm claim AI-proposed, exploitation, publish) **ở lại trạng thái proposed** tại local và chỉ publishable khi có một con người khác biệt verify — qua server hoặc một identity người-thứ-hai cục bộ có khóa riêng. **Ngoại lệ (đã chốt 2026-12-30):** hành động tấn công trên target production (clearance mức 2 và 3, §6.3) **chỉ chạy qua team server**; đường identity người-thứ-hai cục bộ không áp dụng cho chúng, và ở local chúng chỉ đạt `proposed`. Kill switch, single gate, scope/window, isolation rules **luôn** cưỡng chế local. Server thêm: trạng thái chia sẻ, RLS multi-tenant, approval routing, fleet, job theo lịch, neo RFC 3161, collaboration.
5. **Local isolation model.** Local mang **đầy đủ mô hình boundary nhưng gộp về đúng một** (không đơn giản hóa) để code y hệt server (`INV-93`, `R-13`, `R-14`). Di trú: `corro push` xuất signed event log + sealed chains; server import vào **boundary mới chưa có chuỗi** và re-verify (`INV-10`).
6. **Finding state graph (`R-3`, `INV-38`).** Trạng thái triage: `new → triaging → confirmed → remediated`; `new|triaging → accepted_not_a_problem`; `confirmed → remediated`. Terminal: `remediated`, `accepted_not_a_problem`. Rời terminal về live ⇒ `reopened` (tăng reopen counter, drive paging). Re-test outcome ánh xạ: `remediated` / `reproduced` (→ confirmed/reopened, **qua cùng confirmation gate** — `INV-40`) / `not_reproduced` (**trạng thái riêng, không đồng nhất false-positive** — `R-5`). Không có cạnh "any→any" (anti-requirement `R-3`). Remediation lifecycle (`open→being-fixed→fixed→risk-accepted`) **độc lập** triage (`INV-64`).
7. **Resumable halt (`R-7`, `INV-83`).** **Ai:** Reviewer/Administrator (con người). **Bằng chứng:** resume authorization đã ký, tham chiếu halt event id + lý do + xác nhận window/RoE còn hiệu lực. **Monotonic & replay-safe:** keyed theo (halt-id, resume-epoch) qua authority+fence riêng; epoch tăng dần; resume cũ bị từ chối; redeliver không chạy hai lần. Không cần redeploy.
8. **Canonical encodings (`R-16`, `INV-99`).** Canonical JSON = **RFC 8785 (JCS)** với canonicaliser do sản phẩm sở hữu; khung băm = **length-prefixed + domain-separated** trên **SHA-256**; timestamp = **RFC 3339** UTC, số chữ số phân giây cố định; duration = **ISO 8601**; sắp xếp theo Unicode code point. Pin version của các chuẩn & canonicaliser.
9. **Project/host contexts (`R-8`).** `Project` (danh tính chất lượng lâu dài) và `HostAnalysis` là **aggregate hạng nhất**, có evidence chain & finding scoping riêng, **không** mượn/khởi tạo engagement ẩn; offensive authorisation tách hoàn toàn khỏi quality history (`INV-33`).
10. **Assistant protocol (`R-17`).** **Model Context Protocol (MCP)** bản hiện hành, **executor-free** (chỉ expose resource/propose, không execute hành động hướng người), **ghim vào đúng một engagement** mỗi session.
11. **Offensive production readiness (`INV-71`, `R-18`) (đã chốt bởi chủ sở hữu 2026-12-30).** Gói tấn công riêng đã ký, mặc định **rehearsal**. Một technique chỉ clear production sau **external legal counsel review đã ghi nhận & sealed**, làm một lần cho mỗi version technique. Clearance theo target có ba mức (chi tiết §6.3): (1) lab hoặc rehearsal trên target của chính mình, không cần phê duyệt clearance; (2) tài sản production của tổ chức: RoE ký có scope và time window, hai con người khác biệt phê duyệt (một là asset owner), dry run bắt buộc trước, kill switch, thông báo SOC/on-call; (3) target bên thứ ba hoặc cloud-hosted: mức 2 cộng văn bản cho phép của chủ sở hữu target và legal sign-off theo mẫu pháp lý tổ chức duyệt một lần, nên không cần counsel cho từng engagement. Mức 2 và 3 chỉ chạy qua team server. Rehearsal luôn gán nhãn mô phỏng, không bao giờ hiện như năng lực thật.
12. **Retention defaults (`INV-92`, `INV-104`) (đã chốt bởi chủ sở hữu 2026-12-30).** Mặc định theo loại dữ liệu; mỗi giá trị mặc định cũng là **mức sàn**:

    | Loại dữ liệu (`retention_class`) | Mặc định |
    | --- | --- |
    | Raw scan output, snapshot target đã acquire, raw telemetry và log của công cụ | **30 ngày** ở local, **90 ngày** trên server |
    | Finding và lịch sử của chúng (gồm triage, campaign snapshot `INV-56`, analysis snapshot của project) | Suốt thời gian project (engagement hoặc `Project`) còn active, cộng **2 năm** sau khi archive |
    | Chuỗi bằng chứng và audit chain | **7 năm**, append-only |
    | Dữ liệu thu được khi tấn công (response, screenshot có thể chứa dữ liệu cá nhân hoặc secret) | **90 ngày** sau khi engagement đóng (chuyển sang `completed`); sau đó purge nội dung, chỉ giữ hash trong chuỗi |
    | Secret phát hiện được | **Không bao giờ lưu dạng rõ**; chỉ fingerprint và vị trí, theo vòng đời finding |
    | Log vận hành | **30 ngày** |

    Deployment được kéo dài bất kỳ giá trị nào. Rút ngắn dưới mức sàn cần **retention policy tường minh** và **ghi một audit entry** (cơ chế ở §4.4). Erasure chỉ che/xóa projection dữ liệu cá nhân, không đụng chuỗi bằng chứng/audit. Legal hold **override** mọi expiry và **fail-closed** khi hold-checker lỗi.

---

## 12. Tóm tắt

**Đề xuất này** thiết kế Corroborant — một nền tảng đánh giá an ninh có quản trị, **local-first**, **mã nguồn mở (lõi và server Apache-2.0, crate SDK/plugin MIT OR Apache-2.0, đã chốt)**, viết bằng **Rust** — giữ trọn bộ năng lực C1–C25 (gồm nhóm tấn công) và toàn bộ quy tắc nghiệp vụ cốt lõi (`INV-1..INV-105`, `R-1..R-20`).

**Outline:** (1) tầm nhìn/định vị/nguyên tắc; (2) người dùng & cách dùng (CLI/IDE/CI/server/web, policy-as-code, output & exit code, onboarding vài phút); (3) 8 product module gom C1–C25; (4) kiến trúc + sơ đồ Mermaid; (5) ma trận truy vết (phụ lục); (6) thiết kế offensive; (7) công nghệ & giấy phép; (8) chiến lược OSS; (9) roadmap; (10) rủi ro & owner decisions; (11) quyết định câu hỏi mở; (12) tóm tắt.

**Quyết định kiến trúc then chốt:**
- **Governance kernel nhỏ, type-state permit** (`Permit<Action>` không thể tự khởi tạo) — một gate có thứ tự, fail-closed, không đường vòng (`INV-9/73/89/96`).
- **Lõi local-first thuần Rust**, bao quanh bởi **engine sandboxed** (WASM/Wasmtime mặc định + helper out-of-process cho syscall), cùng **một pipeline** local=server (`INV-93`, `R-14`).
- **Một abstraction lưu trữ** (SQLite local / PostgreSQL+RLS server) với **conformance test chung** (`R-13`); tenancy cưỡng chế tầng datastore (`INV-95`).
- **Sync = signed event log** (không CRDT cho dữ liệu thẩm quyền) + optimistic concurrency; append log cho comment; import chuỗi bằng chứng chỉ vào boundary rỗng.
- **Evidence chain hash-linked per-engagement**, verify tăng-tiến có checkpoint, neo RFC 3161; **audit hash-chain per-boundary** (không nút cổ chai toàn cục).
- **Idempotency** bằng deterministic id + idempotency key + fencing + remote-write journal; **fair scheduling** + **leader election có fencing token**.
- **Canonical encodings do sản phẩm sở hữu** (JCS/SHA-256/RFC3339/ISO8601), pinned.
- **AI qua MCP executor-free**, propose→verify→confirm; **sinh báo cáo không gọi AI model**.

**Quyết định câu hỏi mở (12):** risk-ordering **bốn tầng tất định** (KEV và reachable/exposed → KEV → EPSS band cao → CVSS; reachability unknown không làm tụt hạng; policy có version, mỗi mục kèm lý do; chốt 2026-12-30); **một** window/skew rule (mặc định 0); confidence bar **theo claim kind, 0.75 thường / 0.95 lớp proof, chỉ được nâng**, proof tất định = 0.99 < 1.0, mặc định chỉ đổi theo precision đo trên benchmark corpus (chốt 2026-12-30); local chạy đủ phần không-cần-người-thứ-hai, phần gated ở lại *proposed*, offensive production chỉ qua team server; local = **boundary đầy đủ gộp-về-một**; **finding state graph tường minh** + not-reproduced riêng; **governed resume** keyed (halt-id, epoch) qua fence riêng; **canonical = JCS/SHA-256/RFC3339/ISO8601**; **project/host là aggregate hạng nhất**; **MCP executor-free ghim engagement**; offensive **gói riêng đã ký, mặc định rehearsal, clearance ba mức** (chốt 2026-12-30); **retention mặc định theo loại dữ liệu** với mức sàn và audit khi rút ngắn (chốt 2026-12-30).

**Owner decisions đã chốt (2026-12-30):** giấy phép (Apache-2.0 / MIT OR Apache-2.0, DCO, chính sách thương hiệu riêng, AGPL-3.0 bị loại); risk-ordering; confidence bar; retention; production clearance ba mức cho offensive; phân phối năng lực tấn công thành gói riêng đã ký; không có bản hosted hiện tại (xem lại sau P2, mọi tính năng đều mở, doanh thu từ support/hosting). tên sản phẩm `Corroborant` với các binary `corro`, `corro-server` và `corro-agent`. **Còn mở:** không có quyết định nào; trước khi công bố cần tra cứu nhãn hiệu và tên miền.

**Roadmap (5 phase):** P0 kernel + local SCA (bản dùng được, ~4–6 ng, ~4–5 th) → P1 findings/AI/reachability/server+RLS (~6–8 ng, ~5–6 th) → P2 vuln-intel/campaigns/integrations (~6–8 ng, ~4–5 th) → P3 offensive có governance (~6–9 ng, ~5–6 th) → P4 runtime/fleet/cloud/data-governance + supply-chain hardening (~8–10 ng, ~6 th). Kết thúc P4: C1–C25 đầy đủ.
