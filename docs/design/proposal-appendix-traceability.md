# Phụ lục — Ma trận truy vết đầy đủ

Tài liệu đồng hành với [proposal.md](./proposal.md). Mỗi bất biến `INV-*` và yêu cầu `R-*` được ánh xạ tới **thành phần/cơ chế cưỡng chế** và **loại kiểm thử chứng minh** nó. `INV-74` không được dùng (bỏ trống có chủ đích).

Quy ước "loại test":
- **unit** — kiểm một hàm/quy tắc tất định.
- **property/fuzz** — kiểm bất biến trên không gian input sinh ngẫu nhiên.
- **state-machine** — kiểm đồ thị trạng thái hợp lệ/không hợp lệ.
- **integration** — kiểm nhiều thành phần thật (sandbox, DB) cùng nhau.
- **fault-injection** — bơm lỗi (sandbox fail, audit fail, lease hết hạn).
- **concurrency** — kiểm đua/head-contention/fencing.
- **conformance** — chạy **cùng** bộ test trên cả SQLite và PostgreSQL (`R-13`).
- **parity** — local vs server cùng input → cùng output.
- **golden** — so với file kết quả chuẩn đã chốt (determinism).
- **tamper-injection** — sửa/cắt chuỗi rồi kiểm phát hiện.
- **type-level** — kiểm tại thời điểm biên dịch (permit không khởi tạo được ngoài gate).
- **arch-lint** — lint kiến trúc (ngân sách binary/route/job/migration).

---

## 1. Bất biến `INV-*`

| ID | Quy tắc (tóm tắt) | Thành phần / cơ chế cưỡng chế | Loại test |
| --- | --- | --- | --- |
| INV-1 | Tách biệt nhiệm vụ: verify/approve/sign-off không thuộc machine; signer ≠ proposer, là người | `kernel::authz` + Module E approvals + Module D claims | unit + property (không đường self-confirm) |
| INV-2 | Deny thắng allow; deny lỗi = khớp tất cả, allow lỗi = cấp 0 | `kernel::scope` | unit + property/fuzz scope |
| INV-3 | Không phân giải tên khi khớp scope | `kernel::scope` (matcher thuần, không I/O) | unit + arch-lint (cấm network trong matcher) |
| INV-4 | Vòng đời engagement; chỉ draft/active chạy được; archived là terminal | `kernel::engagement` | state-machine |
| INV-5 | Re-test cần cấp phép thực thi mới (window + ≥1 tool family) | `kernel::engagement` | unit + state-machine |
| INV-6 | Chỉ chạy trong window; skew nhỏ, cấu hình rõ, một rule nhất quán | `kernel::gate` (window check) + config typed | unit + parity (execution vs offensive gate dùng chung rule) |
| INV-7 | RoE khai tool family + blackout; tool family = prefix ổn định của action name | `kernel::roe` | unit |
| INV-8 | Offensive bị từ chối nếu offensive RoE không đầy đủ | `kernel::engagement` + Module E gate | unit + integration |
| INV-9 | Một gate có thứ tự cố định (lifecycle→window→scope→RoE), reason ổn định | `kernel::gate` | unit (bảng thứ tự) + type-level (permit) |
| INV-10 | Allow phải audit được mới qua; deny trả bất kể audit | `kernel::gate` + `kernel::audit` | fault-injection (audit fail trên allow ⇒ refuse) |
| INV-11 | Argument-vector only, không shell, không metachar | `plugin-host` runner (exec by argv) | unit + arch-lint (cấm shell API) |
| INV-12 | Sandbox yêu cầu nhưng không dựng được ⇒ từ chối | `sandbox` + runner | fault-injection |
| INV-13 | Worker không enforce được resource limit ⇒ không claim/chạy | `sandbox` + `WorkQueue` claim guard | fault-injection |
| INV-14 | Detection sở hữu: parser & advisory store của sản phẩm là nguồn sự thật | Module B (`engine-sca`, `engine-advisory`) | unit golden |
| INV-15 | Không "clean" nếu thiếu độ phủ; luôn công bố thiếu | Module B coverage model | coverage-disclosure test |
| INV-16 | Khử trùng lặp ổn định theo natural key | Module B + Module D dedup | unit + golden |
| INV-17 | Checksum bất đồng giữa lock files ⇒ bỏ cho mọi ecosystem | `engine-sca` | unit |
| INV-18 | Union affected packages qua mọi nguồn/tài liệu | `engine-advisory` | property (merge union) |
| INV-19 | Retraction bảo thủ: cần tài liệu mới hơn, đầy đủ, cùng publisher namespace & ký | `engine-advisory` | unit + property |
| INV-20 | Winner tất định khi alias cạnh tranh; loser withheld nhưng disclosed | `engine-advisory` | unit + golden |
| INV-21 | Chỉ nguồn sống mới ghi catalogue | `engine-advisory` (source state guard) | unit + fault-injection |
| INV-22 | Partial sync trung thực với counts (processed/skipped/quarantined/unattached) | `engine-advisory` sync | integration |
| INV-23 | Revision đơn điệu; revision cũ bị từ chối | `engine-advisory` | unit + concurrency |
| INV-24 | Không verdict phủ định nếu thiếu bằng chứng đầy đủ | `engine-reachability` | unit + coverage-disclosure |
| INV-25 | Không mint khi không hoàn tất; claim yếu hơn trước đó vẫn giữ hiệu lực | `engine-reachability` | fault-injection (build fail) |
| INV-26 | Tighten-only: không hạ bậc kết quả mạnh hơn | `engine-reachability` supersede | property (monotonic) |
| INV-27 | Tự rút verdict khi mất bằng chứng, có audit | `engine-reachability` + `kernel::audit` | unit + integration |
| INV-28 | Call-graph chỉ phán ecosystem nó hiểu | `engine-reachability` | unit |
| INV-29 | "Mention" chặn verdict phủ định cho đúng một package | `engine-reachability` | unit |
| INV-30 | Rule tất định, precision-first; giá trị động = unknown | Module C (`engine-static`) | golden + determinism |
| INV-31 | Secret redact trước lưu, chỉ giữ fingerprint, không gửi AI | `engine-secrets` + shared redactor; chỉ lưu fingerprint + vị trí (file/dòng/commit), không có `retention_class` nào chứa plaintext | unit + leak test (grep log/evidence/store) |
| INV-32 | Suppression giữ-và-gắn-cờ, chỉ miễn cổng build-fail | Module C + Module D | unit + state-machine |
| INV-33 | Project độc lập engagement, không mượn engagement ẩn | Module C `Project` aggregate | arch-lint + unit |
| INV-34 | Source binding git credential-free, HTTPS, ref an toàn | Module C source binding | unit (validation) |
| INV-35 | Quality gate báo incomplete, không pass, khi bằng chứng thiếu | Module C quality gate | coverage-disclosure |
| INV-36 | Text nguồn hạn chế không trả qua diff/measure route | Module C + server route guard | unit + integration (exfil test) |
| INV-37 | Finding danh tính ổn định theo (engagement, dedup key) + optimistic concurrency | Module D findings | unit + concurrency |
| INV-38 | Đồ thị trạng thái finding tường minh; reopen counter | Module D state machine | state-machine |
| INV-39 | Confirmation gate để confirm/publish; kind chỉ-để-hiển-thị & kind không nhận diện ⇒ luôn từ chối | `kernel` confirmation gate + Module D | unit + integration |
| INV-40 | Re-test confirm qua **cùng** confirmation gate; không bypass | Module D re-test path | parity (re-test = gate của lần confirm đầu) |
| INV-41 | Mention giới hạn, chỉ con người; comment+mention+notification commit nguyên tử | Module D + Module G | integration (atomicity) |
| INV-42 | Propose → verify → confirm | Module D/C9 + kernel | state-machine |
| INV-43 | Không tự xác nhận: verifier ≠ proposer | kernel identity check | unit + property |
| INV-44 | Proof tất định điểm cao nhưng dưới tuyệt đối | Module C9 scoring (proof tất định = 0.99 < 1.0); `kernel` confidence-bar config: bar theo claim kind, mặc định 0.75 thường / 0.95 lớp proof, validator chỉ nhận `[mặc định, 0.99]` (chỉ được nâng), đổi bar ghi audit | unit + config-validation (hạ bar ⇒ lỗi fatal) + benchmark precision mỗi release |
| INV-45 | Claim là tập đóng, typed, decode nghiêm ngặt & canonical | `model` claim types + serde strict | unit + fuzz decode |
| INV-46 | Chuỗi hash append-only một-successor theo engagement; re-chain khi đua | `kernel::evidence` | concurrency (head contention) |
| INV-47 | Verify khi đọc; chuỗi gãy ⇒ not-intact + tamper record + báo động + report refuse | `kernel::evidence` + Module G | tamper-injection |
| INV-48 | Phát hiện cắt đuôi qua neo head còn trong chuỗi | `kernel::evidence` anchors | tamper-injection (xóa link cuối) |
| INV-49 | Chỉ ký & neo chuỗi nguyên vẹn, non-empty head | `kernel::evidence` + RFC 3161 | unit + integration |
| INV-50 | Seal idempotent, content-addressed; semantics redeliver rõ | `kernel::evidence` | idempotency/duplicate test |
| INV-51 | Audit append-only, hash-chain **per-boundary**, quy actor | `kernel::audit` | concurrency + attribution test |
| INV-52 | Audit là statement cuối trong transaction | `kernel::audit` + store tx | integration (ordering) |
| INV-53 | Report render từ dữ liệu đã lưu qua templating an toàn; không gọi AI model | Module D report | arch-lint (cấm phụ thuộc AI model trong luồng sinh báo cáo) + determinism |
| INV-54 | Report chỉ finding publishable & sau verify; exhibit chỉ từ link seal instance này | Module D report | integration |
| INV-55 | Phân biệt re-test (engagement mới) vs re-scan (snapshot mới) | Module D campaigns | state-machine |
| INV-56 | Snapshot bất biến, hashed; tính từ scan-run server-stored | Module D campaigns | golden + immutability |
| INV-57 | Thiếu/failed/excluded coverage không ngụ ý "fixed" | Module D campaigns comparison | coverage-disclosure |
| INV-58 | Sign-off record seal một lần, supersede khi reopen; cohort cần lý do | Module D sign-off | state-machine + unit |
| INV-59 | Manifest producer/run hashed trên biểu diễn canonical; producer trùng/hash lệch bị từ chối | Module D provenance | golden + unit |
| INV-60 | "Complete coverage" định nghĩa hẹp (do chính sản phẩm chạy/succeeded/sealed/green...) | Module D provenance | unit + coverage-disclosure |
| INV-61 | SLA score tất định, bounded, map tier ngưỡng cố định | Module D SLA | golden |
| INV-62 | Override chỉ leo thang; override giảm urgency bị bỏ | Module D SLA | unit + property |
| INV-63 | Deadline đã hứa không dời muộn hơn (rebase về anchor gốc, lấy sớm hơn) | Module D SLA | unit |
| INV-64 | Accepted risk cần lý do/compensating control/người/expiry; machine không accept; expired ⇒ open | Module D SLA | unit + state-machine |
| INV-65 | Technique allowlist; vắng ⇒ từ chối; allowlist = policy doc | Module E allowlist | unit + arch-lint (allowlist↔doc sync) |
| INV-66 | Risk class cơ học từ disruption & reversibility; class mềm hơn = invalid; prohibited không có approval | Module E risk model | unit + property |
| INV-67 | Approval theo risk (low auto/medium 1/high 2 người khác biệt); bind 1 technique+1 target, single-use | Module E approvals; clearance mức 2/3 thêm hai approval người khác biệt (một là asset owner) bind vào (engagement, RoE hash, tập tài sản) | unit + property + state-machine |
| INV-68 | State-changing khai cleanup+verification; read-only khai none | Module E technique schema | unit |
| INV-69 | Risk cap chỉ thu hẹp; unset ⇒ cấm | Module E gate | unit |
| INV-70 | Seal approval evidence trước khi cấp; seal fail ⇒ từ chối; không giữ target riêng tư | Module E + `kernel::evidence` | fault-injection + leak test |
| INV-71 | Production cần external counsel review đã ghi nhận | Module E clearance: counsel review một lần cho mỗi version technique; clearance ba mức theo `asset_class` (unclassified/cloud-hosted ⇒ mức 3); mức 2 cần RoE ký + dual approval có asset owner + dry run sealed + kill switch healthy + thông báo SOC/on-call đã giao; mức 3 thêm văn bản của chủ sở hữu target + legal sign-off theo mẫu duyệt một lần | unit (bảng mức) + integration + fault-injection (thiếu từng điều kiện ⇒ refuse) |
| INV-72 | Probe gắn tên in-scope, từ chối bare IP ở proposal | Module E verifier probe | unit |
| INV-73 | Offensive gate có thứ tự, từ chối rẻ nhất trước | Module E gate (bước 7 clearance nằm trước approvals) | unit (bảng thứ tự) + type-level |
| INV-75 | Agent enrol một-lần rồi mTLS; có thu hồi | Module F `corro-agent` + server enrol | integration (mTLS) |
| INV-76 | Telemetry/command/update ký & canonical | Module F signing | unit + tamper-injection |
| INV-77 | Không update toàn-fleet vô điều kiện, không downgrade; cần canary; self-update verify signed; key rotation | Module F rollout | state-machine + unit |
| INV-78 | Detection được niêm phong vào chuỗi bằng chứng (custody model) | Module F detection | integration |
| INV-79 | Correlation tất định, replay được | Module F correlation | golden + replay |
| INV-80 | Mọi detection cuối cùng được correlate; poison-pill không chặn; mỗi bước commit với audit | Module F correlation | fault-injection + liveness test |
| INV-81 | Mỗi response action có reversal typed bắt buộc; argument-vector | Module F response | unit + state-machine |
| INV-82 | "applied" ≠ "verified"; outcome mơ hồ ⇒ rollback/manual; journaled với idempotency key | Module F response procedure | state-machine + idempotency |
| INV-83 | Response halt qua authority riêng + fence, monotonic & replay-safe | Module F halt authority | concurrency + replay |
| INV-84 | Cloud chỉ read-only allowlisted, cấp phép từng operation; credential out-of-band | Module F cloud + `sandbox` | unit + leak test |
| INV-85 | Event + outbox trong cùng transaction state-change; idempotent theo idempotency key của sự kiện; drop pre-enablement | Module G outbox | integration (atomicity) + idempotency |
| INV-86 | Báo động custody-break critical, bắt buộc, không mute được | Module G + `kernel::evidence` | unit + integration |
| INV-87 | Remote write qua remote-write journal bền; unknown giải bằng marker duy nhất | Module G remote-write journal | state-machine + duplicate test |
| INV-88 | Publish cần review authority; destination canonical HTTPS không credential | Module G publishing | unit |
| INV-89 | Một quyết định authz có thứ tự, mỗi bước chỉ bỏ bớt quyền | `kernel::authz` (Cedar) | unit (bảng thứ tự) + policy test |
| INV-90 | Credential lưu hash; xoay = thu hồi; federation khớp issuer+subject chính xác, không auto-provision | `kernel::authz` | unit + integration |
| INV-91 | Acceptable-use theo từng responsible party & boundary; version phải khớp current | `kernel::acceptable-use` | unit + per-operator test |
| INV-92 | Legal hold chặn erasure & fail-closed; erasure chỉ projection, không đụng evidence/audit | Module A data governance (`kernel::data_governance`); legal hold cũng chặn purge job theo retention | fault-injection + integration |
| INV-93 | Local & server cùng pipeline/governance | `pipeline` + `corro`/`corro-server`; ngoại lệ chặt hơn duy nhất: offensive production (clearance mức 2/3) ở local chỉ tới `proposed` | parity + unit (local mode ⇒ `production-requires-team-server`) |
| INV-94 | Exit code là hợp đồng CI ổn định; incomplete ≠ clean | `corro gate` | exit-code contract test |
| INV-95 | Tenancy: mỗi hàng thuộc một boundary; cô lập tầng datastore; unbound ⇒ deny | PostgreSQL RLS + `store` | multi-tenant isolation + conformance |
| INV-96 | Authz/approval qua chokepoint có thứ tự + type-enforced permit | kernel (3 gates) | type-level + unit |
| INV-97 | Mọi kết quả state-changing/client-facing có evidence + provenance | kernel evidence/provenance | integration |
| INV-98 | Mọi hành động quy được trong audit append-only tamper-evident | `kernel::audit` | tamper-injection + attribution |
| INV-99 | Determinism & danh tính ổn định; canonical encoding portable | `model` canonical | determinism + golden (cross-platform) |
| INV-100 | Không "clean/safe/not-affected/fixed" nếu thiếu coverage; luôn disclose | toàn hệ coverage model | coverage-disclosure (tổng hợp) |
| INV-101 | Claim AI/engine là proposal tới khi verify/accept độc lập; sinh báo cáo không gọi AI model | Module C9 + Module D report | state-machine + arch-lint |
| INV-102 | Không tool/probe/action ngoài scope+window, một gate server-side | `kernel::gate` | integration + property |
| INV-103 | Offensive cần allowlist+RoE+approvals+seal+halt | Module E + kernel; gói tấn công riêng đã ký (thiếu/sai chữ ký ⇒ refuse); production chỉ qua team server: kernel kiểm deployment mode typed, `corro` không có nguồn quorum hai người | integration (end-to-end offensive) + arch-lint (composition `corro` không cấp permit production) + signature test |
| INV-104 | Retention/erasure/hold; secret & target riêng tư không vào log/evidence/report rõ | Module A + shared redactor; `retention_class` typed gán lúc ghi; mức sàn = mặc định, rút ngắn cần retention policy ký + audit entry (audit fail ⇒ policy không hiệu lực); purge job idempotent; dữ liệu tấn công purge nội dung sau 90 ngày, giữ hash; chuỗi chỉ hết hạn nguyên chuỗi hoặc qua checkpoint ký | leak test + retention test + config-validation (rút ngắn thiếu policy ⇒ fatal) + tamper-injection (verify sau purge/checkpoint) |
| INV-105 | Async/distributed idempotent: deterministic id, idempotency key, fenced terminal, remote-write journal | `WorkQueue` + Module G | idempotency/duplicate + concurrency |

---

## 2. Yêu cầu `R-*`

| ID | Yêu cầu (tóm tắt) | Thành phần / cơ chế | Loại test |
| --- | --- | --- | --- |
| R-1 | Một mô hình/từ vựng quản trị duy nhất (engagement/offensive/AI/response); không hai window rule | kernel 3 gates dùng chung vocab + một window rule | unit + arch-lint |
| R-2 | Một từ vựng severity/risk/criticality nhất quán | `model` risk vocabulary | unit + golden |
| R-3 | Đồ thị trạng thái finding tường minh; không any→any | Module D state machine | state-machine (reject invalid edges) |
| R-4 | Re-test confirm qua cùng confirmation gate | Module D re-test | parity |
| R-5 | not-reproduced là trạng thái riêng, ≠ false-positive | Module D | state-machine + unit |
| R-6 | Acceptable-use theo từng operator & boundary | `kernel::acceptable-use` | per-operator test |
| R-7 | Kill switch & response halt có governed resume | Module E/F resume authority | concurrency + replay |
| R-8 | Project/host có context hạng nhất, không mượn engagement | Module C aggregates | arch-lint + unit |
| R-9 | Phân phối công việc công bằng, không bỏ đói boundary | `WorkQueue` fair scheduler | fairness/starvation test |
| R-10 | Audit không serialize bằng lock toàn cục; chain per-boundary | `kernel::audit` | concurrency (no global lock) |
| R-11 | Verify chuỗi bằng chứng tăng tiến, có checkpoint, vẫn phát hiện tamper/truncation | `kernel::evidence` checkpoints | tamper-injection + perf |
| R-12 | Cấu hình typed, validated, có profile; không hàng trăm cờ | config crate + profiles | unit + arch-lint (đếm bề mặt config) |
| R-13 | Một abstraction lưu trữ; local/server chung behavioural contract, cùng test suite | `store` trait + conformance | conformance (SQLite + Postgres) |
| R-14 | Một đường thực thi scan; không fallback in-process thứ hai | `pipeline` | arch-lint + parity |
| R-15 | Spec & behaviour khớp, một nguồn sự thật; risk-ordering chốt một lần | tài liệu sinh từ code + ghi chú quyết định kiến trúc trong repo; `model::risk_order` (policy có version, ký): bốn tầng KEV+reachable/exposed → KEV → EPSS band cao → CVSS, tie-break reachability → criticality → exposure; reachability unknown tính như reachable (không bao giờ làm tụt hạng); mỗi mục có `rank_explanation` | doc-sync test + golden (risk order) + property (unknown không bao giờ xếp dưới reachable) + explanation test |
| R-16 | Canonical JSON/hash/time/duration từ chuẩn portable, sản phẩm sở hữu | `model` canonical (JCS/SHA-256/RFC3339/ISO8601) | determinism (cross-platform/locale) |
| R-17 | Assistant protocol hiện hành (MCP), executor-free, ghim một engagement | `ai` MCP host | unit + arch-lint (no executor) |
| R-18 | Rehearsal/simulated gán nhãn rõ, không hiện như thật; rõ gì cleared production | Module E labeling; gói tấn công mặc định rehearsal sau khi cài | unit + integration |
| R-19 | Bề mặt nhỏ, kiểm toán được (binary/route/job/migration) | arch-lint ngân sách | arch-lint (CI fail nếu vượt) |
| R-20 | Backfill/migration một-lần được gỡ sau khi dùng, không tích tụ | migration policy + arch-lint | arch-lint (phát hiện backfill hết hạn) |

---

## 3. Ghi chú về độ phủ

- **Cross-cutting (`INV-95..INV-105`)** được chứng minh bằng tổ hợp test ở nhiều module cộng với test cấp hệ thống (isolation, determinism, idempotency, leak).
- **`INV-74`** không tồn tại (bỏ trống có chủ đích); không ánh xạ.
- Mọi cổng governance (`INV-9`, `INV-73`, `INV-89`) có **type-level test**: cố gắng khởi tạo permit ngoài gate phải **không biên dịch được**, biến "quên kiểm tra" thành lỗi compile chứ không phải lỗi runtime (`INV-96`).
- Mọi tuyên bố phủ định ("clean/not-affected/fixed/not reachable") có **coverage-disclosure test** riêng khẳng định sản phẩm trả *inconclusive/incomplete* khi độ phủ thiếu (`INV-100`).
- Quyết định của chủ sở hữu ngày **2026-12-30** thêm hoặc thắt chặt điểm cưỡng chế ở các hàng `INV-31`, `INV-44`, `INV-67`, `INV-71`, `INV-73`, `INV-92`, `INV-93`, `INV-103`, `INV-104`, `R-15`, `R-18` (risk order có version với reachability unknown không làm tụt hạng; confidence bar theo claim kind chỉ được nâng; clearance offensive ba mức; production offensive chỉ qua team server; gói tấn công riêng đã ký; retention có mức sàn và audit khi rút ngắn).
