# Technical Implementation Plan: Workspace Security Scan

**Spec:** `specs/001-workspace-security-scan/spec.md` | **Status:** Approved

## 1. Kiến trúc

```mermaid
flowchart LR
  UI[React UI] --> APP[src-tauri: lệnh và sự kiện]
  APP --> CORE[warden-core: quét, điểm, version]
  CORE --> GL[gitleaks] & OSV[osv-scanner] & GIT[git]
  CORE --> DB[(SQLite)]
  APP -. chỉ khi bấm AI deep scan .-> AI[src-tauri/ai.rs]
  AI -. nội dung đã che .-> CLI[claude / gemini CLI]
```

`warden-core` không có mã AI và không thể gọi ngược lên `ai.rs`. Xóa `ai.rs` cùng nút bấm của nó, app vẫn build và quét bình thường.

```text
crates/warden-core/src/  discover.rs  secrets.rs  gitignore.rs  config.rs  deps.rs
                         scan.rs (hàng đợi, tiến độ, version)  store.rs  lib.rs (kiểu, điểm)
src-tauri/src/           main.rs  ai.rs
src/                     App.tsx  pages/{Repos,AddRepos,ScanStatus,Detail,Agents,Information,Settings}.tsx
                         report.ts  i18n.ts  locales/{en,vi}.ts
rules/                   secrets.toml  internal.toml  gitignore.json
```

## 2. Công nghệ
- **Đã có trên máy:** Rust 1.100, Node 24, gitleaks 8.30.1, Git, WebView2. **Cần cài:** `Google.OSVScanner` qua winget; từ bản 0.2 thêm Opengrep 2.2.
- **Rust:** `tauri` 2.x (3.0 còn alpha), `tauri-plugin-dialog`, `serde`, `serde_json`, `rusqlite` (bundled), `blake3`.
- **Frontend:** React, TypeScript, Vite, Vitest, CSS thường.

## 3. Dữ liệu và hợp đồng

Lưu tại `data/warden.db` trong repo Warden (xem mục 7; bản 0.1 dùng `%APPDATA%\warden`):

| Bảng | Nội dung chính |
|---|---|
| `repos` | đường dẫn, có Git không, remote, có trong danh sách hay không, `state_hash` của lần quét xong gần nhất |
| `scans` | repo, version, trạng thái, điểm, thời gian từng bước |
| `findings` | repo, rule, mức độ, CWE, vị trí, bằng chứng đã che, dấu vân tay, trạng thái, lý do, lần thấy đầu và cuối |
| `ai_notes` | nhận định AI, tách hẳn khỏi `findings` |
| `settings` | ngôn ngữ, từ khóa nội bộ, bật/tắt kiểm tra thư viện |

```ts
type Step = "secrets" | "history" | "internal" | "gitignore" | "config" | "deps";
type Progress = { repoId: number; status: "queued" | "scanning" | "done" | "incomplete"; step: Step | null; pct: number };
type Badge = { state: "safe" | "attention" | "incomplete" | "never"; version: string | null; score: number | null };
```

**Cách làm các phần chính:**
- **Secret:** `gitleaks git` cho lịch sử, `gitleaks dir` cho file hiện tại, kết quả đọc qua stdout nên không chạm ổ đĩa. Giá trị thật được đổi ngay thành `[REDACTED <rule>, <n> chars]` và một dấu vân tay `blake3` có khóa riêng của máy. File đã bị `.gitignore` chặn không tính là lộ.
- **Thông tin nội bộ:** cũng chạy bằng gitleaks với `internal.toml`, không viết thêm bộ quét regex.
- **.gitignore:** hỏi thẳng `git check-ignore` bằng danh sách tên file mẫu, không tự viết bộ phân tích cú pháp.
- **Phát hiện thay đổi:** `state_hash` gộp mọi ref, `git status`, dung lượng và giờ sửa của file đang thay đổi, bộ rule và phiên bản scanner. Thư mục chưa có Git dùng danh sách file, dung lượng, giờ sửa. Lấy trước khi quét, nên thay đổi trong lúc quét sẽ được bắt ở lần sau.
- **% ước tính:** gitleaks không báo tiến độ, nên % của mỗi bước tính theo thời gian lần quét trước (lần đầu: theo dung lượng `.git`), giữ ở 95% của bước cho đến khi bước đó xong thật.
- **Điểm:** 100 trừ Critical 25, High 10, Medium 4, Low 1; còn Critical mở thì tối đa 49. Key đúng định dạng nhà cung cấp còn trong code là Critical, chỉ còn trong lịch sử là High, `generic-api-key` là Medium, thiếu mẫu `.gitignore` là Low.
- **Đa ngôn ngữ:** `vi.ts` có kiểu `typeof en`, nên thiếu một câu dịch là lỗi biên dịch. Core chỉ trả mã rule, không trả câu chữ. Mô tả rule có sẵn của gitleaks giữ tiếng Anh.
- **AI:** Claude chạy `claude -p --tools "" --strict-mcp-config --no-session-persistence --json-schema ...`; Gemini chạy `--approval-mode plan -o json`. Chạy trong thư mục tạm trống, nội dung qua stdin, và qua `gitleaks stdin` trước khi gửi. Nếu không khóa được hết công cụ của Gemini thì chỉ bật Claude và báo bạn.

## 4. Đã cắt bớt (ponytail)

| Bỏ | Thay bằng | Thêm lại khi |
|---|---|---|
| CLI riêng | Test tích hợp của `warden-core` | Cần chạy trong CI |
| Quét chỉ commit mới | Quét lại cả repo đã đổi; repo chậm nhất đo được 40 giây | Có repo quá 1 phút |
| Thư viện i18n, router, UI kit, tokio, regex | Vài dòng TypeScript, thread chuẩn của Rust, gitleaks | Có nhu cầu thật |
| Interface chung cho nhà cung cấp AI | Một hàm với hai nhánh | Có nhà cung cấp thứ ba |
| Đóng gói sẵn gitleaks trong app | Dùng bản đã cài; thiếu thì hướng dẫn lệnh cài | Đưa app cho người khác |

## 5. Rủi ro

| Rủi ro | Mức | Xử lý |
|---|---|---|
| Máy thiếu công cụ C++ MSVC mà Tauri khuyến nghị | Cao | Task 0.2 thử toolchain GNU có sẵn trước. Lỗi thì dừng, hỏi bạn trước khi thêm phần C++ vào Visual Studio |
| Nhiều báo nhầm (293 kết quả thô ở 23 repo, đa số `generic-api-key`) | Cao | Gộp theo dấu vân tay, Ignore hàng loạt có lý do; AI chỉ là hỗ trợ thêm |
| Một repo nhiều video có 45.833 file, 9,7 GB | Vừa | Bỏ qua file trên 5 MB và ghi giới hạn này trong báo cáo |
| Repo chứa câu lệnh lừa AI | Vừa | AI không có công cụ, kết quả sai schema bị bỏ, không đổi được điểm |
| % lần quét đầu kém chính xác | Thấp | Ghi nhãn "est."; lần sau dùng thời gian thật |

## 6. Thay đổi so với plan ban đầu

| Plan | Thực tế | Lý do |
|---|---|---|
| Claude và Gemini | Chỉ Claude | Gemini CLI tự bỏ `--approval-mode plan` trong thư mục chưa trust và máy chưa đăng nhập, nên không chứng minh được nó không dùng công cụ. Đúng điều kiện plan đã đặt |
| Low trừ 1 điểm mỗi phát hiện | Tổng Low trừ tối đa 20 | Repo có hàng trăm email mẫu bị 0 điểm như repo lộ key |
| Chưa nêu mức cho lỗ hổng thư viện | CVSS từ 9: High; từ 7 hoặc không rõ: Medium; dưới 7: Low; gói độc hại (`MAL-`): Critical | CVSS không cho biết code có dùng phần bị lỗi hay không |
| Mọi thư mục có `.git` là một repo | Bỏ qua `git worktree` nằm trong repo khác | Trùng lịch sử với repo chính |
| Đọc mọi file dưới 5 MB | Bỏ qua ảnh, video, file nhị phân | Phần lớn thời gian quét repo nhiều video là đọc media |
| Che bằng gitleaks trước khi gửi AI | Che cả file rồi mới cắt đoạn; che thêm mọi giá trị gán cho tên kiểu password, token; không gửi nội dung `.env*` và file key | Nửa private key và mật khẩu đơn giản không bị gitleaks nhận ra |
| AI xem mọi phát hiện | Từ Medium trở lên, tối đa 40, trừ lỗ hổng thư viện | Giới hạn chi phí; lỗ hổng thư viện là dữ kiện có sẵn |

Số đo trên workspace thật (34 repo và thư mục): quét toàn bộ 133 giây, kiểm tra thay đổi 7 giây.

## 7. Bản 0.2

| Phần | Cách làm |
|---|---|
| .NET | Gộp `obj/project.assets.json` với `PackageReference`, ghi thành `packages.config` tạm trong thư mục dữ liệu rồi đưa cho osv-scanner. Không chạy `dotnet`, vì lệnh đó chạy code build của repo |
| Lỗi trong code, dữ liệu máy | Opengrep 2.2 với bộ rule tự viết `rules/code.yml` (giấy phép của Semgrep không cho phân phối lại rule). Lần chạy nhanh theo dữ liệu trong từng file. Lần chạy qua nhiều file (`--enable-interfile`) chỉ có khi repo có đọc dữ liệu máy hoặc nhắc đến kho khóa, vì chậm hơn nhiều |
| Script bị che | `hidden.rs` tự giải mã bằng Rust, trong RAM, không chạy code. Bản đưa cho Opengrep được che secret trước và xóa ngay |
| Dữ liệu | `data/` cạnh `src-tauri/`, tìm bằng cách đi ngược từ file `.exe`; ngoài repo thì dùng `%APPDATA%\warden` |
| AI | Claude như cũ. Antigravity chạy bằng một file agent không có tool; Gemini CLI bị bỏ |

**Khác với plan đã duyệt:**

| Plan | Thực tế | Lý do |
|---|---|---|
| SQL injection là High | Medium | Rule thấy câu SQL được ghép chuỗi, không biết giá trị có đến từ người dùng hay không |
| Chỉ theo dữ liệu trong cùng một file | Theo được vài bước qua file khác với C#, JS/TS, Python; trong thư mục test chỉ trong cùng một file | Opengrep làm được; với test thì phần lớn là báo nhầm |
| `absolute-path` ở phase 8 | Ở phase 3, thông tin nội bộ | Chỉ cần tìm chuỗi, gitleaks đã làm |
| `hidden-code` ghi CWE-506 | "Warden recommendation" | CWE-506 là code độc hại; code bị che chưa chắc độc hại |

Số đo bản 0.2 trên workspace thật (35 repo và thư mục, có kiểm tra thư viện): quét toàn bộ 258 giây, kiểm tra thay đổi 10 giây, không repo nào bị thay đổi.
