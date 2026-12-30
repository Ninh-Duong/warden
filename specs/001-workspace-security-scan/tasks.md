# Implementation Tasks: Workspace Security Scan

**Spec:** `specs/001-workspace-security-scan/spec.md` | **Plan:** `specs/001-workspace-security-scan/plan.md` | **Status:** 0.1 Complete, 0.2 Complete

Mỗi task viết test trước, thấy test đỏ, rồi mới làm cho xanh.

## Phase 0: Nền
- [x] **0.1** Tách Phần A đến D thành file speckit. *Kiểm tra:* đủ 4 file, mọi FR có task.
- [x] **0.2** Dựng khung Tauri 2 + React, build bằng GNU. *Kiểm tra:* file `.exe` mở được cửa sổ. **Điểm dừng nếu lỗi.**

## Phase 1: Các bộ quét (`crates/warden-core`)
- [x] **1.1** Kiểu dữ liệu, điểm, `store.rs`. *FR-07.* *Kiểm tra:* test điểm và lưu/đọc.
- [x] **1.2** `discover.rs`. *FR-01.* *Kiểm tra:* repo lồng nhau, chưa có commit, không Git, đường dẫn có dấu tiếng Việt.
- [x] **1.3** `secrets.rs`, `secrets.toml`, `internal.toml`: chạy gitleaks, che, gộp trùng. *FR-02, FR-03, AC-2.* *Kiểm tra:* key đã xóa còn trong lịch sử, `.env` đã ignore, secret mồi không có trong DB.
- [x] **1.4** `gitignore.rs`. *FR-04.* *Kiểm tra:* thiếu mẫu, chặn nhầm lockfile, `.env` bị track.
- [x] **1.5** `config.rs`. *FR-06.* *Kiểm tra:* một file đúng và một file sai cho mỗi luật.
- [x] **1.6** Cài osv-scanner, viết `deps.rs`. *FR-05.* *Kiểm tra:* lockfile có lỗ hổng đã biết, thiếu lockfile, mất mạng.

## Phase 2: Điều phối (`scan.rs`)
- [x] **2.1** Hàng đợi 4 luồng, giới hạn thời gian, Stop, dừng tiến trình con khi thoát app. *FR-08.* *Kiểm tra:* dừng giữa chừng không để sót tiến trình.
- [x] **2.2** Xử lý scanner thiếu, quá giờ, JSON hỏng thành `Incomplete`. *FR-11.*
- [x] **2.3** Vòng đời phát hiện và so sánh hai lần quét. *FR-13.* *Kiểm tra:* lần quét lỗi không đánh dấu Fixed.
- [x] **2.4** Version theo ngày và nhãn Safe. *FR-10, FR-11, AC-5.*
- [x] **2.5** `state_hash` và tự quét lại khi mở app. *FR-12, AC-6.* *Kiểm tra:* sửa file hai lần không commit, thêm nhánh, đổi rule, không đổi gì.
- [x] **2.6** Tính %. *FR-09, AC-4.* *Kiểm tra:* không lùi, chỉ 100% khi xong.

## Phase 3: Giao diện (dùng được trọn vẹn, chưa có AI)
- [x] **3.1** `i18n.ts`, `en.ts`, `vi.ts`. *FR-14, AC-7.*
- [x] **3.2** Trang Repos: điểm, nhãn, version, lọc theo chủ sở hữu, bật/tắt.
- [x] **3.3** Trang Processing: % từng repo, % tổng, bước đang chạy, Stop. *FR-08.*
- [x] **3.4** Trang Detail: lọc, Ignore hàng loạt, Rotated, thêm/bớt so với lần trước, mở trong VS Code. *FR-13.*
- [x] **3.5** `report.ts` và nút Copy report. *FR-15.* *Kiểm tra:* bản tiếng Anh và tiếng Việt, ký tự Markdown trong bằng chứng.
- [x] **3.6** Trang Settings: thư mục gốc, ngôn ngữ, từ khóa nội bộ, công cụ còn thiếu.
- [x] **3.7** Chạy thật trên workspace thật, nghiệm thu AC-1 đến AC-9 khi không có AI. **Bàn giao bản dùng được để bạn thử.**

## Phase 4: AI deep scan (phần mở rộng)
- [x] **4.1** `ai.rs`: nhận biết CLI, khóa công cụ, che và kiểm tra trước khi gửi. *FR-16, FR-19.* *Kiểm tra:* secret mồi thì hủy gửi; file mồi không bị AI đọc.
- [x] **4.2** Phân loại, đọc file cấu hình, lưu `ai_notes`. *FR-17, FR-18.* *Kiểm tra:* điểm, trạng thái, version không đổi sau khi AI chạy.
- [x] **4.3** Mục AI ở trang Detail và trong báo cáo; hỏi xác nhận trước lần gửi đầu tiên.
- [x] **4.4** Chạy lại AC-8.

# Bản 0.2

## Phase 5 (chặng A): bù case và sửa lỗi
- [x] **5.1** Trang Processing tự chuyển trang. *FR-24.*
- [x] **5.2** `deps.rs`: .NET, Java, `dependencies-not-checked`. *FR-05.*
- [x] **5.3** `config-password`, `sensitive-file-in-history`. *FR-04, FR-23.*
- [x] **5.4** `config.rs`: Compose, image, script tải về, `.dockerignore`, quyền của workflow, pipeline khác. *FR-06.*
- [x] **5.5** Thư mục `data/` và chuyển dữ liệu cũ. *FR-28, AC-13.*

## Phase 6 (chặng B): code và dữ liệu máy
- [x] **6.1** `code.rs`, `rules/code.yml` với Opengrep. *FR-20.*
- [x] **6.2** Phase "Local data": theo dữ liệu từ chỗ đọc đến chỗ gửi, script `.ps1`, `.bat`, `.sh`, script tự chạy. *FR-21.*
- [x] **6.3** `hidden.rs`: nhận ra, format, giải mã, quét lại, chờ xác nhận. *FR-22, AC-11.*
- [x] **6.4** Che đường dẫn, email, IP trong báo cáo và dữ liệu gửi AI. *AC-12.*
- [x] **6.5** Quét workspace thật, chỉnh báo nhầm, đo thời gian.

## Phase 7 (chặng C): AI Agents và giải thích
- [x] **7.1** Thử khóa công cụ của Antigravity bằng file mồi. **Điểm dừng: không qua thì khóa thẻ Antigravity.**
- [x] **7.2** `ai.rs`: hai agent, model, kiểm tra kết nối, đồng ý riêng. *FR-27.*
- [x] **7.3** Tab AI Agents; "Include AI Agent" khi quét; khối AI riêng trong Processing. *FR-16, FR-27.*
- [x] **7.4** `standards.ts`, nhãn nguồn, cột `model`. *FR-18, FR-25.*
- [x] **7.5** Trang Information. *FR-26, AC-14.*
- [x] **7.6** Nghiệm thu lại toàn bộ trên app thật.

## Phase 8: dễ dùng hơn
- [x] **8.1** Tab đầu tiên có thư mục, ô chọn repo, nút quét và tiến độ theo từng dòng; bỏ tab Processing (thay task 3.3 và 5.1). *FR-01, FR-08, FR-24.*
- [x] **8.2** Danh sách repo cố định thay cho danh sách suy ra từ thư mục: hộp thoại thêm repo, bỏ có hoàn tác, lọc, sắp xếp, giải thích rule ngay tại chỗ. *FR-01, FR-29.* *Kiểm tra:* `the_list_keeps_what_the_user_added`.
- [x] **8.3** Comment `gitleaks:allow` không ẩn được secret, trong kết quả lẫn nội dung gửi AI. *FR-02, FR-19.* *Kiểm tra:* `a_repository_cannot_silence_the_scan`.

## Kiểm thử tổng

- **Tự động:** `cargo test`, `cargo clippy`, `vitest`, `tsc`; nhóm Rust và nhóm frontend chạy song song. Repo mẫu được tạo trong thư mục tạm lúc chạy, để không commit secret giả vào `warden`.
- **Chạy thật:** mở app, quét workspace thật, so số phát hiện trong lịch sử với gitleaks chạy tay cùng cấu hình, và so `git status` trước/sau.
- **Quét lại:** đóng app, sửa một file trong repo thử nghiệm, mở lại, chỉ repo đó được quét.

Tôi không commit hay push nếu bạn chưa yêu cầu.
