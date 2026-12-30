# Feature Specification: Workspace Security Scan

**Status:** Approved (0.2) | **Date:** 2026-12-29

## 1. Vấn đề
Người dùng có nhiều repo trên một máy Windows, cần biết repo nào không an toàn, vì sao, và cần tài liệu đủ rõ để AI bên repo đó tự sửa.

## 2. Kịch bản
- **S1, lần đầu:** bấm "Add repositories", chọn một thư mục, app liệt kê repo bên trong, người dùng tick những repo cần rồi bấm "Add and scan". Tiến độ hiện ngay trên dòng của từng repo.
- **S2, xong một repo:** không còn vấn đề đáng kể thì repo hiện `Safe · v2026.12.29`; còn thì hiện `Needs attention · v2026.12.29`.
- **S3, mở lại app:** repo không đổi giữ nguyên version. Repo có commit mới hoặc file thay đổi được tự quét lại.
- **S4, sửa lỗi:** copy báo cáo, dán sang AI bên repo, sửa, quét lại, phát hiện tự chuyển thành Fixed.
- **S5, quét sâu (tùy chọn):** đã kết nối Claude hoặc Antigravity thì chọn "Include AI Agent" khi quét, hoặc bấm "AI deep scan" ở một repo, để có thêm nhận định.
- **S6, hiểu cảnh báo:** bấm tên rule trong một cảnh báo để mở trang Information: phát hiện gì, vì sao ở mức đó, vi phạm quy định nào.

## 3. Yêu cầu chức năng

**Quét bằng code (chính, luôn có)**
- **FR-01:** Danh sách repo là của người dùng: repo đã thêm luôn hiện cùng kết quả gần nhất, kể cả khi thư mục không còn trên ổ đĩa. Khi thêm, app tìm mọi repo Git trong thư mục được chọn (kể cả repo lồng bên trong) và thư mục chưa có Git (gắn nhãn cảnh báo), rồi người dùng chọn. Chỉ người dùng mới bỏ được repo khỏi danh sách; có hoàn tác, kết quả vẫn được giữ và hiện lại khi thêm lại.
- **FR-29:** Không tick gì thì nút chính quét tất cả; tick một vài repo thì quét hoặc bỏ đúng những repo đó. Danh sách lọc được theo trạng thái, sắp xếp được theo tên, điểm, lần quét cuối, và giữ nguyên khi quay lại từ trang chi tiết.
- **FR-02:** Tìm secret trong file hiện tại và toàn bộ lịch sử Git, gộp trùng, ghi rõ "còn trong code" hay "chỉ còn trong lịch sử". Comment `gitleaks:allow` trong repo không tắt được cảnh báo.
- **FR-03:** Tìm thông tin nội bộ: IP private, domain nội bộ, đường dẫn máy cá nhân, email, và từ khóa riêng do người dùng thêm.
- **FR-04:** Kiểm tra `.gitignore` hai chiều: thiếu mẫu cần chặn theo stack, và chặn nhầm file quan trọng (lockfile, `.env.example`, migration, source). Báo file nhạy cảm đang bị track, hoặc từng commit rồi xóa.
- **FR-05:** Kiểm tra lỗ hổng thư viện từ lockfile, project .NET (`obj/project.assets.json` hoặc `PackageReference`) và Java (`pom.xml`, lockfile của Gradle). Cảnh báo khi thiếu lockfile. Phần khai báo nhưng không đọc được phiên bản phải báo rõ, repo không được `Safe`. Tắt được trong Settings.
- **FR-06:** Kiểm tra Docker và GitHub Actions: chạy bằng root, secret trong `ENV/ARG`, thiếu `.dockerignore`, Action chưa ghim hash, chèn dữ liệu PR vào lệnh shell, `pull_request_target` checkout code của PR, quyền quá rộng. Docker Compose: `docker.sock`, `privileged`, port database mở ra ngoài. Image không ghi phiên bản và script tải về chạy ngay, kể cả trong Bitbucket, GitLab, Azure Pipelines.
- **FR-07:** Mỗi phát hiện có mức nghiêm trọng, CWE, vị trí, bằng chứng đã che. Điểm repo 0 đến 100.

- **FR-20:** Tìm lỗi trong code C#, JavaScript/TypeScript, Python: SQL injection, chèn lệnh, XSS, tắt kiểm tra TLS, CORS mở, deserialize không an toàn, bật debug.
- **FR-21:** Tìm dữ liệu của máy bị gửi ra ngoài: theo dữ liệu từ chỗ đọc (thư mục user, `APPDATA`, registry, tên máy, đường dẫn tuyệt đối) đến chỗ gửi (HTTP, socket, response của API). Mọi thông tin của máy bị gửi đi đều từ High, kể cả thông tin không quan trọng. Chỉ đọc mà không gửi là Low.
- **FR-22:** Nhận ra script bị che hoặc đảo code; format và giải mã mà không chạy; quét lại bản đã giải. Không đọc được thì báo High và chờ người dùng xác nhận; file đổi nội dung thì hỏi lại.
- **FR-23:** Mật khẩu ghi thẳng trong file cấu hình, kể cả mật khẩu ngắn.

**Tiến độ quét** (không có trang riêng)
- **FR-08:** Mỗi repo hiện thanh % ước tính, bước đang chạy và trạng thái (Queued, Scanning, Done, Incomplete). Có % tổng và nút Stop.
- **FR-09:** % không bao giờ lùi và chỉ đạt 100% khi repo quét xong thật. Rời trang thì việc quét vẫn chạy.
- **FR-24:** App không tự chuyển trang khi quét. Một thanh tiến độ hiện ở cuối cửa sổ, trên mọi trang, trong lúc quét. Quét xong tốt thì báo kết quả rồi tự ẩn sau 5 giây; có repo Incomplete, lỗi hoặc bị dừng thì giữ thông báo đến khi người dùng đóng.

**Version và quét lại**
- **FR-10:** Repo quét xong được gắn version theo ngày, `v2026.12.29`; quét lần nữa trong ngày thành `v2026.12.29.2`.
- **FR-11:** Chỉ hiện `Safe` khi quét đủ mọi bước và không còn phát hiện mở từ Medium trở lên. Quét thiếu bước hiện `Incomplete`, không có version mới.
- **FR-12:** Mỗi lần mở app, so trạng thái hiện tại với lần quét trước (commit, nhánh, file đang sửa, bộ rule) và tự quét lại repo có thay đổi. Kiểm tra thư viện quá 7 ngày cũng được chạy lại, vì lỗ hổng mới xuất hiện cả khi code không đổi. Repo chưa quét lần nào thì chờ người dùng bấm quét.
- **FR-13:** Trạng thái phát hiện: Open, Ignored (bắt buộc lý do, chọn hàng loạt được), Rotated, Fixed. Key còn trong lịch sử không tự thành Fixed. Trang chi tiết cho biết lần quét này thêm và bớt phát hiện nào.

**Ngôn ngữ và báo cáo**
- **FR-14:** Giao diện và báo cáo mặc định tiếng Anh, đổi được sang tiếng Việt ngay trong app. Thêm ngôn ngữ mới chỉ cần thêm một file dịch.
- **FR-15:** Nút Copy report tạo Markdown gồm vai trò, yêu cầu tự xác minh, danh sách `F-001...`, cách xử lý, bảng kết quả cần trả về, và quy tắc không tự sửa lịch sử Git. Tên user, đường dẫn tuyệt đối, email và IP được che trong báo cáo.
- **FR-25:** Mỗi phát hiện ghi quy định chính thức bị vi phạm (CWE, OWASP Top 10:2025, CIS Docker, GitHub) kèm link; không có quy định tương ứng thì ghi "Warden recommendation".
- **FR-26:** Trang Information giải thích các mức cảnh báo, cách tính điểm, mọi rule (phát hiện gì, vì sao nguy hiểm, lý do của mức, cách sửa, báo nhầm hay gặp) và những gì app không quét.

**AI deep scan (phần mở rộng, mặc định tắt)**
- **FR-16:** Chỉ chạy khi người dùng bấm, hoặc chọn "Include AI Agent" khi bấm quét; lần tự quét khi mở app không bao giờ gọi AI. AI chạy sau khi phần code đã xong và đã lưu; AI lỗi không làm repo thành Incomplete. Không có AI thì app không báo lỗi và không mất tính năng nào ở trên.
- **FR-17:** AI phân loại phát hiện có sẵn (thật, báo nhầm, chưa chắc), gợi ý cách sửa, và đọc thêm các file cấu hình quan trọng.
- **FR-18:** Kết quả AI hiện ở mục riêng, ghi rõ là đánh giá của AI Agent nào, model nào, ngày nào, và không đổi điểm, trạng thái hay version. Người dùng tự quyết định bỏ qua phát hiện nào.
- **FR-19:** Nội dung gửi đi phải được che và kiểm tra lại; còn thấy secret thì không gửi. Đường dẫn tuyệt đối cũng được che.
- **FR-27:** Tab AI Agents quản lý kết nối Claude và Antigravity: trạng thái, phiên bản, model, kiểm tra kết nối mà không gửi prompt, và đồng ý gửi dữ liệu riêng cho từng agent. Agent phải bị khóa mọi công cụ đọc, ghi, chạy lệnh; không chứng minh được thì không bật.

**Dữ liệu**
- **FR-28:** Dữ liệu quét nằm trong `data/` của repo Warden và không bao giờ được commit. Dữ liệu cũ trong `%APPDATA%\warden` được chép sang một lần, bản cũ giữ nguyên.

## 4. Yêu cầu phi chức năng
- **Hiệu năng:** tối đa 4 repo cùng lúc. Mở app khi không có gì thay đổi: kiểm tra xong toàn bộ dưới 10 giây.
- **Riêng tư:** phần quét chính không gửi code đi đâu. Kiểm tra thư viện chỉ gửi tên và phiên bản gói lên OSV.dev.
- **Nền tảng:** Windows 11, WebView2 (máy đã có).

## 5. Ngoài phạm vi
Cấu hình Terraform và Kubernetes (chỉ tìm secret trong đó), tự sửa code, SARIF, pre-commit hook, quét theo lịch, theo dõi file liên tục khi app đang mở, macOS/Linux.

## 6. Tiêu chí nghiệm thu
- [ ] **AC-1:** Quét workspace thật tìm đủ mọi repo, gồm cả repo nằm trong thư mục con, và thư mục chưa có Git.
- [ ] **AC-2:** Secret mồi không xuất hiện trong database, log, báo cáo và nội dung gửi AI.
- [ ] **AC-3:** `git status` của mọi repo giống hệt trước khi quét.
- [ ] **AC-4:** Mỗi repo có % tăng dần, đạt 100% đúng lúc xong.
- [ ] **AC-5:** Repo sạch hiện `Safe · v<ngày>`; repo có key thì không; scanner hỏng thì hiện `Incomplete`.
- [ ] **AC-6:** Đóng rồi mở lại app: chỉ repo vừa sửa được quét lại, kể cả khi chỉ sửa file mà chưa commit.
- [ ] **AC-7:** Cài mới mở lên là tiếng Anh; đổi sang tiếng Việt thì toàn giao diện và báo cáo đổi theo, và được nhớ.
- [ ] **AC-8:** Gỡ cả `claude` lẫn `agy` khỏi máy, AC-1 đến AC-7 vẫn đạt.
- [ ] **AC-9:** Dán báo cáo sang một repo, sửa, quét lại: phát hiện thành Fixed và điểm tăng.
- [ ] **AC-10:** Mỗi rule có một mẫu phải báo và một mẫu không được báo.
- [ ] **AC-11:** Script bị che nhiều lớp được giải và quét lại mà không chạy; loại không giải được làm repo không `Safe`.
- [ ] **AC-12:** Báo cáo và nội dung gửi AI không chứa tên user, đường dẫn tuyệt đối, email của máy.
- [ ] **AC-13:** Mở app lần đầu sau khi nâng cấp: số repo, phát hiện và trạng thái giống hệt trước khi chuyển thư mục dữ liệu.
- [ ] **AC-14:** Mỗi rule đều có mục trong Information ở cả hai ngôn ngữ, và mức hiển thị khớp với engine.
