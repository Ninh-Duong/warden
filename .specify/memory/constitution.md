# Warden Constitution

1. **Code là sản phẩm chính, AI là phần mở rộng.** Mọi tính năng quét, chấm điểm, version, báo cáo chạy đủ khi không có AI nào. Phần quét không được phụ thuộc phần AI; trình biên dịch chặn điều này vì chúng nằm ở hai crate.
2. **Không ghi vào repo được quét.** Chỉ chạy lệnh Git đọc.
3. **Secret thật chỉ nằm trong RAM.** Database, log, báo cáo, giao diện và AI chỉ thấy bản đã che.
4. **Quét lỗi không được hiện là an toàn.**
5. **Spec là nguồn sự thật duy nhất;** mỗi task trỏ về một FR hoặc AC.
6. **Ponytail:** dùng thứ có sẵn trước, ít file, ít thư viện. Chỗ cố ý làm đơn giản phải có comment `ponytail:` ghi giới hạn và cách nâng cấp.
