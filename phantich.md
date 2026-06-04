# PHẦN 1: THIẾT KẾ KIẾN TRÚC HỆ THỐNG ỦY QUYỀN VÀ THU HỒI PHIÊN (TOKEN-BASED AUTHENTICATION)

## 1. Chiến lược quản lý trạng thái và lưu trữ "Revoke"

Để hỗ trợ cơ chế Stateless của JWT nhưng vẫn quản lý được nhiều thiết bị và thu hồi quyền tức thì, hệ thống áp dụng chiến lược lưu trữ kết hợp giữa bộ nhớ mã nguồn và Cơ sở dữ liệu:

* **Mô hình quản lý đa thiết bị:** Mỗi khi đăng nhập, Client bắt buộc phải gửi kèm một mã định danh thiết bị (`deviceId`). Hệ thống quản lý các phiên làm việc trong Database thông qua bảng lưu trữ Token với các trường thông tin cốt lõi: `id`, `user_id`, `device_id`, `refresh_token`, `is_revoked` (boolean), và `expiry_date`.
* **Cơ chế kiểm tra trạng thái (Validation):**
    * **Với Access Token:** Xác thực Stateless hoàn toàn dựa trên việc giải mã và kiểm tra chữ ký số tại `JwtAuthFilter` ở mỗi request để tối ưu hiệu năng, giảm tải cho Database.
    * **Với Refresh Token:** Khi Client gọi API `/refresh` hoặc các API `/revoke`, hệ thống sẽ truy vấn Database theo cặp `(userId, deviceId)` để kiểm tra trạng thái của trường `is_revoked`. Nếu `is_revoked = true`, phiên làm việc đó lập tức bị coi là vô hiệu.

---

## 2. Hướng dẫn vẽ Sơ đồ luồng (Sequence Diagram)

Bạn có thể sử dụng các công cụ như **Mermaid.live**, **Draw.io** hoặc **Figma** để trực quan hóa sơ đồ dựa trên các bước tuần tự được thiết kế chính xác theo logic mã nguồn dưới đây.

### Kịch bản 1: Đăng nhập cấp cặp Token (Multi-device)
Sơ đồ mô tả luồng cấp phát quyền truy cập riêng biệt cho từng thiết bị:
1. **Client $\rightarrow$ Server:** Client gửi yêu cầu `POST /api/auth/register` hoặc `POST /api/auth/login` kèm `username`, `password`, và `deviceId`.
2. **Server xử lý:** `Spring Security` thực hiện xác thực thông tin tài khoản thông qua Database.
3. **Server xử lý:** Nếu thông tin chính xác, hệ thống sinh ra một cặp Token:
    * `Access Token`: Chứa thông tin người dùng và quyền hạn (`ROLE_USER` / `ROLE_ADMIN`), dùng cho các request Stateless tiếp theo.
    * `Refresh Token`: Chuỗi định danh duy nhất được cấu hình riêng cho `deviceId` đó.
4. **Server $\rightarrow$ DB:** Hệ thống lưu trữ (hoặc cập nhật nếu trùng mã thiết bị) `Refresh Token` vào Database gắn với `deviceId` hiện tại, mặc định đặt trạng thái `revoked = false`.
5. **Server $\rightarrow$ Client:** Trả về cặp Token cùng mã phản hồi `200 OK`.

### Kịch bản 2: Dùng Refresh Token đổi Access Token mới
Sơ đồ mô tả luồng tự động gia hạn khi Access Token hết hạn:
1. **Client $\rightarrow$ Server:** Client gửi request `POST /api/auth/refresh` kèm theo `Refresh Token` và `deviceId`.
2. **Server $\rightarrow$ DB:** `JwtAuthFilter` trích xuất thông tin và thực hiện truy vấn Database dựa trên `deviceId` để kiểm tra bản ghi Token tương ứng.
3. **Kiểm tra ngoại lệ (Bẫy dữ liệu):**
    * *Trường hợp bị thu hồi:* Nếu hệ thống phát hiện trường `revoked == true`, request bị chặn đứng ngay lập tức và trả về mã lỗi **`403 Forbidden`**.
    * *Trường hợp hợp lệ:* Nếu Token chưa bị thu hồi và còn trong thời hạn sử dụng, hệ thống tiến hành sinh một `Access Token` mới.
4. **Server $\rightarrow$ Client:** Trả về `Access Token` mới kèm mã phản hồi `200 OK`.

### Kịch bản 3: Tiến trình Revoke Token ("Nút bấm hoảng loạn")
Sơ đồ mô tả 3 nhánh xử lý thu hồi quyền truy cập tùy theo đối tượng thao tác:

* **Nhánh 1: Người dùng thu hồi một thiết bị hiện tại**
    * Client gửi request `POST /api/auth/revoke` kèm `deviceId`.
    * Server tìm bản ghi Token tương ứng trong DB và cập nhật trường `revoked = true`. Trả về `200 OK`. Thiết bị này mất khả năng gia hạn Access Token.
* **Nhánh 2: Người dùng thu hồi tất cả thiết bị (Đăng xuất từ xa)**
    * User gửi request `POST /api/auth/revokeAllDevices`.
    * Server quét toàn bộ các bản ghi Token có liên kết với `userId` hiện tại trong DB và đồng loạt cập nhật `revoked = true`. Trả về `200 OK`. Toàn bộ thiết bị cũ bị vô hiệu hóa ngay lập tức.
* **Nhánh 3: Admin ép buộc thu hồi toàn bộ phiên làm việc của nhân viên**
    * Admin gọi API `POST /api/auth/admin/revoke/{userId}`.
    * `Spring Security` kiểm tra phân quyền thông qua `@PreAuthorize("hasRole('ADMIN')")`.
    * Sau khi xác thực quyền `ROLE_ADMIN`, Server quét toàn bộ Token của `userId` bị chỉ định trong DB, chuyển trạng thái tất cả thành `revoked = true`. Trả về `200 OK`. Toàn bộ phiên làm việc của nhân viên bị hủy bỏ tức thì trên mọi thiết bị.

---

## 3. Bản đồ xử lý và phản hồi ngoại lệ (Edge Cases)

Để hệ thống hoạt động ổn định và không bị crash, chuỗi Filter của Spring Security kết hợp với `JwtAuthenticationEntryPoint` được cấu hình để bắt các ngoại lệ và trả về định dạng lỗi chuẩn HTTP:

| Tình huống ngoại lệ (Edge Case) | Cơ chế phát hiện và xử lý | Mã lỗi HTTP |
| :--- | :--- | :--- |
| **Client dùng Access Token đã hết hạn** | `JwtAuthFilter` bắt ngoại lệ `ExpiredJwtException` | **`401 Unauthorized`** |
| **Hacker/User dùng Refresh Token đã bị hủy** | Hệ thống kiểm tra Database thấy trường `revoked == true` | **`403 Forbidden`** |
| **Token gửi lên sai định dạng hoặc sai chữ ký** | Filter bắt ngoại lệ `SignatureException` / `MalformedJwtException` | **`401 Unauthorized`** |

---