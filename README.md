# GAM106 - Đề thi thử 1

Backend quản lý Giảng viên - Lớp học - Sinh viên. Python/FastAPI + SQLite.

## Chạy

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```

Swagger: http://localhost:8000/docs

## Tài khoản mẫu

| Vai trò | Đăng nhập bằng | Mã | Mật khẩu |
|---|---|---|---|
| Giảng viên | MSGV | GV001, GV002 | Abc@123 |
| Sinh viên | MSSV | SV001 ... SV010 | Abc@123 |

Dữ liệu khởi tạo tự động: 2 giảng viên, 3 lớp, 10 sinh viên.

## Xác thực

- `POST /login` trả thông tin người dùng, **không trả token trong body**.
- JWT được ghi vào cookie `HttpOnly` (`SameSite=Lax`). JavaScript không đọc được token.
- Swagger "Try it out" gửi cookie tự động, không cần dán token.
- Muốn thử bằng header: `Authorization: Bearer <token>` (token lấy từ cookie trong DevTools).
- `POST /logout` xóa cookie.

## API

Chung (cần đăng nhập):

| Method | Endpoint | Chức năng |
|---|---|---|
| POST | /login | Đăng nhập |
| POST | /logout | Đăng xuất |
| GET | /me | Thông tin cá nhân |
| PUT | /change-password | Đổi mật khẩu (cần mật khẩu hiện tại) |

Giảng viên:

| Method | Endpoint | Chức năng |
|---|---|---|
| GET | /classes | Lớp mình phụ trách |
| POST | /classes | Tạo lớp |
| PUT | /classes/{id} | Đổi tên lớp |
| DELETE | /classes/{id} | Xóa lớp (chỉ khi hết sinh viên) |
| GET | /classes/{id}/students?search= | Danh sách sinh viên, tìm theo MSSV/họ tên |
| POST | /classes/{id}/students | Thêm sinh viên |
| PUT | /students/{id} | Sửa họ tên, ngày sinh, email |
| POST | /students/{id}/transfer | Chuyển lớp (cùng giảng viên) |
| DELETE | /students/{id} | Xóa sinh viên |
| POST | /students/{id}/reset-password | Reset về Abc@123 |

Sinh viên:

| Method | Endpoint | Chức năng |
|---|---|---|
| GET | /students/me/class | Lớp và giảng viên phụ trách |
| GET | /students/me/classmates | Bạn cùng lớp (MSSV, họ tên) |

## Bảo mật

- Mật khẩu lưu dạng băm PBKDF2-SHA256, salt riêng từng tài khoản.
- Không API nào trả về mật khẩu hay `password_hash`.
- Giảng viên chỉ thao tác được lớp/sinh viên của mình; sinh viên bị chặn khỏi API giảng viên (403).
