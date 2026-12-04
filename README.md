# GAM106 - Đề thi thử 1

Chạy:
```
pip install -r requirements.txt
uvicorn main:app --reload
```

Swagger: http://localhost:8000/docs

Đăng nhập:
- Giảng viên: GV001 / Abc@123
- Sinh viên: SV001 / Abc@123

Token lưu trong cookie HttpOnly. Có thể dùng nút Authorize trong Swagger với access_token trả về từ /login.
