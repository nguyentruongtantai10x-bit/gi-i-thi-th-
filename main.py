import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import List, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlmodel import Field, Session, SQLModel, create_engine, delete, select

SECRET_KEY = "gam106-secret-key"
TOKEN_TTL = 1800
DEFAULT_PASSWORD = "Abc@123"

DB_PATH = "sqlite:///./students.db"
engine = create_engine(DB_PATH, echo=False)


class Teacher(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    msgv: str = Field(unique=True, index=True)
    name: str
    email: str = Field(unique=True)
    password_hash: str


class Class(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    code: str = Field(unique=True, index=True)
    name: str
    teacher_id: int = Field(foreign_key="teacher.id")


class Student(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    mssv: str = Field(unique=True, index=True)
    name: str
    email: str = Field(unique=True)
    dob: str
    class_id: int = Field(foreign_key="class.id")
    password_hash: str


class LoginIn(BaseModel):
    username: str
    password: str


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class ClassIn(BaseModel):
    code: str
    name: str


class ClassNameIn(BaseModel):
    name: str


class StudentIn(BaseModel):
    mssv: str
    name: str
    email: str
    dob: str


class StudentUpdate(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    dob: Optional[str] = None


class TransferIn(BaseModel):
    class_id: int


class ResetIn(BaseModel):
    pass


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 100_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 100_000)
        return hmac.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def create_token(payload: dict) -> str:
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = dict(payload)
    body["exp"] = int(time.time()) + TOKEN_TTL
    body_b64 = b64url(json.dumps(body, separators=(",", ":")).encode())
    signing_input = f"{header}.{body_b64}"
    sig = b64url(hmac.new(SECRET_KEY.encode(), signing_input.encode(), hashlib.sha256).digest())
    return f"{signing_input}.{sig}"


def decode_token(token: str) -> Optional[dict]:
    try:
        header, body, sig = token.split(".")
        signing_input = f"{header}.{body}"
        expected = b64url(hmac.new(SECRET_KEY.encode(), signing_input.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(b64url_decode(body))
        if payload.get("exp", 0) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def get_db():
    with Session(engine) as session:
        yield session


bearer = HTTPBearer(auto_error=False)
app = FastAPI(title="GAM106 - Student Management API")


def current_user(request: Request, cred: Optional[HTTPAuthorizationCredentials] = Depends(bearer), db: Session = Depends(get_db)):
    token = cred.credentials if cred else request.cookies.get("access_token")
    payload = decode_token(token) if token else None
    if not payload or "sub" not in payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Chua dang nhap")
    kind = payload.get("type")
    model = Teacher if kind == "teacher" else Student
    user = db.get(model, int(payload["sub"]))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Khong tim thay nguoi dung")
    return user, kind


def teacher_only(auth=Depends(current_user)):
    user, kind = auth
    if kind != "teacher":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Chi giao vien duoc phep")
    return user


def student_only(auth=Depends(current_user)):
    user, kind = auth
    if kind != "student":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Chi sinh vien duoc phep")
    return user


def class_out(c):
    return {"id": c.id, "code": c.code, "name": c.name, "teacher_id": c.teacher_id}


def student_out(s):
    return {"id": s.id, "mssv": s.mssv, "name": s.name, "email": s.email, "dob": s.dob, "class_id": s.class_id}


def teacher_out(t):
    return {"id": t.id, "msgv": t.msgv, "name": t.name, "email": t.email}


@app.on_event("startup")
def startup():
    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        if session.exec(select(Teacher)).first():
            return
        t1 = Teacher(msgv="GV001", name="Giang vien A", email="gv1@example.com", password_hash=hash_password(DEFAULT_PASSWORD))
        t2 = Teacher(msgv="GV002", name="Giang vien B", email="gv2@example.com", password_hash=hash_password(DEFAULT_PASSWORD))
        session.add_all([t1, t2])
        session.flush()
        c1 = Class(code="GAM106", name="Lop A", teacher_id=t1.id)
        c2 = Class(code="GAM107", name="Lop B", teacher_id=t1.id)
        c3 = Class(code="GAM108", name="Lop C", teacher_id=t2.id)
        session.add_all([c1, c2, c3])
        session.flush()
        session.add_all([
            Student(mssv=f"SV{i:03d}", name=f"Sinh vien {i}", email=f"sv{i}@example.com",
                    dob="2000-01-01", class_id=c1.id if i <= 6 else c2.id,
                    password_hash=hash_password(DEFAULT_PASSWORD))
            for i in range(1, 11)
        ])
        session.commit()


@app.post("/login")
def login(data: LoginIn, response: Response, db: Session = Depends(get_db)):
    teacher = db.exec(select(Teacher).where(Teacher.msgv == data.username)).first()
    if teacher and verify_password(data.password, teacher.password_hash):
        token = create_token({"sub": str(teacher.id), "type": "teacher"})
        response.set_cookie("access_token", token, httponly=True, samesite="lax")
        return {"message": "Dang nhap thanh cong", "user_type": "teacher"}
    student = db.exec(select(Student).where(Student.mssv == data.username)).first()
    if student and verify_password(data.password, student.password_hash):
        token = create_token({"sub": str(student.id), "type": "student"})
        response.set_cookie("access_token", token, httponly=True, samesite="lax")
        return {"message": "Dang nhap thanh cong", "user_type": "student"}
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sai tai khoan hoac mat khau")


@app.post("/logout")
def logout(response: Response):
    response.delete_cookie("access_token")
    return {"detail": "Da dang xuat"}


@app.get("/me")
def me(auth=Depends(current_user)):
    user, kind = auth
    return {
        "id": user.id, "name": user.name, "email": user.email,
        "mssv": getattr(user, "mssv", None), "msgv": getattr(user, "msgv", None),
        "type": kind,
    }


@app.put("/change-password")
def change_password(data: PasswordChange, auth=Depends(current_user), db: Session = Depends(get_db)):
    user, _ = auth
    if not verify_password(data.current_password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Mat khau hien tai sai")
    user.password_hash = hash_password(data.new_password)
    db.add(user)
    db.commit()
    return {"detail": "Da doi mat khau"}


@app.get("/classes")
def list_classes(user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    return [class_out(c) for c in db.exec(select(Class).where(Class.teacher_id == user.id)).all()]


@app.post("/classes")
def create_class(data: ClassIn, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    if db.exec(select(Class).where(Class.code == data.code)).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Ma lop da ton tai")
    item = Class(code=data.code, name=data.name, teacher_id=user.id)
    db.add(item)
    db.commit()
    db.refresh(item)
    return class_out(item)


@app.put("/classes/{class_id}")
def update_class(class_id: int, data: ClassNameIn, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    item = db.get(Class, class_id)
    if not item or item.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Khong tim thay lop")
    item.name = data.name
    db.add(item)
    db.commit()
    return class_out(item)


@app.delete("/classes/{class_id}")
def delete_class(class_id: int, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    item = db.get(Class, class_id)
    if not item or item.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Khong tim thay lop")
    if db.exec(select(Student).where(Student.class_id == class_id)).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Lop con sinh vien")
    db.exec(delete(Class).where(Class.id == class_id))
    db.commit()
    return {"detail": "Da xoa lop"}


@app.get("/classes/{class_id}/students")
def list_students(class_id: int, search: Optional[str] = None, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    item = db.get(Class, class_id)
    if not item or item.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Khong tim thay lop")
    query = select(Student).where(Student.class_id == class_id)
    if search:
        query = query.where((Student.mssv.contains(search)) | (Student.name.contains(search)))
    return [student_out(s) for s in db.exec(query).all()]


@app.post("/classes/{class_id}/students")
def add_student(class_id: int, data: StudentIn, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    item = db.get(Class, class_id)
    if not item or item.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Khong tim thay lop")
    if db.exec(select(Student).where(Student.mssv == data.mssv)).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MSSV da ton tai")
    student = Student(mssv=data.mssv, name=data.name, email=data.email, dob=data.dob,
                      class_id=class_id, password_hash=hash_password(DEFAULT_PASSWORD))
    db.add(student)
    db.commit()
    db.refresh(student)
    return student_out(student)


@app.put("/students/{student_id}")
def update_student(student_id: int, data: StudentUpdate, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    student = db.get(Student, student_id)
    class_obj = db.get(Class, student.class_id) if student else None
    if not student or not class_obj or class_obj.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Khong tim thay sinh vien")
    if data.name is not None:
        student.name = data.name
    if data.email is not None:
        student.email = data.email
    if data.dob is not None:
        student.dob = data.dob
    db.add(student)
    db.commit()
    return student_out(student)


@app.post("/students/{student_id}/transfer")
def transfer_student(student_id: int, data: TransferIn, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    student = db.get(Student, student_id)
    target = db.get(Class, data.class_id)
    if not student or not target or target.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Khong tim thay sinh vien hoac lop")
    current = db.get(Class, student.class_id)
    if not current or current.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Khong duoc phep")
    student.class_id = data.class_id
    db.add(student)
    db.commit()
    return student_out(student)


@app.post("/students/{student_id}/reset-password")
def reset_password(student_id: int, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    student = db.get(Student, student_id)
    class_obj = db.get(Class, student.class_id) if student else None
    if not student or not class_obj or class_obj.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Khong tim thay sinh vien")
    student.password_hash = hash_password(DEFAULT_PASSWORD)
    db.add(student)
    db.commit()
    return {"detail": f"Mat khau da dat lai thanh {DEFAULT_PASSWORD}"}


@app.delete("/students/{student_id}")
def delete_student(student_id: int, user: Teacher = Depends(teacher_only), db: Session = Depends(get_db)):
    student = db.get(Student, student_id)
    class_obj = db.get(Class, student.class_id) if student else None
    if not student or not class_obj or class_obj.teacher_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Khong tim thay sinh vien")
    db.exec(delete(Student).where(Student.id == student_id))
    db.commit()
    return {"detail": "Da xoa sinh vien"}


@app.get("/students/me/class")
def my_class(user: Student = Depends(student_only), db: Session = Depends(get_db)):
    class_obj = db.get(Class, user.class_id)
    teacher = db.get(Teacher, class_obj.teacher_id) if class_obj else None
    return {"class": class_out(class_obj) if class_obj else None, "teacher": teacher_out(teacher) if teacher else None}


@app.get("/students/me/classmates")
def classmates(user: Student = Depends(student_only), db: Session = Depends(get_db)):
    rows = db.exec(select(Student).where(Student.class_id == user.class_id)).all()
    return [{"mssv": row.mssv, "name": row.name} for row in rows]
