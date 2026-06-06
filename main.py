import sqlite3
import httpx
from datetime import datetime, timedelta
from typing import Optional
from fastapi import FastAPI, Depends, HTTPException, status, Query
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr
import jwt
from passlib.context import CryptContext

app = FastAPI()

DB_FILE = "restaurant.db"
SECRET_KEY = "super_secret_key_for_jwt"
ALGORITHM = "HS256"

GOOGLE_CLIENT_ID = "YOUR_GOOGLE_CLIENT_ID.apps.googleusercontent.com"
GOOGLE_CLIENT_SECRET = "YOUR_GOOGLE_CLIENT_SECRET"
GOOGLE_REDIRECT_URI = "http://127.0.0.1:8000/api/auth/google/callback"

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT,  -- Может быть NULL, если вход только через Google
            role TEXT NOT NULL CHECK (role IN ('chef', 'visitor')),
            google_id TEXT UNIQUE,
            avatar TEXT
        );
        """)
        conn.commit()

init_db()

def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

class UserRegister(BaseModel):
    email: EmailStr
    password: str
    role: str 

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str

class UserMeResponse(BaseModel):
    email: str
    role: str
    avatar: Optional[str] = None

def create_tokens(user_id: int, email: str, role: str):
    access_payload = {
        "sub": str(user_id),
        "email": email,
        "role": role,
        "exp": datetime.utcnow() + timedelta(minutes=15)
    }
    refresh_payload = {
        "sub": str(user_id),
        "email": email,
        "role": role,
        "exp": datetime.utcnow() + timedelta(days=7)
    }
    return {
        "access_token": jwt.encode(access_payload, SECRET_KEY, algorithm=ALGORITHM),
        "refresh_token": jwt.encode(refresh_payload, SECRET_KEY, algorithm=ALGORITHM)
    }

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Невалидный токен")


@app.post("/api/auth/register", response_model=TokenResponse)
def register(user_data: UserRegister, db=Depends(get_db)):
    if user_data.role not in ['chef', 'visitor']:
        raise HTTPException(status_code=400, detail="Допустимые роли: chef, visitor")
    
    hashed_password = pwd_context.hash(user_data.password)
    cur = db.cursor()
    try:
        cur.execute(
            "INSERT INTO users (email, password, role) VALUES (?, ?, ?);",
            (user_data.email, hashed_password, user_data.role)
        )
        user_id = cur.lastrowid
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Пользователь с таким email уже существует")
            
    return create_tokens(user_id, user_data.email, user_data.role)

@app.post("/api/auth/login", response_model=TokenResponse)
def login(user_data: UserLogin, db=Depends(get_db)):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE email = ?;", (user_data.email,))
    user = cur.fetchone()
        
    if not user or not user["password"] or not pwd_context.verify(user_data.password, user["password"]):
        raise HTTPException(status_code=400, detail="Неверный email или пароль")
        
    return create_tokens(user["id"], user["email"], user["role"])


@app.get("/api/auth/google/url")
def get_google_auth_url():
    scope = "https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email"
    url = (
        f"https://accounts.google.com/o/oauth2/v2/auth?"
        f"response_type=code&client_id={GOOGLE_CLIENT_ID}&"
        f"redirect_uri={GOOGLE_REDIRECT_URI}&scope={scope}"
    )
    return {"url": url}

@app.get("/api/auth/google/callback", response_model=TokenResponse)
async def google_callback(code: str = Query(...), db=Depends(get_db)):
    token_url = "https://oauth2.googleapis.com/token"
    data = {
        "code": code,
        "client_id": GOOGLE_CLIENT_ID,
        "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "grant_type": "authorization_code",
    }
    
    async with httpx.AsyncClient() as client:
        token_res = await client.post(token_url, data=data)
        if token_res.status_code != 200:
            raise HTTPException(status_code=400, detail="Ошибка обмена кода на токен")
        google_tokens = token_res.json()
        
        userinfo_url = "https://www.googleapis.com/oauth2/v1/userinfo"
        headers = {"Authorization": f"Bearer {google_tokens['access_token']}"}
        userinfo_res = await client.get(userinfo_url, headers=headers)
        if userinfo_res.status_code != 200:
            raise HTTPException(status_code=400, detail="Ошибка получения профиля Google")
        
        google_user = userinfo_res.json()

    email = google_user.get("email")
    google_id = google_user.get("id")
    avatar = google_user.get("picture")

    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE google_id = ? OR email = ?;", (google_id, email))
    user = cur.fetchone()

    if not user:
        cur.execute(
            "INSERT INTO users (email, role, google_id, avatar) VALUES (?, 'visitor', ?, ?);",
            (email, google_id, avatar)
        )
        db.commit()
        user_id = cur.lastrowid
        user_role = "visitor"
    else:
        user_id = user["id"]
        user_role = user["role"]
        if not user["google_id"]:
            cur.execute("UPDATE users SET google_id = ?, avatar = ? WHERE id = ?;", (google_id, avatar, user_id))
            db.commit()

    return create_tokens(user_id, email, user_role)


@app.get("/me/", response_model=UserMeResponse)
def get_me(current_user=Depends(get_current_user), db=Depends(get_db)):
    cur = db.cursor()
    cur.execute("SELECT email, role, avatar FROM users WHERE id = ?;", (int(current_user["sub"]),))
    user = cur.fetchone()
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    return dict(user)