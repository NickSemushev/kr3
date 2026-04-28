import os
import secrets
from datetime import datetime, timedelta
from contextlib import contextmanager

import jwt
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from passlib.context import CryptContext
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from database import get_db_connection, init_db

app = FastAPI()

init_db()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

security_basic = HTTPBasic()
security_bearer = HTTPBearer()

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

SECRET_KEY = "your-secret-key-change-in-production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

fake_users_db = {}

class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str

class Todo(BaseModel):
    id: int = None
    title: str
    description: str
    completed: bool = False

fake_todos_db = {}
todo_counter = 1

def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def authenticate_user(username: str, password: str):
    with get_db_connection() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not user:
            return False
        return verify_password(password, user["password"])

def auth_user(credentials: HTTPBasicCredentials = Depends(security_basic)):
    with get_db_connection() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (credentials.username,)).fetchone()
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        if not secrets.compare_digest(credentials.username, user["username"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        if not verify_password(credentials.password, user["password"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        return user

def create_access_token(data: dict, expires_delta: timedelta = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security_bearer)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

MODE = os.getenv("MODE", "DEV")
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "admin")

def auth_docs(credentials: HTTPBasicCredentials = Depends(security_basic)):
    correct_username = secrets.compare_digest(credentials.username, DOCS_USER)
    correct_password = secrets.compare_digest(credentials.password, DOCS_PASSWORD)
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials

@app.post("/register")
@limiter.limit("1/minute")
def register(request, user: User):
    with get_db_connection() as conn:
        existing = conn.execute("SELECT * FROM users WHERE username = ?", (user.username,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="User already exists")
        hashed = get_password_hash(user.password)
        conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", (user.username, hashed))
        conn.commit()
    return {"message": "New user created"}

@app.post("/login")
@limiter.limit("5/minute")
def login(request, user: User):
    with get_db_connection() as conn:
        db_user = conn.execute("SELECT * FROM users WHERE username = ?", (user.username,)).fetchone()
        if not db_user:
            raise HTTPException(status_code=404, detail="User not found")
        if not verify_password(user.password, db_user["password"]):
            raise HTTPException(status_code=401, detail="Authorization failed")
        access_token = create_access_token(data={"sub": user.username})
        return {"access_token": access_token, "token_type": "bearer"}

@app.get("/protected_resource")
def protected_resource(username: str = Depends(verify_token)):
    return {"message": "Access granted"}

ROLES_DB = {
    "admin": {"password": "admin_hash", "role": "admin"},
    "user": {"password": "user_hash", "role": "user"},
    "guest": {"password": "guest_hash", "role": "guest"},
}

def get_current_user_role(username: str = Depends(verify_token)):
    user_data = ROLES_DB.get(username)
    if not user_data:
        raise HTTPException(status_code=403, detail="User not found")
    return user_data["role"]

def role_required(required_role: str):
    def role_checker(role: str = Depends(get_current_user_role)):
        if role != required_role:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return role
    return role_checker

@app.get("/admin/resource")
def admin_resource(role: str = Depends(role_required("admin"))):
    return {"message": "Admin access granted"}

@app.get("/user/resource")
def user_resource(role: str = Depends(role_required("user"))):
    return {"message": "User access granted"}

@app.get("/guest/resource")
def guest_resource(role: str = Depends(role_required("guest"))):
    return {"message": "Guest access granted"}

@app.post("/todos")
def create_todo(todo: Todo):
    global todo_counter
    todo.id = todo_counter
    todo.completed = False
    fake_todos_db[todo_counter] = todo
    todo_counter += 1
    return todo

@app.get("/todos/{todo_id}")
def get_todo(todo_id: int):
    if todo_id not in fake_todos_db:
        raise HTTPException(status_code=404, detail="Todo not found")
    return fake_todos_db[todo_id]

@app.put("/todos/{todo_id}")
def update_todo(todo_id: int, todo: Todo):
    if todo_id not in fake_todos_db:
        raise HTTPException(status_code=404, detail="Todo not found")
    todo.id = todo_id
    fake_todos_db[todo_id] = todo
    return todo

@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    if todo_id not in fake_todos_db:
        raise HTTPException(status_code=404, detail="Todo not found")
    del fake_todos_db[todo_id]
    return {"message": "Todo deleted successfully"}

if MODE == "PROD":
    app.docs_url = None
    app.redoc_url = None
    app.openapi_url = None
else:
    from fastapi.openapi.docs import get_swagger_ui_html, get_redoc_html
    from fastapi.openapi.utils import get_openapi

    @app.get("/docs", include_in_schema=False)
    def custom_swagger_ui_html(auth=Depends(auth_docs)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False)
    def custom_openapi_json(auth=Depends(auth_docs)):
        return get_openapi(title="API", version="1.0", routes=app.routes)

    @app.get("/redoc", include_in_schema=False)
    def custom_redoc_html():
        raise HTTPException(status_code=404, detail="Not Found")