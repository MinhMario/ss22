from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from database import get_db
from schemas import RegisterRequest, LoginRequest, RegisterResponse, TokenResponse, ProfileResponse
from security import decode_access_token
import service

router = APIRouter(prefix="/api", tags=["Auth"])

# tokenUrl chỉ dùng để Swagger UI hiển thị nút "Authorize", không ảnh hưởng logic
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/login")


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, db: Session = Depends(get_db)):
    user = service.register_user(db, body)
    return user


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)):
    access_token = service.login_user(db, body)
    return TokenResponse(access_token=access_token, token_type="bearer")


@router.get("/profile", response_model=ProfileResponse)
def profile(token: str = Depends(oauth2_scheme)):
    try:
        payload = decode_access_token(token)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    username = payload.get("sub")
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return ProfileResponse(message=f"Welcome, {username}!")
