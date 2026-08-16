from sqlalchemy.orm import Session
from fastapi import HTTPException, status

from model import User
from schemas import RegisterRequest, LoginRequest
from security import hash_password, verify_password, create_access_token


def register_user(db: Session, data: RegisterRequest) -> User:
    existed = db.query(User).filter(User.username == data.username).first()
    if existed is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username đã tồn tại",
        )

    new_user = User(
        username=data.username,
        hashed_password=hash_password(data.password),  # không bao giờ lưu password thô
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


def login_user(db: Session, data: LoginRequest) -> str:
    user = db.query(User).filter(User.username == data.username).first()

    invalid_credentials = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid username or password",
    )

    if user is None:
        raise invalid_credentials

    if not verify_password(data.password, user.hashed_password):
        raise invalid_credentials

    return create_access_token(username=user.username)
