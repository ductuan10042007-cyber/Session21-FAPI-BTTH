from fastapi import FastAPI, Depends, HTTPException, status

from sqlalchemy.orm import Session

from database import Base, engine, get_db

from models import User

from schemas import (
    RegisterRequest,
    LoginRequest,
    TokenResponse,
    UserResponse
)

from auth import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    oauth2_scheme
)


app = FastAPI(
    title="JWT Authentication API"
)


Base.metadata.create_all(
    bind=engine
)


@app.get("/")
def home():

    return {
        "message": "JWT Authentication API"
    }


@app.post(
    "/auth/register",
    response_model=UserResponse
)
def register(
    data: RegisterRequest,
    db: Session = Depends(get_db)
):

    existing_user = db.query(User).filter(
        User.email == data.email
    ).first()

    if existing_user:

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email đã tồn tại"
        )

    password_hash = hash_password(
        data.password
    )

    user = User(
        email=data.email,
        password_hash=password_hash
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


@app.post(
    "/auth/login",
    response_model=TokenResponse
)
def login(
    data: LoginRequest,
    db: Session = Depends(get_db)
):

    user = db.query(User).filter(
        User.email == data.email
    ).first()

    if not user:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không đúng"
        )

    password_correct = verify_password(
        data.password,
        user.password_hash
    )

    if not password_correct:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không đúng"
        )

    access_token = create_access_token(
        user_id=user.id,
        email=user.email
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }


@app.get(
    "/users/me",
    response_model=UserResponse
)
def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):

    payload = decode_access_token(token)

    email = payload.get("sub")

    user_id = payload.get("user_id")

    if email is None or user_id is None:

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ"
        )

    user = db.query(User).filter(
        User.id == user_id,
        User.email == email
    ).first()

    if not user:

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy người dùng"
        )

    return user