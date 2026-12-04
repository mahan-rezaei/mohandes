from pydantic import BaseModel, EmailStr
from datetime import datetime


class UserBase(BaseModel):
    full_name: str
    username: str
    email: EmailStr


class UserCreate(UserBase):
    password: str


class UserRead(UserBase):
    id: int
    created_at: datetime
    updated_at: datetime


class UserVerify(BaseModel):
    code: str


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class RefreshToken(BaseModel):
    refresh_token: str


class UserChangePassword(BaseModel):
    old_password: str
    password: str
    confirm_password: str


class ProfileRead(BaseModel):
    id: int
    bio: str | None

    user: UserRead
    created_at: datetime
    updated_at: datetime