from sqlmodel import SQLModel, Field, Relationship
from datetime import datetime, timedelta
import string
import secrets


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    full_name: str = Field(max_length=258)
    username: str = Field(max_length=128, index=True, unique=True)
    email: str = Field(unique=True, index=True)
    password: str

    is_verified: bool = Field(default=False, nullable=True)

    profile: "Profile" = Relationship(back_populates="user", cascade_delete=True)

    created_at: datetime = Field(default_factory=datetime.now)
    updated_at: datetime = Field(default_factory=datetime.now)


class Profile(SQLModel, table=True):
    id: int = Field(default=None, primary_key=True)
    bio: str = Field(max_length=258, nullable=True)
    image: str | None = Field(default=None, nullable=True)

    user_id: int = Field(foreign_key="user.id", unique=True, ondelete="CASCADE")
    user: "User" = Relationship(back_populates="profile")

    created_at: datetime = Field(default_factory=datetime.now)
    updated_at: datetime = Field(default_factory=datetime.now)


class OTP(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str
    code: str
    expires_at: datetime
    is_used: bool = False

    created_at: datetime = Field(default_factory=datetime.now)

    @classmethod
    def generate(cls, email: str, length=4):
        digits = string.digits
        code = ''.join(secrets.choice(digits) for _ in range(length))

        return cls(email=email, code=code, expires_at=datetime.now() + timedelta(minutes=5))
        

    def is_expired(self):
        return datetime.now() > self.expires_at
