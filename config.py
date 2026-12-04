from fastapi import FastAPI
from api import users
from events import user_events


app = FastAPI()
app.include_router(users.router, tags=['Users'])