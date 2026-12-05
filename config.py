from fastapi import FastAPI
from api import users
from events import user_events
from fastapi.staticfiles import StaticFiles


app = FastAPI()
app.include_router(users.router, tags=['Users'])

app.mount("/uploads", StaticFiles(directory="uploads"), name='uploads')