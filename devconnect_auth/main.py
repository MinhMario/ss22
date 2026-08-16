from fastapi import FastAPI
from database import engine, Base
import model  # import để SQLAlchemy nhận biết bảng User
from router import router

Base.metadata.create_all(bind=engine)

app = FastAPI(title="DevConnect Auth System")

app.include_router(router)


@app.get("/")
def root():
    return {"message": "DevConnect Auth System đang hoạt động"}
