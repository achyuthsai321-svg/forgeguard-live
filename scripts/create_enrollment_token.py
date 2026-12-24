from sqlalchemy import select

from backend.app.agents import create_enrollment_token
from backend.app.database import SessionLocal
from backend.app.models import Role, User

db = SessionLocal()
try:
       admin = db.scalar(select(User).where(User.role == Role.ADMIN))
       if admin is None:
           raise SystemExit("Create an admin first")
       label = input("Endpoint label: ").strip()
       raw, record = create_enrollment_token(db, label, admin.id)
       print(f"Single-use token: {raw}")
       print(f"Expires: {record.expires_at.isoformat()}")
finally:
       db.close()
