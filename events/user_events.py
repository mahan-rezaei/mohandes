from sqlalchemy import event
from models.users import Profile, User


@event.listens_for(User, "after_insert")
def create_user_profile(mapper, connection, target):
    connection.execute(
        Profile.__table__.insert().values(
            user_id=target.id
        )
    )