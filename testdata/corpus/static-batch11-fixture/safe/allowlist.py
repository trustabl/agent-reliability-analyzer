ALLOWED_USERS = {"alice", "bob"}


def is_user_allowed(user_id):
    if user_id is None:
        return False
    return user_id in ALLOWED_USERS
