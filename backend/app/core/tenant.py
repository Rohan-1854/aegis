"""One validated principal per request session, reapplied on each transaction."""
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session


def _set_context(connection, user_id: str) -> None:
    if connection.dialect.name == "postgresql":
        connection.execute(select(func.set_config("aegis.user_id", user_id, True)))


def _restore_context(session, transaction, connection) -> None:
    _set_context(connection, session.info["aegis_user_id"])


def bind_identity(db: Session, user_id: str) -> None:
    """Call only after authentication or verified account creation.

    Never change tenants in an existing identity map. A new request gets a
    fresh Session, even when the underlying pooled connection is reused.
    """
    if not user_id:
        raise ValueError("Missing account identity")
    prior = db.info.get("aegis_user_id")
    if prior is not None:
        if prior != user_id:
            raise RuntimeError("A database session cannot change users")
        return
    db.info["aegis_user_id"] = user_id
    event.listen(db, "after_begin", _restore_context)
    if db.in_transaction():
        _set_context(db.connection(), user_id)


def lookup(db: Session, model, function, *columns):
    """Map only the single row returned by a fixed pre-auth database function."""
    rows = function.table_valued(*columns)
    return db.scalars(select(model).from_statement(select(rows))).one_or_none()


def peer_public_key(db: Session, uid: str) -> bytes | None:
    from app.modules.vault.models import UserKeys
    if db.get_bind().dialect.name == "postgresql":
        return db.scalar(select(func.aegis_peer_key(uid)))
    return db.scalar(select(UserKeys.public_key).where(UserKeys.user_id == uid))
