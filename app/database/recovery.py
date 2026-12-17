"""Offline desktop recovery entry point."""
from contextlib import contextmanager
from getpass import getpass
from pathlib import Path

from app.database.administration import Administration
from app.database.manager import DatabaseError, _maintenance_marker, _reject_reparse_components
from app.security.event_store import DEFAULT_EVENT_DB_PATH
from app.security.identity import IdentityService, AuthorizationError


@contextmanager
def exclusive(path):
    import msvcrt
    lock = Path(path).with_suffix(".desktop.lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    _reject_reparse_components(lock)
    with lock.open("a+b") as stream:
        stream.seek(0)
        try:
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise DatabaseError("Close other desktop or maintenance instances first.") from exc
        yield


def restore(identity, actor, backup_id, password, confirmation):
    with exclusive(identity.database_path):
        if confirmation != "RESTORE" or not identity.reauthenticate(actor, password):
            raise AuthorizationError("Recovery confirmation or authentication failed.")
        service = Administration(identity)
        info = service.verify(actor, backup_id, readiness=True)
        service.manager.restore_backup(info.path, maintenance=True)


def main():
    path = DEFAULT_EVENT_DB_PATH
    if _maintenance_marker(path).exists():
        raise DatabaseError("Interrupted maintenance. Preserve all files and follow DATABASE_BACKUP_RECOVERY.md.")
    from app.database.setup import require_current
    require_current(path)
    identity = IdentityService(path)
    if identity.auth_source() != "database":
        raise DatabaseError("Database administrator login required.")
    session = identity.login(input("Administrator name: "), getpass()).session
    if not session:
        raise AuthorizationError("Login failed.")
    try:
        service = Administration(identity)
        for b in service.backups(session):
            print(b.backup_id, b.created_at_utc, b.purpose, b.verified)
        selected = input("Backup ID: ").strip()
        service.verify(session, selected, readiness=True)
        restore(identity, session, selected, getpass("Reauthenticate: "), input("Type RESTORE to replace the database: "))
        print("Restored and checked. Sign in again using the restored accounts.")
    finally:
        identity.logout(session)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"Recovery stopped ({type(error).__name__}). Review the recovery guide.") from None
