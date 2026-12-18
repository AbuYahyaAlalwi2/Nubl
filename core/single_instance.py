from pathlib import Path

from PySide6.QtCore import QLockFile


def acquire_single_instance_lock(lock_path: Path | str):
    lock = QLockFile(str(lock_path))
    if lock.tryLock(0):
        return lock
    if lock.error() == QLockFile.LockError.LockFailedError:
        return None
    raise OSError("Could not create the single-instance lock: {}".format(lock.error()))
