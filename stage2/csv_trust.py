"""Checks a training CSV before it is read for retraining."""
import os
import stat


def _owner_ok(st):
    return st.st_uid in (0, os.geteuid())


def problem_with(path):
    """Return a message when the CSV should not be trusted, else None."""
    try:
        st = os.lstat(path)
    except OSError as e:
        return f"cannot read training CSV {path}: {e.strerror}"
    if stat.S_ISLNK(st.st_mode):
        return f"training CSV {path} is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return f"training CSV {path} is not a regular file"
    if not _owner_ok(st):
        return f"training CSV {path} is owned by uid {st.st_uid}, expected root or the running user"
    if os.geteuid() == 0 and st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"training CSV {path} is group or world writable"
    return None
