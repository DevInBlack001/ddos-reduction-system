"""
firewall_env.py: point command line tools at the service's state directory.

Import this before `config`. On an installed host the service keeps its state
under /var/lib/flod through FLOD_STATE_DIR, which only its unit sets, so a tool
run by hand would otherwise save the firewall choice where the service never
reads it.
"""

import os

INSTALL_ROOT = "/opt/flod/"
STATE_DIR = "/var/lib/flod"


def apply(script_path, environ=None, isdir=os.path.isdir):
    """Set FLOD_STATE_DIR for a script that lives in the installed tree.
    Returns the value set, or None when nothing changed."""
    environ = os.environ if environ is None else environ
    if "FLOD_STATE_DIR" in environ:
        return None
    if os.path.realpath(script_path).startswith(INSTALL_ROOT) and isdir(STATE_DIR):
        environ["FLOD_STATE_DIR"] = STATE_DIR
        return STATE_DIR
    return None
