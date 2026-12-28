"""
Baseline "normal" traffic generator for the DDoS mitigation gateway testbed.

Simulates real users browsing the target web app with irregular pacing and
varied endpoints -- this is your label-0 (normal) traffic class, meant to sit
well apart from label-1 (flash crowd) and label-2 (DDoS) in rate/entropy space.

Fill in TARGETS below with your 5 target IP:port pairs (from
setup_targets.sh's output), then run:

    locust -f normal_traffic_locustfile.py --headless -u 20 -r 2 --run-time 5m

    -u   number of concurrent simulated users
    -r   users spawned per second (keep this low -- a fast ramp looks
         like a flash crowd, not normal traffic)

Each simulated user picks one of the 5 targets at random when it starts and
sticks with it for its session (see on_start below) -- no --host flag needed
since the target varies per user, not per run.
"""

import os
import random
from locust import HttpUser, task, between
from requests.adapters import HTTPAdapter

# ---------------------------------------------------------------------------
# Your targets. Fill these in from /tmp/targets.txt after running
# setup_targets.sh on the target VM (it prints IP:PORT for each one). The last
# entry is the second victim network's host (lab4), so every protected host
# sees Normal traffic and calibration has a baseline for each.
# ---------------------------------------------------------------------------
TARGETS = [
    ("10.0.0.6", 8342),
    ("10.0.0.2", 51223),
    ("10.0.0.3", 9981),
    ("10.0.0.4", 33210),
    ("10.0.0.5", 61200),
    ("192.168.17.20", 8080),
]

# ---------------------------------------------------------------------------
# Source IPs this machine will originate normal traffic from -- read from
# /tmp/source_ips.txt (the file assign_ips.sh writes). If the file doesn't
# exist, falls back to the machine's default outgoing IP (single source).
# ---------------------------------------------------------------------------
SOURCES_FILE = os.environ.get("SOURCE_IPS_FILE", "source.txt")
if os.path.exists(SOURCES_FILE):
    with open(SOURCES_FILE) as f:
        SOURCE_IPS = [line.strip() for line in f if line.strip()]
else:
    SOURCE_IPS = [None]  # None = let the OS pick the default source


class SourceIPAdapter(HTTPAdapter):
    """Binds outgoing connections to a specific local IP."""

    def __init__(self, source_ip, *args, **kwargs):
        self.source_ip = source_ip
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self.source_ip:
            kwargs["source_address"] = (self.source_ip, 0)
        super().init_poolmanager(*args, **kwargs)

# Weighted path list -- homepage gets hit most, deeper pages less.
# python3 -m http.server only really serves "/", so keep this simple unless
# you swap in something that actually has these routes.
PATHS = [
    ("/", 5),
    ("/index.html", 2),
]
WEIGHTED_PATHS = [p for p, w in PATHS for _ in range(w)]


class RegularUser(HttpUser):
    # Locust checks for a host value in __init__, before on_start() runs --
    # so on_start() alone (which picks the real per-user target) is too
    # late to satisfy that check. This placeholder just gets past __init__;
    # on_start() below overwrites it with the real chosen target every time.
    host = "http://placeholder"

    # Real users pause between actions. This gap is what keeps the
    # rate/entropy features in the "normal" range instead of drifting
    # toward flash-crowd or DDoS territory. Randomized, not fixed.
    wait_time = between(1, 5)

    def on_start(self):
        # Pick one target for this simulated user's whole session -- a real
        # user doesn't bounce between hosts request-to-request.
        #
        # IMPORTANT: self.client (the HttpSession) is built in __init__,
        # BEFORE on_start() runs, using whatever self.host was at that
        # moment -- the "http://placeholder" class default above. Setting
        # self.host here does NOT retarget an already-built session, so we
        # also have to update self.client.base_url directly, or every
        # request keeps resolving against the literal string "placeholder"
        # (which is what caused the "Name does not resolve" errors).
        ip, port = random.choice(TARGETS)
        target_url = f"http://{ip}:{port}"
        self.host = target_url
        self.client.base_url = target_url

        # Pin this user's outgoing connections to one of this machine's
        # assigned source IPs, so normal traffic is spread across sources
        # the same way the attacker/flash-crowd traffic is.
        source_ip = random.choice(SOURCE_IPS)
        if source_ip:
            adapter = SourceIPAdapter(source_ip)
            self.client.mount("http://", adapter)
            self.client.mount("https://", adapter)

    @task
    def browse(self):
        path = random.choice(WEIGHTED_PATHS)
        with self.client.get(path, catch_response=True, name="browse") as resp:
            if resp.status_code >= 500:
                resp.failure(f"server error {resp.status_code}")
