"""
Distribution-shift variant of locust.py: same targets and source pool, a
genuinely different request-shape than the baseline "normal" generator, to
separate real traffic-shape signal from this lab's own generator fingerprint.

Baseline locust.py: wait_time = between(1, 5) uniform, one persistent
session per simulated user, smooth request pacing.

This variant: bursty polling behavior instead of smooth browsing. Each
simulated user alternates between a short burst of closely spaced requests
(a mobile app or dashboard client polling) and a long idle gap, rather than
one steady inter-request wait. Same targets, same source IP pool, same
task, deliberately different second-order timing statistics.
"""

import os
import random
from locust import HttpUser, task, between
from requests.adapters import HTTPAdapter

TARGETS = [
    ("10.0.0.6", 8342),
    ("10.0.0.2", 51223),
    ("10.0.0.3", 9981),
    ("10.0.0.4", 33210),
    ("10.0.0.5", 61200),
]

SOURCES_FILE = os.environ.get("SOURCE_IPS_FILE", "source.txt")
if os.path.exists(SOURCES_FILE):
    with open(SOURCES_FILE) as f:
        SOURCE_IPS = [line.strip() for line in f if line.strip()]
else:
    SOURCE_IPS = [None]


class SourceIPAdapter(HTTPAdapter):
    def __init__(self, source_ip, *args, **kwargs):
        self.source_ip = source_ip
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        if self.source_ip:
            kwargs["source_address"] = (self.source_ip, 0)
        super().init_poolmanager(*args, **kwargs)


class BurstyUser(HttpUser):
    host = "http://placeholder"

    def on_start(self):
        ip, port = random.choice(TARGETS)
        target_url = f"http://{ip}:{port}"
        self.host = target_url
        self.client.base_url = target_url

        source_ip = random.choice(SOURCE_IPS)
        if source_ip:
            adapter = SourceIPAdapter(source_ip)
            self.client.mount("http://", adapter)
            self.client.mount("https://", adapter)

        self.in_burst = False
        self.burst_remaining = 0

    def wait_time(self):
        # Bimodal: a short run of near-back-to-back requests (a poll burst),
        # then one long idle gap before the next burst starts. Different
        # rate-variance signature than a smooth uniform wait, same target
        # long-run average request rate as the baseline generator.
        if self.burst_remaining > 0:
            self.burst_remaining -= 1
            return random.uniform(0.05, 0.3)
        self.burst_remaining = random.randint(2, 6)
        return random.uniform(8, 20)

    @task
    def poll(self):
        with self.client.get("/", catch_response=True, name="poll") as resp:
            if resp.status_code >= 500:
                resp.failure(f"server error {resp.status_code}")
