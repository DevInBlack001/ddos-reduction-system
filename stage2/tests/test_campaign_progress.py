import os
import shutil
import subprocess
import tempfile
import unittest

import _support  # noqa: F401

LAB = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "lab"))
PROGRESS = os.path.join(LAB, "campaign", "progress.sh")


class CampaignProgressTests(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.state, True)

    def sh(self, body):
        env = dict(os.environ, CAMPAIGN_STATE_DIR=self.state)
        return subprocess.run(["bash", "-c", f'source "{PROGRESS}"; {body}'], capture_output=True,
                              text=True, timeout=30, env=env)

    def test_a_finished_session_is_recorded_and_recognised(self):
        self.sh("campaign_session_done ddos 3")
        self.assertEqual(self.sh("campaign_session_finished ddos 3").returncode, 0)

    def test_a_session_that_was_not_recorded_is_not_finished(self):
        self.sh("campaign_session_done ddos 3")
        self.assertNotEqual(self.sh("campaign_session_finished ddos 4").returncode, 0)
        self.assertNotEqual(self.sh("campaign_session_finished normal 3").returncode, 0)

    def test_a_session_number_is_not_matched_as_a_prefix(self):
        self.sh("campaign_session_done ddos 13")
        self.assertNotEqual(self.sh("campaign_session_finished ddos 1").returncode, 0)

    def test_a_pause_flag_is_seen_and_can_be_cleared(self):
        self.assertNotEqual(self.sh("campaign_pause_requested").returncode, 0)
        self.sh("campaign_request_pause")
        self.assertEqual(self.sh("campaign_pause_requested").returncode, 0)
        self.sh("campaign_clear_pause")
        self.assertNotEqual(self.sh("campaign_pause_requested").returncode, 0)

    def test_reset_empties_the_recorded_progress(self):
        self.sh("campaign_session_done normal 1")
        self.sh("campaign_reset_progress")
        self.assertNotEqual(self.sh("campaign_session_finished normal 1").returncode, 0)

    def test_the_summary_counts_sessions_per_label(self):
        self.sh("campaign_session_done normal 1; campaign_session_done normal 2; campaign_session_done ddos 1")
        out = self.sh("campaign_progress_summary").stdout
        self.assertIn("Sessions done: 3", out)
        self.assertIn("normal: 2 done", out)

    def test_a_resume_skips_recorded_sessions_and_runs_the_rest(self):
        # common.sh needs no lab.conf to define campaign_gate; log is local.
        body = (f'source "{LAB}/campaign/common.sh"; CAMPAIGN_RESUME=1; '
                'campaign_session_done normal 1; '
                'campaign_gate normal 1 && echo ran1; campaign_gate normal 2 && echo ran2')
        out = self.sh(body).stdout
        self.assertNotIn("ran1", out)
        self.assertIn("skipping normal 1", out)
        self.assertIn("ran2", out)

    def test_without_resume_a_recorded_session_still_runs(self):
        body = (f'source "{LAB}/campaign/common.sh"; campaign_session_done normal 1; '
                'campaign_gate normal 1 && echo ran1')
        self.assertIn("ran1", self.sh(body).stdout)


class CampaignScriptSyntaxTests(unittest.TestCase):
    def test_the_campaign_scripts_pass_a_bash_syntax_check(self):
        paths = [os.path.join(LAB, n) for n in ("pause_campaign.sh", "resume_campaign.sh", "run_campaign.sh")]
        campaign = os.path.join(LAB, "campaign")
        paths += [os.path.join(campaign, n) for n in os.listdir(campaign) if n.endswith(".sh")]
        for path in paths:
            result = subprocess.run(["bash", "-n", path], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, f"{path}: {result.stderr}")

    def test_pause_status_reports_a_pending_pause(self):
        state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, state, True)
        env = dict(os.environ, CAMPAIGN_STATE_DIR=state)
        script = os.path.join(LAB, "pause_campaign.sh")
        subprocess.run(["bash", script], capture_output=True, text=True, timeout=30, env=env)
        out = subprocess.run(["bash", script, "--status"], capture_output=True, text=True, timeout=30, env=env).stdout
        self.assertIn("Pause pending", out)
        subprocess.run(["bash", script, "--cancel"], capture_output=True, text=True, timeout=30, env=env)
        out = subprocess.run(["bash", script, "--status"], capture_output=True, text=True, timeout=30, env=env).stdout
        self.assertIn("No pause pending", out)


if __name__ == "__main__":
    unittest.main()
