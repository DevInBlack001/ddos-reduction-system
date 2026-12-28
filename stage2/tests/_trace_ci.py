"""CI diagnostic: print every text WeasyPrint lays out, so the last line before a crash names it."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

import weasyprint.text.line_break as lb  # noqa: E402

orig = lb.split_first_line
count = [0]


def wrapped(text, style, *args, **kwargs):
    count[0] += 1
    family = style["font_family"] if "font_family" in style else "?"
    print(f"#{count[0]} {text!r:.140} family={family}", flush=True)
    return orig(text, style, *args, **kwargs)


for module in list(sys.modules.values()):
    if getattr(module, "split_first_line", None) is orig:
        module.split_first_line = wrapped

name = "test_system_sampler.LargeIncidentReportTests.test_thirty_thousand_records_and_twelve_interfaces_fit_in_a_short_report"
suite = unittest.defaultTestLoader.loadTestsFromName(name)
result = unittest.TextTestRunner(verbosity=1).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
