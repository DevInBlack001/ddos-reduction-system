# vm_datasets

CSV datasets collected on the gateway VM in the simulated lab environment.
Each file is checked against `SHA256SUMS` (`sha256sum -c SHA256SUMS` from this
folder; all twelve pass).

This folder is the staging end of the ETL-style path described in `lab/README.md`:

- **Extract.** Stage 2 writes windows to these files while it runs:
  `anomalous_capture.csv` holds windows the Isolation Forest flags, and
  `ddos_capture.csv` holds DDoS candidates. Both are described in
  `docs/training.md`. Other files are captures or backups of them.
- **Transform.** Auto-labelling (`stage2/auto_label.py`, described in the
  "Confidence Gated Automatic Labeling" section of `docs/training.md`) labels
  rows the two models agree on with confidence. Review labels rows by hand.
- **Load.** Merging appends staged rows into a training set. The merged files
  here are the results of that step.

Files with 13 columns share the layout of `training_data_merged_v6_20261211.csv`:
the 11 feature columns, then `timestamp` and `label` (0 Normal, 1 Flash Crowd,
2 DDoS). A blank label means the row has not been reviewed.

## Files

| File | Rows | Label 0 / 1 / 2 | Role |
|-|-|-|-|
| `training_data_merged_with_autolabel_20260929.csv` | 67,488 | 20,791 / 25,906 / 20,791 | Merged set after auto-labelling, 29 Sep. Labels are model-assigned. |
| `training_data_v2.csv` | 60,891 | 20,079 / 22,721 / 18,091 | Merged set, version 2 |
| `training_data_v3_candidate.csv` | 7,985 | 1,330 / 5,355 / 1,300 | Merged set marked as a candidate by its name. Its use is not recorded in `lab/`. |
| `multiclass_overlap_capture.csv` | 13,502 | 3,108 / 4,899 / 5,495 | Capture with all three labels |
| `overlap_capture.csv` | 2,694 | all 2 | Capture with DDoS rows only |
| `staged_filtered_20260920.csv` | 5,080 | 77 / 1 / 5,002 | Staged rows, 20 Sep, filtered (by name) |
| `auto_labeled_capture_backup_20260920.csv` | 35,965 | 109 / 9,480 / 26,376 | Backup of the auto-labelled capture, 20 Sep. Labels are model-assigned. |
| `backups_20261215_auto_labeled_capture.csv` | 48,253 | 4,421 / 5,260 / 38,572 | Backup of the auto-labelled capture, 15 Dec. Labels are model-assigned. |
| `ddos_capture.csv` | 24,586 | blank | DDoS candidates, unreviewed |
| `backups_20261215_ddos_capture.csv` | 13,584 | blank | Backup of the DDoS candidates, 15 Dec (by name) |
| `backups_20261215_1126_ddos_capture.csv` | 13,739 | blank | Backup of the DDoS candidates, 15 Dec, 11:26 (by name) |
| `anomalous_capture.csv` | 43,837 | blank | Windows flagged by the Isolation Forest, 16 columns (below) |

`anomalous_capture.csv` has three columns, `victim_ip`, `if_score` and
`rf_verdict`, for the person reviewing what the Isolation Forest flagged. Newer
captures put them before `label`, which is always the last column. This copy
predates that change and has them after `label`, so read the columns by name.

The labels in the auto-labelled files come from a confidence gate, so each one
is a model's decision until someone reviews it. `docs/training.md` describes
the gate.

The provenance of `training_data_v2.csv`, `training_data_v3_candidate.csv`,
`multiclass_overlap_capture.csv`, `overlap_capture.csv` and
`staged_filtered_20260920.csv` is not recorded in this folder. The table gives
their contents as counted from the files.

`SHA256SUMS` lists the twelve CSVs by name, without folder paths.
