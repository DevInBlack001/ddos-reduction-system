"""
permutation_check.py: session-held-out permutation importance check.

Shared by train.py and train_second_model.py, run after the LOSO sweep and
before the production model (trained on every session) overwrites the file
on disk. The production model has already seen every session by the time
it's fit, so it cannot be used for this check without leaking; a fresh
model of the same type is fit on a session-level split instead, and
permutation importance is read off the held-out sessions it never saw.

Session-level, not row-level: rows from one session share a baseline and
are timestamp-adjacent, so a row-level split leaks a session's own
signature into both halves and overstates both accuracy and the apparent
importance of features that happen to vary within a session. Confirmed
once by hand on the v3 dataset: a row-level split read 0.996 accuracy
against this same split's 0.901, and ranked several structural features
positively that a session-level split then showed as zero or negative.

Session selection is stratified by each label's total ROW count, not its
session count. Picking a fixed number of sessions per label and ignoring
their size let the actual held-out row share swing wildly by random_state
alone: on the generalized-training branch's v6 dataset, Flash Crowd has
only ~124 sessions of very uneven length, and two seeds at the same
nominal test_fraction=0.35 held out 17,199 vs. 7,876 Flash Crowd rows from
the same 269-session count, a 2x swing that moved held-out accuracy by
0.05 and the structural permutation-importance sum by more than 2x on its
own, seed noise rather than a real reading. Targeting each label's row
total directly, not just its session count, removes that source of swing.
"""

import numpy as np
from sklearn.inspection import permutation_importance
from sklearn.metrics import classification_report, confusion_matrix


def session_holdout_permutation_check(
    df, feature_cols, label_col, model_factory,
    test_fraction=0.25, random_state=42, n_repeats=20,
):
    """
    df: the already-cleaned DataFrame (post warm-up/idle-row filtering),
        with a session_id column already assigned.
    model_factory: zero-arg callable returning an unfit estimator of the
        same type/hyperparameters as the production model, so the check
        reflects that model's own behaviour, not a different one.
    Prints held-out accuracy, a confusion matrix, and both permutation and
    impurity-based importances (if the estimator exposes
    feature_importances_) side by side. Returns nothing; this is a report,
    not a gate, since only a human reviewing it can decide whether a
    ranking like this is acceptable to ship.
    """
    rng = np.random.RandomState(random_state)
    session_labels = df.groupby("session_id")[label_col].first()
    session_sizes = df.groupby("session_id").size()

    test_sessions = []
    for lbl in sorted(session_labels.unique()):
        sessions_for_label = session_labels[session_labels == lbl].index.to_numpy().copy()
        sizes = session_sizes.loc[sessions_for_label]
        total_rows = int(sizes.sum())
        target_rows = total_rows * test_fraction

        # Subset-sum approximation: try many random orderings, greedily
        # fill a held-out bucket up to target_rows in each, keep whichever
        # ordering's bucket lands closest. 200 trials over at most a few
        # hundred sessions is negligible next to the model fit that
        # follows, and gets within a few rows of the target in practice.
        best_subset, best_diff = None, None
        for _ in range(200):
            order = sessions_for_label.copy()
            rng.shuffle(order)
            cum = 0
            subset = []
            for sid in order:
                sz = int(sizes[sid])
                if cum == 0 or cum + sz <= target_rows:
                    subset.append(sid)
                    cum += sz
            if len(subset) == len(sessions_for_label):
                # Never hold out every session of a label, that leaves
                # nothing of it to train on. Drop the smallest held-out
                # session back into training.
                drop_sid = min(subset, key=lambda s: sizes[s])
                subset = [s for s in subset if s != drop_sid]
                cum -= int(sizes[drop_sid])
            diff = abs(cum - target_rows)
            if best_diff is None or diff < best_diff:
                best_diff, best_subset = diff, subset

        achieved_rows = int(sizes.loc[best_subset].sum())
        print(f"[+] Label {lbl}: targeting {target_rows:.0f}/{total_rows} rows "
              f"({test_fraction:.0%}) across {len(sessions_for_label)} sessions, "
              f"achieved {achieved_rows} rows ({achieved_rows / total_rows:.1%}) "
              f"via {len(best_subset)} held-out sessions.")
        test_sessions.extend(best_subset)
    test_mask = df["session_id"].isin(test_sessions)

    X_train, X_test = df.loc[~test_mask, feature_cols], df.loc[test_mask, feature_cols]
    y_train, y_test = df.loc[~test_mask, label_col], df.loc[test_mask, label_col]

    print(f"\n[+] Permutation check: {len(test_sessions)} sessions / {test_mask.sum()} "
          "rows held out, never seen by this fit (separate from the production model, "
          "which trains on every session and can't be used for this check without leaking).")

    clf = model_factory()
    clf.fit(X_train, y_train)
    acc = clf.score(X_test, y_test)
    print(f"[+] Held-out accuracy (fresh fit, same hyperparameters as production): {acc:.3f}")

    y_pred = clf.predict(X_test)
    label_names = {0: "Normal (0)", 1: "Flash Crowd (1)", 2: "DDoS (2)"}
    present = sorted(y_test.unique())
    print("\n== Confusion Matrix (held-out sessions) ==")
    print(confusion_matrix(y_test, y_pred))
    print("\n== Classification Report (held-out sessions) ==")
    print(classification_report(
        y_test, y_pred,
        target_names=[label_names.get(l, str(l)) for l in present],
        labels=present, zero_division=0,
    ))

    print("[+] Running permutation importance "
          f"({n_repeats} repeats, held-out sessions only)...")
    result = permutation_importance(
        clf, X_test, y_test, n_repeats=n_repeats, random_state=random_state,
        n_jobs=-1, scoring="accuracy",
    )
    order = np.argsort(result.importances_mean)[::-1]
    print("\n== Permutation Importance (mean accuracy drop when shuffled, held-out sessions) ==")
    for i in order:
        print(f"  {feature_cols[i]:<22}: {result.importances_mean[i]:.4f}  "
              f"(+/- {result.importances_std[i]:.4f})")

    if hasattr(clf, "feature_importances_"):
        print("\n== Impurity Importance (same fresh fit, for direct comparison) ==")
        imp_order = np.argsort(clf.feature_importances_)[::-1]
        for i in imp_order:
            print(f"  {feature_cols[i]:<22}: {clf.feature_importances_[i]:.4f}")
