# Kernel inference: scope and completion criteria

V17 plans two level detection: ten small decision trees in the kernel handle the clear
cases and the RandomForest in Stage 2 handles the unsure ones. This page states what
exists today, the two ways V17 can be built, what each needs, and the evidence that
would close it. It does not choose between them. The roadmap follows whichever is chosen.

## What exists today

- The sensor's eBPF programs only accumulate counts (per source, per flow, port, TTL and
  fingerprint histograms, and the sketch past the source table limit). Entropy, the
  rate, the baseline, the boundaries and every decision happen in user space, in Stage 1
  and Stage 2.
- The kernel does drop traffic. The XDP block path (V14) drops packets of sources that
  Stage 2 has put in a block map. The decision to block is made in user space.
- Level two exists: the trained RandomForest, a second model and the Isolation Forest run
  in Stage 2.
- Level one, small decision trees evaluated before the RandomForest, does not exist in
  the kernel or in user space.

## Two ways to build V17

| Approach | What it requires |
|-|-|
| Hybrid detection: kernel side sensing and enforcement with the decisions in user space | Already true for sensing and the block path. What is missing is the two level split: a cheap first level that settles clear cases and passes only unsure windows to the RandomForest. It can live in Stage 2. |
| Kernel side inference: ten small trees evaluated inside the kernel | A fixed point version of the features, the trees compiled into a form the verifier accepts, a way to close a window and evaluate in the kernel, a verdict map the drop path reads, and an automatic fallback to user space. |

If kernel side inference is chosen, hybrid detection alone does not complete V17.

## What kernel side inference needs, and where it is hard

1. **No floating point and no logarithm in BPF.** The features are floating point
   (entropy, rate against baseline). The trees would need integer thresholds over
   scaled features, and entropy would come from a lookup table of `n * log2(n)` values
   built by user space. A tree trained on the floating point features is converted by
   quantising its thresholds, and the loss from that conversion is measured.
2. **The kernel does not know where a window ends.** Windows close in user space today.
   Either user space triggers each evaluation (a program run per window), or the kernel
   closes windows itself with a timer. The first keeps most logic in user space, the
   second moves the window logic into the kernel and must reproduce it exactly.
3. **The verifier.** Ten trees of small depth are bounded loops over arrays, which the
   verifier accepts when the bounds are constants. The tree arrays live in a map that
   user space replaces atomically when a model is retrained.
4. **Confidence.** A tree ensemble decides in the kernel only when the trees agree by a
   margin set on the training sessions. Every other window passes to the RandomForest.
   The margin is a tuning value with a flag and a documented default.
5. **Fallback.** If the map is empty, stale or fails a version check, the sensor behaves
   as it does today. Enforcement stays with Stage 2.

## Evidence that would close V17

For the hybrid approach:

- A first level in Stage 2 that settles a measured share of windows without calling the
  RandomForest, with no loss of detection against the RandomForest alone (held out
  sessions, per class).

For kernel side inference, all of the above plus:

- On a replay of captured windows, the in-kernel verdicts agree with the user space
  trees on at least a stated share of windows, and every disagreement is explained by
  the quantisation.
- On the live lab, in both capture backends where applicable, the kernel first level
  settles a stated share of windows, the RandomForest handles the rest, and the end to
  end verdicts equal those of the RandomForest alone within a stated tolerance.
- The latency from window close to verdict, with and without the kernel level.
- The fallback demonstrated: remove the verdict map and show detection unchanged.

The stated shares and tolerances are decided before the first run, in the validation
script's header, in the same way the service preservation test fixes its limits.

## Order of work for kernel side inference

1. Train ten small trees on the existing portable features and measure their agreement
   with the RandomForest per class, in user space. This is also the first level of the
   hybrid approach, so it is useful under both.
2. Quantise them and measure the loss.
3. Build the lookup table entropy and the verdict map, and evaluate once per window from
   user space.
4. Move the evaluation into the kernel only if step 3 shows a latency gain worth the
   added complexity.
