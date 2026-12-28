# CIC-DDoS2019 zero-shot portability replay

Roadmap stage G. Replays two slices of the CIC-DDoS2019 public capture
(Portmap and Syn attack types, `SAT-03-11-2018`) through Stage 1's real
pcap capture backend on a veth pair, so the portable-feature-set models
(`FLOD_FEATURE_SET=portable`, trained only on this project's own lab
traffic) can be scored against traffic they have never seen, from a
network they were never trained on.

Not part of the automated test suite and not run in CI. This is a
one-off verification exercise; keep it here so it is reproducible, not
because it runs routinely.

## What it needed, and why

**Native-speed replay does not work.** `tcpreplay` without a rate cap
replays at the capture's own original timing, which includes
microsecond-tight packet bursts the veth pair's queue cannot absorb:
`Unable to send packet: Giving up after 100 retries on EAGAIN/ENOBUFS`,
repeated tens of thousands of times, with most "attack" windows
measuring under 1 pps delivered, the opposite of what the file actually
contains. A capped `--pps` rate alone is not sufficient either: a single
long `tcpreplay` run of the full chunk still degrades over time even at
a conservative cap, for reasons not fully diagnosed (possibly veth queue
pressure accumulating across the run rather than at any single instant).

**What worked:** splitting the larger chunk into fixed-size sub-bursts
(`editcap -c 200000`) and replaying each sub-burst separately with a
pause between them, each at a capped `--pps`. Verify the actual delivered
rate afterward (`ewma_rate` in the training CSV), not just the lack of
`tcpreplay` warnings: a stalled sub-burst can still "complete" cleanly
while delivering almost nothing.

**Stage 1's capture loop only checks for window-close when a packet
arrives.** On a genuinely silent veth pair (zero traffic matching the
`--victim-ips` BPF filter), warm-up never advances, because
`pcap::Error::TimeoutExpired` just loops again
(`stage1/src/capture.rs`). A low-rate trickle of background traffic to
the victim IPs is required throughout warm-up (and is harmless to leave
running through the replay itself) so Stage 1 has something to learn a
baseline from and keeps ticking through any pause between sub-bursts.

**Ground truth needs the sensor's own measured rate, not just elapsed
wall-clock time.** A timestamp window drawn from the replay's own
start/end can include a slice that did not actually carry the attack: a
pre-burst ramp at the start, or a stalled tail at the end. Checking the
captured `ewma_rate` directly and cutting the window at a measured
threshold, not a time boundary, avoided mislabeling quiet rows as DDoS.

## Procedure

Needs the CIC-DDoS2019 `03-11` PCAP archive already extracted locally
(`PCAP-03-11.zip` from the CIC research portal), `tcpreplay` and the
project's own `ddos_stage1` binary both holding
`cap_net_raw,cap_net_admin` (`sudo setcap cap_net_raw,cap_net_admin+eip
<path>`), and `scapy` importable by `python3` (only used to write a
pcap file, never to open a raw socket, so no capability grant is needed
for it).

```bash
# 1. Create the veth pair (needs sudo; not scriptable without a password prompt)
sudo ip link add veth-tx type veth peer name veth-rx
sudo ip link set veth-tx up
sudo ip link set veth-rx up

# 2. Slice the two attack chunks and split the larger one into sub-bursts
./slice_chunks.sh /path/to/extracted/cic_ddos2019_0311 ./output

# 3. Build the warm-up trickle pcap (needs veth-rx's own MAC, from `ip link show veth-rx`)
python3 make_trickle.py <veth-rx-mac> ./output/trickle.pcap

# 4. Start the trickle loop, then Stage 1, and wait for warm-up to complete
#    on both victims before replaying anything (grep the log for
#    "warm-up complete", do not just sleep a fixed time)
tcpreplay -i veth-tx --loop=0 --pps=5 ./output/trickle.pcap &
../../stage1/target/release/ddos_stage1 \
  --interface veth-rx \
  --victim-ips 192.168.50.4,172.16.0.5 \
  --train-csv ./output/cic_replay_train.csv \
  --label 9 \
  --log-file ./output/stage1_cic_replay.log &

# 5. Once warm-up is confirmed complete for both victims, run the replay
./run_replay.sh ./output

# 6. Fit the portable models directly at an already-known-good depth,
#    skipping the multi-hour LOSO sweep train.py normally runs (only
#    valid because the depth was already selected by a prior full sweep
#    on this exact training CSV; re-run train.py's real sweep instead if
#    scoring against a dataset that has not already had one)
python3 fast_fit_portable.py <path-to-training-csv> ./output

# 7. Score the replay capture against all three fitted models, both
#    attack recall and false positive rate (benign-csv from a separate
#    replay of CIC-DDoS2019's own benign traffic; see below)
python3 score_cic_v2.py ./output <attack-csv> <benign-csv> \
    <portmap-replay-start-iso> <portmap-replay-end-iso> <syn-replay-start-iso>
```

`score_cic.py` is the earlier scorer. It loads two models (RandomForest and
GradientBoosting, no Isolation Forest) and takes an output directory and four
replay timestamps. The result below comes from `score_cic_v2.py`, which
scores all three models.

## Benign traffic

CIC-DDoS2019's flow CSVs (`Portmap.csv`, `Syn.csv`) give ground truth
per flow; destination ports where that same CSV shows the attack
traffic on the port is negligible (443, 80, 53, 465, 67, 21, 5355; port
22 excluded, Syn's attack traffic used it heavily) are extracted
directly from the raw pcaps with `tcpdump -r <pcap> -w <out> 'dst port
...'`, giving real BENIGN-labelled packets without needing the flow
CSV's own session reconstruction. Replayed at native timing, no `--pps`
cap, since the measured rate itself is what this side of the test is
checking, unlike the attack side above where timing fidelity matters
less than delivering the traffic at all. The same trickle-plus-Stage-1
warm-up procedure applies; the benign replay can run as its own
session, separate from the attack replay.

## Result (2026-12-14, this project's own sandboxed replay environment,
not the sensor VM used for the other benchmarks in
[benchmark-results.md](../../docs/benchmark-results.md))

All three portable models (RandomForest, GradientBoosting, Isolation
Forest, trained only on this project's own lab traffic after the
`mean_r` floor fix in `stage2/portable_features.py`), scored zero-shot
against CIC-DDoS2019's Portmap and Syn attack traffic, after excluding
the measured ramp-up portions (see `score_cic_v2.py`'s thresholds,
fixed on `ewma_rate` before any model ran, never adjusted against a
prediction):

| Chunk | Rows scored | RandomForest | GradientBoosting | Isolation Forest |
|-|-|-|-|-|
| Portmap-burst | 354 of 502 captured | 100.0% | 100.0% | n/a |
| Syn flood | 3,278 of 3,801 captured | 100.0% | 100.0% | n/a |
| Combined | 3,632 | 100.0% attack recall | 100.0% attack recall | 30.5% attack recall |

Scored again, separately, against a replay of CIC-DDoS2019's own
benign traffic (see "Benign traffic" above), giving the false positive
rate this project did not have before: RandomForest 0.6% (n=6,182),
GradientBoosting 1.4%, Isolation Forest 0.5%. CIC-DDoS2019 has no Flash
Crowd class, so this still only tests Normal-vs-DDoS, not whether the
models leave a legitimate traffic surge alone on real external data;
that half of the claim still rests on this project's own lab captures
only. Full accounting in
[benchmark-results.md](../../docs/benchmark-results.md#cic-ddos2019-zero-shot-portability).
