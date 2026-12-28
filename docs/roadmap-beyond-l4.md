# Beyond Layer 4

FLOD is a Layer 4 volumetric mitigation gateway. Once FLOD is established, the
owner intends to expand the scope of the project beyond Layer 4, as part of a
bigger system. This page records the direction and the order of work. It has no
schedule, and nothing on it is built. The planned milestones for FLOD itself are
in the [roadmap](roadmap.md).

## Order of work

1. Build Layer 7 detection as its own repository first. Give it a narrow
   interface from day one: it sends detections out and takes decisions back over
   a local socket, the way FLOD's two stages already talk to each other.
2. Keep FLOD where it is. Its Stage 2 already holds the pieces a main system
   would need: the firewall backends, the dashboard, alerts, PDF reports, the
   database and the model lifecycle.
3. Extract the shared core once both plugins work. Pull out only what both turned
   out to share, so the abstraction comes from two real cases.

The plugin system is not designed before two real plugins exist.

## What the main system owns

- Enforcement (blocks, rate limits, expiry and the whitelist), so two plugins
  cannot fight over the same address.
- The dashboard, alerts, reports, storage and user accounts.
- The plugin registry, health checks and a version check on the plugin
  interface.

## What each plugin owns

- Its own sensing, features and models.
- A declared set of actions it may request, so a plugin cannot do more than its
  role needs.

## The interface

This is the part to get right.

- A plugin sends events in and receives verdicts back. A verdict carries the
  source, the action, the duration, the reason and the confidence.
- The interface has an explicit version and a fixed field order. FLOD already
  learned that a shifted field gives plausible wrong numbers (see
  [IPC](ipc.md)).
- Each plugin runs as a separate process, which keeps its crashes and its
  privileges apart from the core. The core checks the sender's identity on the
  socket the way Stage 2 does today.

## Risks

- Building the framework before the second plugin leads to a design that fits
  neither plugin.
- The main system can grow into a second project and slow both. It stays small:
  enforcement, display and the registry.
- Conflicting verdicts need rules early. A whitelist always wins, and the
  strictest action wins when two plugins disagree.

## Naming

"IDS or IPS" is the goal for the whole system. The contract above is the first
deliverable.
