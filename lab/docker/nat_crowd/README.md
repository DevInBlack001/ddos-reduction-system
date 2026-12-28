# docker/nat_crowd

A Flash Crowd source that uses Docker containers in place of the VM-based
address aliases. Several containers share one bridge network bound to a
single host address, so their traffic reaches the victim from one address,
the way a carrier or campus NAT presents many users.

Runs on the hypervisor, which has a direct route to the lab1 subnet. The
campaign runners in `lab/` do not call it. The only reference to it in the
repository is its own usage line, so it is started by hand.

## Files

| File | Role |
|-|-|
| `Dockerfile` | Alpine 3.20 image with `curl` and `bash`. The entrypoint is `client_loop.sh`. |
| `client_loop.sh` | Loop run inside each container. It requests `http://<target>:<port>/` with `curl`, then sleeps for a random time between `min_sleep` and `max_sleep` seconds. Arguments: `<target_host> <target_port> [min_sleep=0.5] [max_sleep=2]`. |
| `run_nat_crowd.sh` | Brings the crowd up or down on the hypervisor. |

## run_nat_crowd.sh

```bash
sudo ./run_nat_crowd.sh up   [target_host] [target_port] [num_addresses] [containers_per_address]
sudo ./run_nat_crowd.sh down [target_host] [target_port] [num_addresses] [containers_per_address]
```

Defaults: target `10.0.0.20`, port `80`, 5 addresses, 6 containers per
address (30 clients in all). `down` takes the same arguments as `up` so it
removes the same containers and addresses.

`up`:

1. Builds the image `flod-nat-crowd:latest` from this folder.
2. For each address, from `192.168.15.60` upward, adds it as a `/32` on the
   bridge `virbr-lab1`. It exits with an error if the address does not appear
   on the bridge, and its message says this needs root.
3. Creates a Docker network `flod_nat_<i>` on subnet `172.30.<100+i>.0/24`,
   with `com.docker.network.bridge.host_binding_ipv4` set to that address, so
   outbound connections leave with it as their source.
4. Starts the containers `flod_nat_<i>_<c>` on that network. Each runs
   `client_loop.sh` against the target with sleeps of 0.5 to 2 seconds.

`down` stops the containers, removes each network, and deletes the `/32`
addresses from `virbr-lab1`.

The address range starts at `BASE_OCTET=60` in the script, clear of the other
hosts on lab1 (gateway .3, crowd .250, attacker .104).
