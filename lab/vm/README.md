# vm

Files that configure the lab VMs and the hypervisor's lab3 and lab4 networks. None of
them is run from this repository directly. `scripts/prepare_benchmark_lab.sh`
copies the first and the source list to the VMs, and the libvirt definition is
loaded on the hypervisor.

## Files

| File | Role |
|-|-|
| `flod-lab-aliases` | OpenRC service (`#!/sbin/openrc-run`) that restores the lab's addresses and listeners at boot |
| `lab3-network.xml` | libvirt network `lab3`: bridge `virbr-lab3`, address 192.168.16.1/24 on the hypervisor |
| `lab4-network.xml` | libvirt network `lab4`: bridge `virbr-lab4`, address 192.168.17.1/24 on the hypervisor, for the second victim |
| `source_lab3.txt` | 96 source addresses, 192.168.16.4 to 192.168.16.99, one per line, for the crowd's second interface |

## flod-lab-aliases

Installed by `scripts/prepare_benchmark_lab.sh` as `/etc/init.d/flod-lab-aliases`
on the victim, crowd and attacker VMs, enabled at boot, and configured by
`/etc/flod-lab-aliases.conf`. The script writes that file for each VM. The
variables it reads:

- `ALIASES`: addresses to add as `/32` aliases on the default-route interface
- `SOURCE_FILE`: a file of addresses. Only those in the host's own /24 are added.
- `LISTEN_PORTS`: ports to serve (victim only). Each runs
  `busybox nc -lk -p <port> -e $RESPONDER` as a daemon with a pidfile in `/run`.
- `RESPONDER`: program run per connection, default `/root/http_response.sh`
- `EXTRA_DEVICE`, `EXTRA_SUBNET`, `EXTRA_GATEWAY`, `EXTRA_DEST`,
  `EXTRA_SOURCE_FILE`: an optional second interface (the crowd's `eth1`). Its
  addresses are added from `EXTRA_SOURCE_FILE`, and traffic from `EXTRA_SUBNET`
  is sent to `EXTRA_DEST` through `EXTRA_GATEWAY` using routing table 16.
- `ROUTES`: static routes as `network|gateway` pairs, space separated. The
  crowd and attacker get `192.168.17.0/24|192.168.15.3`, so they reach the
  lab4 second victim through the gateway.

`start` adds the aliases, sets up the extra route, adds the static routes, and starts the listeners.
`stop` reverses all of it. Under the prepare script, the victim gets the target
addresses in its own network and their listen ports, the second victim (lab4, 192.168.17.20)
gets the aliases in `VICTIM2_ADDRS` (192.168.17.21 to .24 by default) and a listener on
port 8080, and every `address:8080` destination joins the target lists on the attacker and
crowd hosts, the crowd gets `source.txt` on its default interface and
`source_lab3.txt` on `eth1` (192.168.16.0/24 to 10.0.0.0/24 via 192.168.16.3),
and the attacker gets `source.txt`.

## lab3-network.xml

Defines the libvirt network `lab3` used as the crowd's second link. The
definition gives the bridge address 192.168.16.1 and contains no `<forward>`
element, so libvirt does not route the network off the hypervisor. Define and
start it with `virsh net-define` and `virsh net-start`.

## lab4-network.xml

Defines the libvirt network `lab4` that the second victim sits on. The bridge
address is 192.168.17.1, with no `<forward>` element, matching `lab3`. Define
and start it the same way.

## source_lab3.txt

The crowd's lab3 source list. Traffic from these addresses enters the gateway
on enp8s0 once the crowd's `eth1` routes it, as described in `lab/README.md`.
`scripts/prepare_benchmark_lab.sh` copies it to the crowd as
`/root/source_lab3.txt`.
