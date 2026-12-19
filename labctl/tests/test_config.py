from pathlib import Path

from labctl.config import parse_lab_conf, vm_specs


def test_parse_lab_conf_reads_quoted_values_without_executing_them(tmp_path: Path):
    marker = tmp_path / "x"
    conf = tmp_path / "lab.conf"
    conf.write_text(f'GW_HOST="$(touch {marker})"\nVICTIM_IP="192.0.2.20"\n')
    values = parse_lab_conf(conf)
    assert values["GW_HOST"] == f"$(touch {marker})"
    assert values["VICTIM_IP"] == "192.0.2.20"
    assert not marker.exists()


def test_parse_lab_conf_expands_home_only(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("HOME", "/home/tester")
    conf = tmp_path / "lab.conf"
    conf.write_text('GW_KEY="$HOME/.ssh/k"\nOTHER="$PATH"\n')
    values = parse_lab_conf(conf)
    assert values["GW_KEY"] == "/home/tester/.ssh/k"
    assert values["OTHER"] == "$PATH"


def test_vm_specs_builds_a_spec_per_named_vm(tmp_path: Path):
    values = {
        "VMS": "gateway attacker",
        "VM_gateway_DRIVER": "libvirt",
        "VM_gateway_NAME": "flod-gw",
        "GATEWAY_HOST": "root@192.0.2.10",
        "GATEWAY_KEY": "/k",
        "VM_attacker_DRIVER": "qemu",
        "VM_attacker_NAME": "flod-atk",
        "VM_attacker_QEMU_CMD": "qemu-system-x86_64 -m 512",
        "VM_attacker_QEMU_PIDFILE": "/run/atk.pid",
        "VM_attacker_QEMU_QMP": "/run/atk.sock",
    }
    specs = vm_specs(values)
    assert [s.name for s in specs] == ["gateway", "attacker"]
    assert specs[0].driver == "libvirt" and specs[0].host == "root@192.0.2.10"
    assert specs[1].qemu is not None and specs[1].qemu.pidfile == "/run/atk.pid"
    assert all(s.error is None for s in specs)


def test_vm_specs_reports_unknown_driver_as_misconfigured():
    specs = vm_specs({"VMS": "gateway", "VM_gateway_DRIVER": "vbox", "VM_gateway_NAME": "x"})
    assert specs[0].error is not None and "vbox" in specs[0].error


def test_vm_specs_reports_qemu_without_launch_spec_as_misconfigured():
    specs = vm_specs({"VMS": "a", "VM_a_DRIVER": "qemu", "VM_a_NAME": "a"})
    assert specs[0].error is not None
