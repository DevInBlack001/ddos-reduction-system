from labctl.config import VmSpec
from labctl.vms.base import VmResult


class ErrorDriver:
    """Stands in for a VM whose driver is unknown or misconfigured."""

    def __init__(self, spec: VmSpec, message: str):
        self.spec, self.message = spec, message

    def capabilities(self) -> set[str]:
        return set()

    def status(self) -> VmResult:
        return VmResult(False, "error", self.message)


def driver_for(spec: VmSpec):
    if spec.error:
        return ErrorDriver(spec, spec.error)
    if spec.driver == "libvirt":
        from labctl.vms.libvirt import LibvirtDriver
        return LibvirtDriver(spec)
    if spec.driver == "virtualbox":
        from labctl.vms.virtualbox import VirtualBoxDriver
        return VirtualBoxDriver(spec)
    if spec.driver == "vmware":
        from labctl.vms.vmware import VmwareDriver
        return VmwareDriver(spec)
    if spec.driver == "qemu":
        from labctl.vms.qemu import QemuDriver
        return QemuDriver(spec)
    return ErrorDriver(spec, f"driver '{spec.driver}' is not available")
