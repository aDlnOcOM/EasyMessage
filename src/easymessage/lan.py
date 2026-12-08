"""Local-only address policy. No DNS, multicast or peer-provided file paths."""

from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from PySide6.QtNetwork import QNetworkInterface


def interfaces() -> list[tuple[str, str, int]]:
    """List active adapters without probing any other computers."""
    flags = QNetworkInterface.InterfaceFlag
    choices = []
    for adapter in QNetworkInterface.allInterfaces():
        state = adapter.flags()
        if (
            not state & flags.IsUp
            or not state & flags.IsRunning
            or state & (flags.IsLoopBack | flags.IsPointToPoint)
        ):
            continue
        for entry in adapter.addressEntries():
            address, prefix = entry.ip().toString(), entry.prefixLength()
            try:
                local_interface(address, prefix)
            except ValueError:
                continue
            choices.append((adapter.humanReadableName(), address, prefix))
    return sorted(choices, key=lambda item: ("vpn" in item[0].lower(), item[0]))


def available(address: str, prefix: int) -> bool:
    """Return whether the chosen address and netmask still exist together."""
    return any((ip, bits) == (address, prefix) for _, ip, bits in interfaces())


PRIVATE = tuple(IPv4Network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def local_interface(address: str, prefix: int) -> IPv4Interface:
    """Validate a unicast address and keep the entire subnet inside RFC 1918."""
    try:
        if type(prefix) is not int or not 8 <= prefix <= 30:
            raise ValueError
        interface = IPv4Interface((IPv4Address(address), prefix))
        net = interface.network
        if interface.ip not in (net.network_address, net.broadcast_address) and any(
            net.subnet_of(block) for block in PRIVATE
        ):
            return interface
    except ValueError:
        pass
    raise ValueError("Выберите домашнюю сеть Wi-Fi или Ethernet с частным IPv4-адресом.")


def same_lan(address: str, prefix: int, host: str) -> bool:
    """Allow only numeric unicast targets on the selected private subnet."""
    try:
        network = local_interface(address, prefix).network
        target = IPv4Address(host)
        return target in network and target not in (
            network.network_address,
            network.broadcast_address,
        )
    except ValueError:
        return False
