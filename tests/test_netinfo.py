from __future__ import annotations

from netsleuth.models import Capabilities
from netsleuth.netinfo import (
    _is_elevated,
    _resolvers_unix,
    choose_latency_backend,
    choose_trace_backend,
    degradation_note,
)


def caps(**kw) -> Capabilities:
    base = dict(os_name="Linux", is_elevated=False, icmp_dgram=False, icmp_raw=False, icmp_win_api=False)
    base.update(kw)
    return Capabilities(**base)


def test_windows_prefers_the_win32_icmp_api_over_everything():
    c = caps(os_name="Windows", icmp_win_api=True, icmp_dgram=True, icmp_raw=True)
    assert choose_latency_backend(c) == "icmp_win"


def test_unix_prefers_unprivileged_datagram_icmp():
    assert choose_latency_backend(caps(icmp_dgram=True, icmp_raw=True)) == "icmp_dgram"


def test_unix_falls_back_to_raw_icmp_when_datagram_is_unavailable():
    assert choose_latency_backend(caps(icmp_raw=True, is_elevated=True)) == "icmp_raw"


from netsleuth.netinfo import detect_capabilities
from unittest.mock import mock_open, patch

def test_detect_capabilities_linux_happy_path():
    with patch("netsleuth.netinfo.platform.system", return_value="Linux"), \
         patch("netsleuth.netinfo._is_elevated", return_value=True), \
         patch("netsleuth.netinfo._socket_works", side_effect=[True, True]), \
         patch("netsleuth.netinfo._win_icmp_available", return_value=False), \
         patch("netsleuth.netinfo.shutil.which", side_effect=lambda x: "/usr/bin/" + x):

        c = detect_capabilities()

        assert c.os_name == "Linux"
        assert c.is_elevated is True
        assert c.icmp_dgram is True
        assert c.icmp_raw is True
        assert c.icmp_win_api is False
        assert c.mtr_binary == "/usr/bin/mtr"
        assert c.traceroute_binary == "/usr/bin/traceroute"


def test_detect_capabilities_windows_happy_path():
    with patch("netsleuth.netinfo.platform.system", return_value="Windows"), \
         patch("netsleuth.netinfo._is_elevated", return_value=False), \
         patch("netsleuth.netinfo._socket_works", return_value=False), \
         patch("netsleuth.netinfo._win_icmp_available", return_value=True), \
         patch("netsleuth.netinfo.shutil.which", side_effect=lambda x: "C:\\Windows\\System32\\" + x + ".exe"):

        c = detect_capabilities()

        assert c.os_name == "Windows"
        assert c.is_elevated is False
        assert c.icmp_dgram is False
        assert c.icmp_raw is False
        assert c.icmp_win_api is True
        assert c.mtr_binary == "C:\\Windows\\System32\\mtr.exe"
        assert c.traceroute_binary == "C:\\Windows\\System32\\tracert.exe"

def test_latency_falls_back_to_tcp_when_no_icmp_is_possible():
    assert choose_latency_backend(caps()) == "tcp"


def test_trace_backend_prefers_mtr_when_the_binary_exists():
    c = caps(mtr_binary="/usr/bin/mtr", icmp_dgram=True, traceroute_binary="/usr/bin/traceroute")
    assert choose_trace_backend(c) == "mtr_json"


def test_trace_backend_uses_win_api_before_the_system_binary():
    c = caps(os_name="Windows", icmp_win_api=True, traceroute_binary="C:\\Windows\\System32\\TRACERT.EXE")
    assert choose_trace_backend(c) == "icmp_win"


def test_trace_backend_uses_icmplib_on_unix_before_the_system_binary():
    c = caps(icmp_dgram=True, traceroute_binary="/usr/bin/traceroute")
    assert choose_trace_backend(c) == "icmplib"


def test_trace_backend_falls_back_to_the_system_binary():
    assert choose_trace_backend(caps(traceroute_binary="/usr/bin/traceroute")) == "system_traceroute"


def test_trace_backend_reports_none_when_nothing_is_available():
    assert choose_trace_backend(caps()) == "none"


def test_degradation_note_is_absent_when_icmp_works():
    assert degradation_note(caps(icmp_dgram=True, traceroute_binary="/usr/bin/traceroute")) is None


def test_degradation_note_explains_the_tcp_fallback_with_a_remedy():
    note = degradation_note(caps())
    assert note is not None
    assert "TCP" in note
    assert "ping_group_range" in note


def test_degradation_note_on_windows_mentions_the_api_rather_than_sysctl():
    note = degradation_note(caps(os_name="Windows"))
    assert note is not None
    assert "Iphlpapi" in note


import pytest

from unittest.mock import patch

from netsleuth.netinfo import iface_for_ip, is_tunnel_iface, mtu_anomaly, primary_interface_ip


def test_iface_for_ip_matches_the_owning_adapter():
    addrs = {
        "lo": [(2, "127.0.0.1")],
        "eth0": [(2, "192.168.1.34"), (23, "fe80::1")],
        "wg0": [(2, "10.7.0.2")],
    }
    assert iface_for_ip("192.168.1.34", addrs) == "eth0"
    assert iface_for_ip("10.7.0.2", addrs) == "wg0"
    assert iface_for_ip("203.0.113.1", addrs) is None


@pytest.mark.parametrize(
    "name",
    ["tun0", "tap0", "wg0", "utun3", "ppp0", "WireGuard Tunnel", "TAP-Windows Adapter V9", "nordlynx"],
)
def test_tunnel_interfaces_are_recognised(name):
    assert is_tunnel_iface(name) is True


@pytest.mark.parametrize("name", ["eth0", "en0", "Wi-Fi", "Ethernet 2", "lo", "Loopback Pseudo-Interface 1"])
def test_ordinary_interfaces_are_not_flagged_as_tunnels(name):
    assert is_tunnel_iface(name) is False


def test_mtu_anomaly_recognises_wireguard_and_ipsec_sizes():
    assert mtu_anomaly(1420) == "wireguard"
    assert mtu_anomaly(1412) == "wireguard"
    assert mtu_anomaly(1400) == "ipsec"
    assert mtu_anomaly(1380) == "ipsec"


def test_mtu_anomaly_ignores_normal_and_unknown_values():
    assert mtu_anomaly(1500) is None
    assert mtu_anomaly(9000) is None
    assert mtu_anomaly(None) is None


def test_mtu_anomaly_flags_unusually_small_links_generically():
    assert mtu_anomaly(1200) == "small"


@patch("socket.socket")
def test_primary_interface_ip_ipv4_success(mock_socket):
    mock_sock_instance = mock_socket.return_value
    mock_sock_instance.getsockname.return_value = ("192.168.1.100", 12345)

    assert primary_interface_ip(target="8.8.8.8", family=socket.AF_INET) == "192.168.1.100"
    mock_socket.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
    mock_sock_instance.connect.assert_called_once_with(("8.8.8.8", 53))


@patch("socket.socket")
def test_primary_interface_ip_ipv6_success(mock_socket):
    mock_sock_instance = mock_socket.return_value
    mock_sock_instance.getsockname.return_value = ("2001:db8::1", 12345, 0, 0)

    assert primary_interface_ip(family=socket.AF_INET6) == "2001:db8::1"
    mock_socket.assert_called_once_with(socket.AF_INET6, socket.SOCK_DGRAM)
    # The default probe target for IPv6 is "2606:4700:4700::1111"
    mock_sock_instance.connect.assert_called_once_with(("2606:4700:4700::1111", 53))


@patch("socket.socket")
def test_primary_interface_ip_oserror(mock_socket):
    mock_sock_instance = mock_socket.return_value
    mock_sock_instance.connect.side_effect = OSError("Network is unreachable")

    assert primary_interface_ip() is None


import socket

from netsleuth.netinfo import _parse_windows_default_gateway

_ROUTE_PRINT_WITH_A_VPN_ADAPTER = """
===========================================================================
Interface List
 12...00 15 5d 01 ab cd ......Ethernet
 15...00 ff 21 4a bc de ......Radmin VPN
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0        26.0.0.1        26.0.0.5     35
          0.0.0.0          0.0.0.0      192.168.3.1    192.168.3.72     25
         26.0.0.0        255.0.0.0         On-link         26.0.0.5    291
     192.168.3.0    255.255.255.0         On-link     192.168.3.72    281
===========================================================================
Persistent Routes:
  None
"""


def test_windows_default_gateway_picks_the_lowest_metric_route_not_the_first_listed():
    # Radmin VPN's 0.0.0.0 route (metric 35) is listed before the real Ethernet
    # default (metric 25); Windows itself prefers the lower metric for outbound
    # traffic, so the parser must too, regardless of listing order.
    assert (
        _parse_windows_default_gateway(_ROUTE_PRINT_WITH_A_VPN_ADAPTER, socket.AF_INET) == "192.168.3.1"
    )


def test_windows_default_gateway_returns_the_only_route_when_there_is_one():
    single = """
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.34     25
"""
    assert _parse_windows_default_gateway(single, socket.AF_INET) == "192.168.1.1"


def test_windows_default_gateway_returns_none_when_no_default_route_exists():
    assert _parse_windows_default_gateway("Active Routes:\nNone\n", socket.AF_INET) is None


def test_windows_default_gateway_ignores_invalid_metric():
    invalid = """
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.34    invalid_metric
          0.0.0.0          0.0.0.0      192.168.2.1     192.168.2.34     25
"""
    assert _parse_windows_default_gateway(invalid, socket.AF_INET) == "192.168.2.1"


from dataclasses import dataclass

@dataclass
class MockAddr:
    family: int
    address: str

@dataclass
class MockStats:
    mtu: int

from unittest.mock import patch
from netsleuth.netinfo import collect_local_net
from netsleuth.models import LocalNet

@patch("netsleuth.netinfo.primary_interface_ip")
@patch("netsleuth.netinfo.psutil.net_if_addrs")
@patch("netsleuth.netinfo.psutil.net_if_stats")
@patch("netsleuth.netinfo._default_gateway")
@patch("netsleuth.netinfo._resolvers_per_adapter")
def test_collect_local_net_happy_path(mock_resolvers, mock_gw, mock_stats, mock_addrs, mock_ip):
    # Setup mocks
    mock_ip.side_effect = ["192.168.1.50", "2001:db8::1"]
    mock_addrs.return_value = {
        "eth0": [MockAddr(family=socket.AF_INET, address="192.168.1.50"), MockAddr(family=socket.AF_INET6, address="2001:db8::1")]
    }
    mock_stats.return_value = {"eth0": MockStats(mtu=1500)}
    mock_gw.side_effect = ["192.168.1.1", "fe80::1"]
    mock_resolvers.return_value = {"eth0": ["1.1.1.1", "8.8.8.8"]}

    result = collect_local_net()

    assert result.iface_name == "eth0"
    assert result.local_ipv4 == "192.168.1.50"
    assert result.local_ipv6 == "2001:db8::1"
    assert result.iface_mtu == 1500
    assert result.default_gateway_v4 == "192.168.1.1"
    assert result.default_gateway_v6 == "fe80::1"
    assert result.dns_servers_per_adapter == {"eth0": ["1.1.1.1", "8.8.8.8"]}
    assert result.is_dual_stack is True
    assert result.cgnat is False
    assert result.cgnat_evidence is None

@patch("netsleuth.netinfo.primary_interface_ip")
@patch("netsleuth.netinfo.psutil.net_if_addrs")
@patch("netsleuth.netinfo.psutil.net_if_stats")
@patch("netsleuth.netinfo._default_gateway")
@patch("netsleuth.netinfo._resolvers_per_adapter")
def test_collect_local_net_cgnat_on_local_ip(mock_resolvers, mock_gw, mock_stats, mock_addrs, mock_ip):
    mock_ip.side_effect = ["100.64.1.2", None]
    mock_addrs.return_value = {
        "eth0": [MockAddr(family=socket.AF_INET, address="100.64.1.2")]
    }
    mock_stats.return_value = {"eth0": MockStats(mtu=1500)}
    mock_gw.side_effect = ["100.64.1.1", None]
    mock_resolvers.return_value = {}

    result = collect_local_net()

    assert result.cgnat is True
    assert "100.64.1.2" in result.cgnat_evidence

@patch("netsleuth.netinfo.primary_interface_ip")
@patch("netsleuth.netinfo.psutil.net_if_addrs")
@patch("netsleuth.netinfo.psutil.net_if_stats")
@patch("netsleuth.netinfo._default_gateway")
@patch("netsleuth.netinfo._resolvers_per_adapter")
def test_collect_local_net_cgnat_on_gateway(mock_resolvers, mock_gw, mock_stats, mock_addrs, mock_ip):
    mock_ip.side_effect = ["192.168.1.50", None]
    mock_addrs.return_value = {
        "eth0": [MockAddr(family=socket.AF_INET, address="192.168.1.50")]
    }
    mock_stats.return_value = {"eth0": MockStats(mtu=1500)}
    mock_gw.side_effect = ["100.64.1.1", None]
    mock_resolvers.return_value = {}

    result = collect_local_net()

    assert result.cgnat is True
    assert "100.64.1.1" in result.cgnat_evidence

@patch("netsleuth.netinfo.primary_interface_ip")
@patch("netsleuth.netinfo.psutil.net_if_addrs")
@patch("netsleuth.netinfo.psutil.net_if_stats")
@patch("netsleuth.netinfo._default_gateway")
@patch("netsleuth.netinfo._resolvers_per_adapter")
def test_collect_local_net_no_network(mock_resolvers, mock_gw, mock_stats, mock_addrs, mock_ip):
    mock_ip.side_effect = [None, None]
    mock_addrs.return_value = {}
    mock_stats.return_value = {}
    mock_gw.side_effect = [None, None]
    mock_resolvers.return_value = {}

    result = collect_local_net()

    assert result.iface_name is None
    assert result.local_ipv4 is None
    assert result.local_ipv6 is None
    assert result.iface_mtu is None
    assert result.default_gateway_v4 is None
    assert result.default_gateway_v6 is None
    assert result.is_dual_stack is False
    assert result.cgnat is False


@patch("netsleuth.netinfo.subprocess.run")
@patch("builtins.open", new_callable=mock_open, read_data="nameserver 1.1.1.1\nnameserver 8.8.8.8\n")
def test_resolvers_unix_parses_resolv_conf(mock_file, mock_run):
    mock_run.side_effect = OSError("No such file or directory")

    result = _resolvers_unix()

    assert result == {"system": ["1.1.1.1", "8.8.8.8"]}
    mock_file.assert_called_once_with("/etc/resolv.conf", encoding="utf-8", errors="replace")
    mock_run.assert_called_once()


@patch("netsleuth.netinfo.subprocess.run")
@patch("builtins.open")
def test_resolvers_unix_parses_scutil(mock_file, mock_run):
    mock_file.side_effect = OSError("No such file or directory")

    import subprocess
    mock_run.return_value = subprocess.CompletedProcess(
        args=["scutil", "--dns"],
        returncode=0,
        stdout="""
DNS configuration
resolver #1
  if_index : 4 (en0)
  nameserver[0] : 192.168.1.1
  nameserver[1] : 1.0.0.1
  flags    : Request A records
"""
    )

    result = _resolvers_unix()

    assert result == {"en0": ["192.168.1.1", "1.0.0.1"]}
    mock_file.assert_called_once_with("/etc/resolv.conf", encoding="utf-8", errors="replace")
    mock_run.assert_called_once_with(["scutil", "--dns"], capture_output=True, text=True, errors="replace", timeout=15)


@patch("netsleuth.netinfo.subprocess.run")
@patch("builtins.open", new_callable=mock_open, read_data="nameserver 8.8.4.4\n")
def test_resolvers_unix_handles_both(mock_file, mock_run):
    import subprocess
    mock_run.return_value = subprocess.CompletedProcess(
        args=["scutil", "--dns"],
        returncode=0,
        stdout="""
DNS configuration
resolver #1
  if_index : 5 (en1)
  nameserver[0] : 10.0.0.1
"""
    )

    result = _resolvers_unix()

    assert result == {
        "system": ["8.8.4.4"],
        "en1": ["10.0.0.1"]
    }
    mock_file.assert_called_once_with("/etc/resolv.conf", encoding="utf-8", errors="replace")
    mock_run.assert_called_once()


@patch("netsleuth.netinfo.subprocess.run")
@patch("builtins.open")
def test_resolvers_unix_handles_all_failures(mock_file, mock_run):
    mock_file.side_effect = OSError("No resolv.conf")
    mock_run.side_effect = OSError("No scutil")

    result = _resolvers_unix()

    assert result == {}


@patch("netsleuth.netinfo.platform.system")
@patch("netsleuth.netinfo.ctypes.windll", create=True)
def test_is_elevated_windows_admin(mock_windll, mock_system):
    mock_system.return_value = "Windows"
    mock_windll.shell32.IsUserAnAdmin.return_value = 1
    assert _is_elevated() is True


@patch("netsleuth.netinfo.platform.system")
@patch("netsleuth.netinfo.ctypes.windll", create=True)
def test_is_elevated_windows_not_admin(mock_windll, mock_system):
    mock_system.return_value = "Windows"
    mock_windll.shell32.IsUserAnAdmin.return_value = 0
    assert _is_elevated() is False


@patch("netsleuth.netinfo.platform.system")
@patch("netsleuth.netinfo.ctypes.windll", create=True)
def test_is_elevated_windows_exception(mock_windll, mock_system):
    mock_system.return_value = "Windows"
    mock_windll.shell32.IsUserAnAdmin.side_effect = Exception("Test")
    assert _is_elevated() is False


@patch("netsleuth.netinfo.platform.system")
@patch("netsleuth.netinfo.os")
def test_is_elevated_unix_root(mock_os, mock_system):
    mock_system.return_value = "Linux"
    mock_os.geteuid.return_value = 0
    assert _is_elevated() is True


@patch("netsleuth.netinfo.platform.system")
@patch("netsleuth.netinfo.os")
def test_is_elevated_unix_not_root(mock_os, mock_system):
    mock_system.return_value = "Linux"
    mock_os.geteuid.return_value = 1000
    assert _is_elevated() is False


@patch("netsleuth.netinfo.platform.system")
@patch("netsleuth.netinfo.os")
def test_is_elevated_unix_no_geteuid(mock_os, mock_system):
    mock_system.return_value = "Linux"
    del mock_os.geteuid
    assert _is_elevated() is False


@patch("netsleuth.netinfo.platform.system", return_value="Linux")
@patch("netsleuth.netinfo.subprocess.run")
def test_linux_default_gateway_ipv4_success(mock_run, mock_sys):
    from netsleuth.netinfo import _default_gateway
    mock_run.return_value.stdout = "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n"
    assert _default_gateway(socket.AF_INET) == "192.168.1.1"


@patch("netsleuth.netinfo.platform.system", return_value="Linux")
@patch("netsleuth.netinfo.subprocess.run")
def test_linux_default_gateway_ipv6_success(mock_run, mock_sys):
    from netsleuth.netinfo import _default_gateway
    mock_run.return_value.stdout = "default via fe80::1 dev eth0 proto ra metric 1024 expires 1785sec\n"
    assert _default_gateway(socket.AF_INET6) == "fe80::1"


@patch("netsleuth.netinfo.platform.system", return_value="Linux")
@patch("netsleuth.netinfo.subprocess.run")
def test_linux_default_gateway_returns_none_when_no_route(mock_run, mock_sys):
    from netsleuth.netinfo import _default_gateway
    mock_run.return_value.stdout = ""
    assert _default_gateway(socket.AF_INET) is None


@patch("netsleuth.netinfo.platform.system", return_value="Linux")
@patch("netsleuth.netinfo.subprocess.run")
def test_linux_default_gateway_returns_none_on_oserror(mock_run, mock_sys):
    from netsleuth.netinfo import _default_gateway
    mock_run.side_effect = OSError("No ip command found")
    assert _default_gateway(socket.AF_INET) is None


@pytest.mark.parametrize(
    ("token", "expected"),
    [
        ("192.168.1.1", True),
        ("8.8.8.8", True),
        ("255.255.255.255", True),
        ("0.0.0.0", True),
        ("2001:db8::1", True),
        ("::1", True),
        ("fe80::1ff:fe23:4567:890a", True),
        ("not_an_ip", False),
        ("256.256.256.256", False),
        ("192.168.1", False),
        ("2001:db8:::1", False),
        ("", False),
    ],
)
def test_looks_like_ip(token, expected):
    from netsleuth.netinfo import _looks_like_ip
    assert _looks_like_ip(token) is expected


@patch("subprocess.run")
def test_resolvers_windows_happy_path(mock_run):
    import base64
    from netsleuth.netinfo import _resolvers_windows

    output_str = "Wi-Fi|8.8.8.8,8.8.4.4\nEthernet|1.1.1.1\n"
    mock_run.return_value.stdout = base64.b64encode(output_str.encode("utf-8")).decode("utf-8")

    result = _resolvers_windows()
    assert result == {
        "Wi-Fi": ["8.8.8.8", "8.8.4.4"],
        "Ethernet": ["1.1.1.1"],
    }
    mock_run.assert_called_once()


@patch("subprocess.run")
def test_resolvers_windows_empty_output(mock_run):
    from netsleuth.netinfo import _resolvers_windows

    mock_run.return_value.stdout = ""
    assert _resolvers_windows() == {}
    mock_run.assert_called_once()


@patch("subprocess.run")
def test_resolvers_windows_oserror(mock_run):
    from netsleuth.netinfo import _resolvers_windows

    mock_run.side_effect = OSError("Command not found")
    assert _resolvers_windows() == {}
    mock_run.assert_called_once()


@patch("subprocess.run")
def test_resolvers_windows_subprocess_error(mock_run):
    import subprocess
    from netsleuth.netinfo import _resolvers_windows

    mock_run.side_effect = subprocess.TimeoutExpired(cmd="powershell", timeout=15)
    assert _resolvers_windows() == {}
    mock_run.assert_called_once()


@patch("subprocess.run")
def test_resolvers_windows_binascii_error(mock_run):
    from netsleuth.netinfo import _resolvers_windows

    mock_run.return_value.stdout = "a!"
    assert _resolvers_windows() == {}
    mock_run.assert_called_once()


@patch("subprocess.run")
def test_resolvers_windows_unicode_decode_error(mock_run):
    import base64
    from netsleuth.netinfo import _resolvers_windows

    mock_run.return_value.stdout = base64.b64encode(b"\xff").decode("utf-8")
    assert _resolvers_windows() == {}
    mock_run.assert_called_once()
