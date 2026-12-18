"""Headless FortiClient IKEv2 IPsec VPN CLI wrapper via Windows COM API."""

from forticlient_ipsec_cli.config import ConfigError, VpnConfig, load_config
from forticlient_ipsec_cli.forticom import FortiComError, FortiVpnComClient, TunnelStatus

__version__ = "0.1.0"

__all__ = [
    "ConfigError",
    "FortiComError",
    "FortiVpnComClient",
    "TunnelStatus",
    "VpnConfig",
    "__version__",
    "load_config",
]
