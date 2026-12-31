"""FortiClient Windows COM API wrapper (`FortiClient.VPN` / `FCCOMInt.XVPN`)."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

DEFAULT_PROG_IDS = ("FortiClient.VPN", "FCCOMInt.XVPN")


class FortiComError(RuntimeError):
    """Raised when FortiClient COM automation cannot be initialized or fails."""


@dataclass(frozen=True)
class TunnelStatus:
    """Snapshot of a FortiClient IPsec tunnel via COM."""

    tunnel_name: str
    connected: bool
    idle: bool
    active_tunnel: str
    remaining_secs: int | None = None
    remaining_kbytes: int | None = None


def _has_valid_key_life(key_life: tuple[int, int] | None) -> bool:
    """Return True if key life indicates an established SA (or is unavailable)."""
    if key_life is None:
        return True
    remaining_secs, remaining_kbytes = key_life
    return remaining_secs >= 0 or remaining_kbytes > 0


def normalize_tunnel_list(raw: object) -> list[str]:
    """Normalize VARIANT tunnel list returned by `IVPN.GetTunnelList()`."""
    if raw is None:
        return []
    if isinstance(raw, str):
        stripped = raw.strip()
        return [stripped] if stripped else []
    if isinstance(raw, Iterable):
        items: list[str] = []
        for item in raw:
            text = str(item).strip()
            if text:
                items.append(text)
        return items
    text = str(raw).strip()
    return [text] if text else []


def _default_create_com(prog_ids: tuple[str, ...]) -> Any:
    try:
        import comtypes
        import comtypes.client
    except ImportError as exc:
        raise FortiComError(
            "comtypes is not available. Run `just sync` on Windows Python."
        ) from exc

    try:
        comtypes.CoInitialize()
    except OSError:
        # Already initialized with a different threading model on this thread.
        pass

    errors: list[str] = []
    for prog_id in prog_ids:
        try:
            return comtypes.client.CreateObject(prog_id)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{prog_id}: {exc}")

    joined = "; ".join(errors) if errors else "no ProgIDs tried"
    raise FortiComError(f"Failed to bind FortiClient COM object ({joined})")


def _default_bind_events(com_obj: Any, sink: Any) -> Any:
    import comtypes.client

    return comtypes.client.GetEvents(com_obj, sink)


def _default_pump_events(seconds: float) -> None:
    import comtypes.client

    comtypes.client.PumpEvents(seconds)


class _VpnEventSink:
    """COM `_IVPNEvents` event sink for connection lifecycle callbacks."""

    def __init__(
        self,
        *,
        target_tunnel: str,
        com_obj: Any,
        credential_provider: Callable[[str], tuple[str, str] | None] | None,
        save_password: bool,
        on_event: Callable[[str], None] | None,
    ) -> None:
        self.target_tunnel = target_tunnel
        self.com_obj = com_obj
        self.credential_provider = credential_provider
        self.save_password = save_password
        self.on_event = on_event

        self.connected = False
        self.disconnected = False
        self.idle = False
        self.xauth_requested = False
        self.xauth_sent = False
        self.out_of_compliance = False
        self.error: Exception | None = None

    def _emit(self, message: str) -> None:
        if self.on_event is not None:
            self.on_event(message)

    @staticmethod
    def _extract_tunnel(args: tuple[Any, ...]) -> str:
        return str(args[-1]).strip() if args else ""

    def _matches_target(self, tunnel_name: str) -> bool:
        return not tunnel_name or tunnel_name.casefold() == self.target_tunnel.casefold()

    def OnConnect(self, *args: Any) -> None:
        tunnel = self._extract_tunnel(args)
        self._emit(f"OnConnect({tunnel})")
        if self._matches_target(tunnel):
            self.connected = True
            self.disconnected = False

    def OnDisconnect(self, *args: Any) -> None:
        tunnel = self._extract_tunnel(args)
        self._emit(f"OnDisconnect({tunnel})")
        if self._matches_target(tunnel):
            self.disconnected = True
            self.connected = False

    def OnIdle(self, *args: Any) -> None:
        tunnel = self._extract_tunnel(args)
        self._emit(f"OnIdle({tunnel})")
        if self._matches_target(tunnel):
            self.idle = True

    def OnOutOfCompliance(self, *args: Any) -> None:
        self.out_of_compliance = True
        self._emit(f"OnOutOfCompliance{args}")

    def OnXAuthRequest(self, *args: Any) -> None:
        tunnel = self._extract_tunnel(args) or self.target_tunnel
        self._emit(f"OnXAuthRequest({tunnel})")
        if not self._matches_target(tunnel):
            return
        self.xauth_requested = True
        if self.credential_provider is None:
            return
        try:
            creds = self.credential_provider(tunnel)
            if creds is None:
                return
            username, password = creds
            self.com_obj.SendXAuthResponse(tunnel, username, password, bool(self.save_password))
            self.xauth_sent = True
            self._emit(f"SendXAuthResponse({tunnel}, user={username!r})")
        except Exception as exc:  # noqa: BLE001
            self.error = exc
            self._emit(f"SendXAuthResponse error: {exc}")


class FortiVpnComClient:
    """High-level wrapper around FortiClient's `IVPN` COM automation object."""

    def __init__(
        self,
        *,
        prog_ids: tuple[str, ...] = DEFAULT_PROG_IDS,
        com_obj: Any = None,
        event_binder: Callable[[Any, Any], Any] | None = None,
        event_pumper: Callable[[float], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.prog_ids = prog_ids
        self._com_obj = com_obj
        self._event_binder = event_binder or _default_bind_events
        self._event_pumper = event_pumper or _default_pump_events
        self._clock = clock

    def _ensure_com(self) -> Any:
        if self._com_obj is None:
            self._com_obj = _default_create_com(self.prog_ids)
        return self._com_obj

    def get_tunnel_list(self) -> list[str]:
        """Return configured FortiClient IPsec tunnel names."""
        com = self._ensure_com()
        return normalize_tunnel_list(com.GetTunnelList())

    def get_active_tunnel(self) -> str:
        """Return the currently active tunnel name, or empty string if none."""
        com = self._ensure_com()
        return str(com.GetActiveTunnel() or "").strip()

    def is_connected(self, tunnel_name: str) -> bool:
        """Return True if the specified IPsec tunnel is connected."""
        com = self._ensure_com()
        return bool(com.IsConnected(tunnel_name))

    def is_idle(self, tunnel_name: str) -> bool:
        """Return True if the specified IPsec tunnel is idle."""
        com = self._ensure_com()
        return bool(com.IsIdle(tunnel_name))

    def get_remaining_key_life(self, tunnel_name: str) -> tuple[int, int] | None:
        """Return `(remaining_secs, remaining_kbytes)` if available, else None."""
        com = self._ensure_com()
        try:
            res = com.GetRemainingKeyLife(tunnel_name)
        except Exception:  # noqa: BLE001
            return None
        if isinstance(res, tuple) and len(res) == 2:
            return int(res[0]), int(res[1])
        return None

    def is_tunnel_established(self, tunnel_name: str) -> bool:
        """Return True if the tunnel reports connected with a valid Phase-2 key life."""
        if not self.is_connected(tunnel_name):
            return False
        return _has_valid_key_life(self.get_remaining_key_life(tunnel_name))

    def get_status(self, tunnel_name: str) -> TunnelStatus:
        """Collect a read-only status snapshot for `tunnel_name`."""
        connected = self.is_connected(tunnel_name)
        idle = self.is_idle(tunnel_name)
        active = self.get_active_tunnel()
        key_life = self.get_remaining_key_life(tunnel_name) if connected else None
        return TunnelStatus(
            tunnel_name=tunnel_name,
            connected=connected,
            idle=idle,
            active_tunnel=active,
            remaining_secs=key_life[0] if key_life else None,
            remaining_kbytes=key_life[1] if key_life else None,
        )

    def _detach_advise(self, advise: Any) -> None:
        if advise is None:
            return
        for method_name in ("disconnect", "close"):
            fn = getattr(advise, method_name, None)
            if callable(fn):
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass
                return

    def connect(
        self,
        tunnel_name: str,
        *,
        credential_provider: Callable[[str], tuple[str, str] | None] | None = None,
        save_password: bool = False,
        timeout: int = 30,
        poll_interval: float = 0.2,
        on_event: Callable[[str], None] | None = None,
    ) -> bool:
        """Connect to `tunnel_name` via COM and wait for completion or failure."""
        com = self._ensure_com()
        sink = _VpnEventSink(
            target_tunnel=tunnel_name,
            com_obj=com,
            credential_provider=credential_provider,
            save_password=save_password,
            on_event=on_event,
        )
        advise: Any = None
        try:
            advise = self._event_binder(com, sink)
            com.Connect(tunnel_name)
            deadline = self._clock() + max(timeout, 1)
            while self._clock() < deadline:
                self._event_pumper(poll_interval)
                if sink.error is not None:
                    raise FortiComError(f"Authentication callback failed: {sink.error}")
                if sink.disconnected and not sink.connected:
                    return False
                if sink.connected and not sink.disconnected:
                    if _has_valid_key_life(self.get_remaining_key_life(tunnel_name)):
                        return True
                elif self.is_tunnel_established(tunnel_name) and not sink.disconnected:
                    return True
            return self.is_tunnel_established(tunnel_name) and not sink.disconnected
        finally:
            self._detach_advise(advise)

    def disconnect(
        self,
        tunnel_name: str,
        *,
        timeout: int = 15,
        poll_interval: float = 0.2,
        on_event: Callable[[str], None] | None = None,
    ) -> bool:
        """Disconnect `tunnel_name` via COM and wait until disconnected."""
        com = self._ensure_com()
        sink = _VpnEventSink(
            target_tunnel=tunnel_name,
            com_obj=com,
            credential_provider=None,
            save_password=False,
            on_event=on_event,
        )
        advise: Any = None
        try:
            advise = self._event_binder(com, sink)
            com.Disconnect(tunnel_name)
            deadline = self._clock() + max(timeout, 1)
            while self._clock() < deadline:
                self._event_pumper(poll_interval)
                if not self.is_connected(tunnel_name) and (
                    sink.disconnected
                    or self.get_active_tunnel().casefold() != tunnel_name.casefold()
                ):
                    return True
            return not self.is_connected(tunnel_name)
        finally:
            self._detach_advise(advise)
