from __future__ import annotations

import os
import platform
import subprocess


class ActionLayer:
    def __init__(self, *, enable_blocking: bool = False) -> None:
        self.enable_blocking = enable_blocking

    def block_ip(self, ip: str, *, reason: str) -> tuple[bool, str]:
        if not self.enable_blocking:
            return False, "blocking disabled"

        system = platform.system().lower()
        if system == "windows":
            # Best-effort: add an outbound+inbound block rule for the remote IP.
            rule_name = f"SafeSureBlock_{ip}"
            cmd_in = [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}_IN",
                "dir=in",
                "action=block",
                f"remoteip={ip}",
            ]
            cmd_out = [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}_OUT",
                "dir=out",
                "action=block",
                f"remoteip={ip}",
            ]
            try:
                subprocess.run(cmd_in, check=True, capture_output=True, text=True)
                subprocess.run(cmd_out, check=True, capture_output=True, text=True)
                return True, f"blocked {ip} via netsh (reason: {reason})"
            except Exception as e:
                return False, f"failed to block via netsh: {e}"

        if system == "linux":
            cmd = f"sudo iptables -A INPUT -s {ip} -j DROP"
            rc = os.system(cmd)
            return (rc == 0, "iptables applied" if rc == 0 else f"iptables failed rc={rc}")

        return False, f"blocking not implemented for {system}"

    def unblock_ip(self, ip: str) -> tuple[bool, str]:
        if not self.enable_blocking:
            return False, "blocking disabled"

        system = platform.system().lower()
        if system == "windows":
            rule_name = f"SafeSureBlock_{ip}"
            cmd_in = [
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={rule_name}_IN",
            ]
            cmd_out = [
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name={rule_name}_OUT",
            ]
            try:
                subprocess.run(cmd_in, check=True, capture_output=True, text=True)
                subprocess.run(cmd_out, check=True, capture_output=True, text=True)
                return True, f"unblocked {ip} via netsh"
            except Exception as e:
                return False, f"failed to unblock via netsh: {e}"

        if system == "linux":
            cmd = f"sudo iptables -D INPUT -s {ip} -j DROP"
            rc = os.system(cmd)
            return (rc == 0, "iptables removed" if rc == 0 else f"iptables failed rc={rc}")

        return False, f"unblock not implemented for {system}"

