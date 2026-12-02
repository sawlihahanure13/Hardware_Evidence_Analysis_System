import platform
import socket
import getpass

import psutil


class HardwareCollector:

    @staticmethod
    def collect():

        memory = psutil.virtual_memory()

        return {

            "hostname":
                socket.gethostname(),

            "username":
                getpass.getuser(),

            "operating_system":
                platform.system(),

            "os_version":
                platform.version(),

            "platform":
                platform.platform(),

            "processor":
                platform.processor(),

            "architecture":
                platform.machine(),

            "physical_cores":
                psutil.cpu_count(logical=False),

            "logical_cores":
                psutil.cpu_count(logical=True),

            "total_ram":
                round(
                    memory.total / (1024 ** 3),
                    2
                ),

            "available_ram":
                round(
                    memory.available / (1024 ** 3),
                    2
                )
        }

    @staticmethod
    def collect_disks():

        disks = []

        partitions = psutil.disk_partitions(
            all=False
        )

        for partition in partitions:

            try:

                usage = psutil.disk_usage(
                    partition.mountpoint
                )

                disks.append({

                    "device":
                        partition.device,

                    "mountpoint":
                        partition.mountpoint,

                    "filesystem":
                        partition.fstype,

                    "total_gb":
                        round(
                            usage.total / (1024 ** 3),
                            2
                        ),

                    "used_gb":
                        round(
                            usage.used / (1024 ** 3),
                            2
                        ),

                    "free_gb":
                        round(
                            usage.free / (1024 ** 3),
                            2
                        ),

                    "percent":
                        usage.percent
                })

            except Exception:
                continue

        return disks

    @staticmethod
    def collect_network():

        network_data = {}

        interfaces = psutil.net_if_addrs()

        for interface, addresses in interfaces.items():

            network_data[interface] = []

            for address in addresses:

                network_data[interface].append({

                    "family":
                        str(address.family),

                    "address":
                        address.address,

                    "netmask":
                        address.netmask,

                    "broadcast":
                        address.broadcast
                })

        return network_data

    @staticmethod
    def collect_usb():

        """
        Basic Windows USB device detection.

        Uses PowerShell when available.
        """

        import subprocess

        devices = []

        try:

            command = [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-PnpDevice -PresentOnly | "
                "Where-Object {$_.Class -eq 'USB'} | "
                "Select-Object Status,Class,FriendlyName,InstanceId | "
                "ConvertTo-Json"
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=15
            )

            if result.returncode == 0:

                import json

                output = result.stdout.strip()

                if output:

                    data = json.loads(output)

                    if isinstance(data, dict):
                        data = [data]

                    devices = data

        except Exception:
            pass

        return devices