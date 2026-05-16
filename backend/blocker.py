import os
from backend.db import blocked_collection

def block_ip(ip):
    os.system(f"sudo iptables -A INPUT -s {ip} -j DROP")

    blocked_collection.insert_one({
        "ip": ip,
        "timestamp": str(__import__('datetime').datetime.now())
    })