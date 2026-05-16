from backend.capture import capture_packets
from backend.detector import detect
from backend.blocker import block_ip
from backend.db import logs_collection, alerts_collection

def run():
    for packet in capture_packets():
        status = detect(packet)

        logs_collection.insert_one({**packet, "status": status})

        if status == "ALERT":
            alerts_collection.insert_one(packet)
            block_ip(packet["src_ip"])

if __name__ == "__main__":
    run()