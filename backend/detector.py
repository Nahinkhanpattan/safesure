from collections import defaultdict
import time

request_count = defaultdict(int)
last_reset = time.time()

THRESHOLD = 50  # requests per minute

def detect(packet):
    global last_reset

    current_time = time.time()

    # Reset every minute
    if current_time - last_reset > 60:
        request_count.clear()
        last_reset = current_time

    src_ip = packet["src_ip"]
    request_count[src_ip] += 1

    if request_count[src_ip] > THRESHOLD:
        return "ALERT"

    return "NORMAL"