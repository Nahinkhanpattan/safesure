import pyshark

def capture_packets(interface="Wi-Fi"):
    capture = pyshark.LiveCapture(interface=interface)

    for packet in capture.sniff_continuously():
        try:
            if 'IP' in packet:
                yield {
                    "src_ip": packet.ip.src,
                    "dst_ip": packet.ip.dst,
                    "protocol": packet.transport_layer,
                    "length": packet.length
                }
        except:
            continue