# CodeAlpha_BasicNetworkSniffer
Basic Network Sniffer using Scapy
from scapy.all import sniff, IP, TCP, UDP

def packet_callback(packet):
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        else:
            protocol = str(proto)

        print(f"\n[+] Packet: {protocol}")
        print(f"    Source IP: {src_ip}")
        print(f"    Destination IP: {dst_ip}")
        print(f"    Payload: {bytes(packet.payload)}")

# Start sniffing packets (requires admin privileges)
print("Starting packet capture... Press Ctrl+C to stop.")
sniff(prn=packet_callback, store=False)
